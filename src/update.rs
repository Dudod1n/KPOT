//! Consent-driven updates from the fixed GitHub repository.
use crate::config::{Store, atomic_json, restrict_access};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const LATEST: &str = "https://api.github.com/repos/Dudod1n/KPOT/releases/latest";
/// The only release page the update window opens; links from the release text are never used.
pub const RELEASE_PAGE: &str = "https://github.com/Dudod1n/KPOT/releases/latest";
/// The heading of the hand-written summary at the start of a CHANGELOG version entry.
const SUMMARY_HEADING: &str = "**Кратко:**";
const MAX_NOTES: usize = 5;
const MAX_NOTE_CHARS: usize = 160;
const MAX_METADATA: usize = 1024 * 1024;
const MAX_ASSET: u64 = 256 * 1024 * 1024;
const LOCK_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone, Debug)]
pub struct Release {
    pub version: String,
    /// Short plain-text list of what is new, taken from the untrusted release description.
    pub notes: Vec<String>,
    assets: Vec<Asset>,
}
#[derive(Clone, Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}
impl Release {
    #[cfg(test)]
    pub(crate) fn for_test(version: &str) -> Self {
        Self {
            version: version.into(),
            notes: vec![],
            assets: vec![],
        }
    }
}
#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
    assets: Vec<Asset>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Preferences {
    skipped_version: String,
}

fn version(value: &str) -> Result<semver::Version> {
    ensure!(value.len() <= 128, "Слишком длинный номер версии.");
    semver::Version::parse(value.strip_prefix('v').unwrap_or(value))
        .context("Некорректный номер версии обновления.")
}
fn parse_release(data: &[u8], current: &str, skip: Option<&str>) -> Result<Option<Release>> {
    ensure!(data.len() <= MAX_METADATA, "Ответ GitHub слишком велик.");
    let raw: GithubRelease = serde_json::from_slice(data).context("Некорректный ответ GitHub.")?;
    if raw.draft || raw.prerelease {
        return Ok(None);
    }
    let candidate = version(&raw.tag_name)?;
    if !candidate.pre.is_empty()
        || !candidate.cmp_precedence(&version(current)?).is_gt()
        || skip == Some(candidate.to_string().as_str())
    {
        return Ok(None);
    }
    ensure!(raw.assets.len() <= 64, "Слишком много файлов в релизе.");
    Ok(Some(Release {
        version: candidate.to_string(),
        notes: release_notes(raw.body.as_deref().unwrap_or_default()),
        assets: raw.assets,
    }))
}
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}')
}
/// Reduces markdown from the network to plain text: no links, markup, HTML or control characters.
fn plain_text(line: &str) -> String {
    let line: String = line
        .chars()
        .map(|c| if hidden(c) { ' ' } else { c })
        .collect();
    let mut text = String::new();
    let mut rest = line.as_str();
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        // Code is copied as is: `krot-cli test <туннель> [--json]`.
        if c == '`'
            && let Some(end) = after.find('`')
        {
            text.push_str(&after[..end]);
            rest = &after[end + 1..];
            continue;
        }
        // `[text](target)` and `![text](target)` keep only the text.
        let link = after
            .strip_prefix('[')
            .filter(|_| c == '!')
            .unwrap_or(after);
        if (c == '[' || c == '!' && link.len() < after.len())
            && let Some(end) = link.find("](")
            && !link[..end].contains(['[', ']'])
            && let Some(close) = link[end + 2..].find(')')
        {
            text.push_str(&link[..end]);
            rest = &link[end + 2 + close + 1..];
            continue;
        }
        // HTML tags and autolinks are dropped whole; `<туннель>` and `a < b` stay.
        if c == '<'
            && after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
            && let Some(end) = after.find('>')
        {
            rest = &after[end + 1..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("**").or_else(|| rest.strip_prefix("__")) {
            rest = after;
            continue;
        }
        text.push(c);
        rest = after;
    }
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= MAX_NOTE_CHARS {
        return text;
    }
    let mut short: String = text.chars().take(MAX_NOTE_CHARS - 1).collect();
    short.truncate(short.trim_end().len());
    short.push('…');
    short
}
fn list_item(line: &str) -> Option<&str> {
    let line = line.trim_start();
    line.strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))
        .or_else(|| (line == "-" || line == "*").then_some(""))
}
/// List items of the summary block; an indented line continues the item above it.
fn summary(lines: &[&str]) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(item) = list_item(line) {
            items.push(item.into());
        } else if line.starts_with([' ', '\t'])
            && let Some(last) = items.last_mut()
        {
            last.push(' ');
            last.push_str(line.trim());
        } else {
            break;
        }
    }
    items.iter().map(|item| plain_text(item)).collect()
}
/// The summary block if the release has one, otherwise each section with its first item.
fn release_notes(body: &str) -> Vec<String> {
    let lines: Vec<&str> = body.lines().collect();
    let mut notes = lines
        .iter()
        .position(|line| line.trim() == SUMMARY_HEADING)
        .map(|start| summary(&lines[start + 1..]))
        .unwrap_or_default();
    notes.retain(|note| !note.is_empty());
    if notes.is_empty() {
        let mut section = None;
        for line in &lines {
            if let Some(heading) = line.strip_prefix("### ") {
                section = Some(plain_text(heading));
            } else if let Some(item) = list_item(line)
                && let Some(heading) = section.take()
            {
                notes.push(plain_text(&format!("{heading}: {item}")));
            }
        }
        notes.retain(|note| !note.is_empty());
    }
    notes.truncate(MAX_NOTES);
    notes
}
fn skipped(store: &Store) -> Result<Option<String>> {
    let path = store.sidecar(".updates.json");
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut data = Vec::new();
    file.take(4097).read_to_end(&mut data)?;
    ensure!(
        data.len() <= 4096,
        "Файл настроек обновления слишком велик."
    );
    let prefs: Preferences = serde_json::from_slice(&data)?;
    Ok(Some(version(&prefs.skipped_version)?.to_string()))
}
pub fn skip_version(store: &Store, value: &str) -> Result<()> {
    atomic_json(
        &store.sidecar(".updates.json"),
        &Preferences {
            skipped_version: version(value)?.to_string(),
        },
        Some(4096),
    )
}
fn trusted_url(url: &reqwest::Url) -> bool {
    if url.scheme() != "https"
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    match url.host_str() {
        Some("github.com") => url.path().starts_with("/Dudod1n/KPOT/releases/download/"),
        Some("api.github.com") => url.as_str() == LATEST,
        Some(
            "release-assets.githubusercontent.com"
            | "objects.githubusercontent.com"
            | "github-releases.githubusercontent.com",
        ) => true,
        _ => false,
    }
}
fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("krot/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(180))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || !trusted_url(attempt.url()) {
                attempt.error("Недопустимое перенаправление GitHub.")
            } else {
                attempt.follow()
            }
        }))
        .build()
        .context("Не удалось создать клиент обновления.")
}
async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size <= limit as u64),
        "Ответ GitHub слишком велик."
    );
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit.saturating_sub(data.len()),
            "Ответ GitHub слишком велик."
        );
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}
async fn fetch_release(
    client: &reqwest::Client,
    endpoint: &str,
    current: &str,
    store: &Store,
    manual: bool,
) -> Result<Option<Release>> {
    let skip = if manual { None } else { skipped(store)? };
    let response = client
        .get(endpoint)
        .header("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    if matches!(response.status().as_u16(), 204 | 404) {
        return Ok(None);
    }
    let data = bounded_body(response.error_for_status()?, MAX_METADATA).await?;
    parse_release(&data, current, skip.as_deref())
}
pub async fn check(store: &Store, manual: bool) -> Result<Option<Release>> {
    fetch_release(&client()?, LATEST, env!("CARGO_PKG_VERSION"), store, manual).await
}
/// Downloads driver files that the installed copy lacks from this version's release.
/// An update installed by an older КРОТ replaces only the two executables.
pub async fn fetch_components(
    directory: &Path,
    components: &[&crate::divert::Component],
) -> Result<()> {
    let base = concat!(
        "https://github.com/Dudod1n/KPOT/releases/download/v",
        env!("CARGO_PKG_VERSION"),
        "/"
    );
    fetch_components_from(&client()?, base, directory, components).await
}
async fn fetch_components_from(
    client: &reqwest::Client,
    base: &str,
    directory: &Path,
    components: &[&crate::divert::Component],
) -> Result<()> {
    // Everything is verified before the first file appears next to the executable.
    let mut verified = Vec::new();
    for component in components {
        let response = client
            .get(format!("{base}{}", component.name))
            .send()
            .await?
            .error_for_status()?;
        let data = bounded_body(response, component.size as usize).await?;
        ensure!(
            data.len() as u64 == component.size
                && hex::encode(Sha256::digest(&data)) == component.sha256,
            "Скачанный {} не совпадает с официальной сборкой WinDivert.",
            component.name
        );
        verified.push((component.name, data));
    }
    for (name, data) in verified {
        // The driver is loaded by the system, so the file keeps the directory's access rights.
        let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
        temporary.write_all(&data)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(directory.join(name))
            .map_err(|error| error.error)?;
    }
    Ok(())
}
fn asset_digest(asset: &Asset) -> Result<String> {
    ensure!(
        asset.size > 0 && asset.size <= MAX_ASSET,
        "Файл обновления имеет недопустимый размер."
    );
    let url = reqwest::Url::parse(&asset.browser_download_url)?;
    ensure!(
        trusted_url(&url) && url.host_str() == Some("github.com") && url.query().is_none(),
        "Файл обновления находится вне репозитория Dudod1n/KPOT."
    );
    let parts: Vec<_> = url
        .path_segments()
        .context("Некорректный URL файла.")?
        .collect();
    ensure!(
        parts.len() == 6
            && parts[5] == asset.name
            && !asset.name.contains(['/', '\\'])
            && !asset.name.is_empty(),
        "Некорректное имя файла обновления."
    );
    version(parts[4])?;
    let digest = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .context("GitHub не предоставил SHA-256 файла; установка отменена.")?;
    ensure!(
        digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()),
        "Некорректный SHA-256 файла обновления."
    );
    Ok(digest.to_ascii_lowercase())
}
fn asset_names() -> [&'static str; 2] {
    if cfg!(windows) {
        ["krot-windows-x64.exe", "krot-cli-windows-x64.exe"]
    } else {
        ["krot-linux-x64", "krot-cli-linux-x64"]
    }
}
fn installed_names() -> [&'static str; 2] {
    if cfg!(windows) {
        ["krot.exe", "krot-cli.exe"]
    } else {
        ["krot", "krot-cli"]
    }
}
fn installation_names(executable: &Path) -> Result<[String; 2]> {
    let name = executable
        .file_name()
        .and_then(|name| name.to_str())
        .context("Не удалось определить имя программы.")?;
    let pair = if installed_names().contains(&name) {
        installed_names()
    } else if asset_names().contains(&name) {
        asset_names()
    } else {
        bail!("Обновление поддерживается только для стандартных имён бинарников КРОТ.")
    };
    Ok(pair.map(str::to_owned))
}
#[derive(Debug)]
pub struct PreparedUpdate {
    staging: tempfile::TempDir,
    /// The installed copy is updated by the Windows Installer package, not file by file.
    package: bool,
}
/// The Windows Installer package of a release; the installed copy updates from it.
fn package_name(version: &str) -> String {
    format!("krot-{version}-windows-x64.msi")
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageManifest {
    version: String,
    config: PathBuf,
    /// The installation directory the package must update.
    directory: PathBuf,
    name: String,
    hash: String,
    size: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: String,
    config: PathBuf,
    names: [String; 2],
    hashes: [String; 2],
    sizes: [u64; 2],
}
fn helper_name() -> &'static str {
    if cfg!(windows) {
        "installer.exe"
    } else {
        "installer"
    }
}
fn executable_permissions(path: &Path) -> Result<()> {
    restrict_access(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
async fn download(client: &reqwest::Client, asset: &Asset, path: &Path) -> Result<()> {
    asset_digest(asset)?;
    let response = client
        .get(&asset.browser_download_url)
        .send()
        .await?
        .error_for_status()?;
    write_download(response, asset, path).await
}
async fn write_download(mut response: reqwest::Response, asset: &Asset, path: &Path) -> Result<()> {
    let hash = asset_digest(asset)?;
    ensure!(
        response
            .content_length()
            .is_none_or(|size| size == asset.size),
        "Размер скачиваемого файла не совпадает с GitHub."
    );
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    restrict_access(path)?;
    let mut digest = Sha256::new();
    let mut count = 0u64;
    while let Some(chunk) = response.chunk().await? {
        count += chunk.len() as u64;
        ensure!(
            count <= asset.size,
            "Скачанный файл превышает размер из GitHub."
        );
        file.write_all(&chunk)?;
        digest.update(&chunk);
    }
    ensure!(
        count == asset.size && hex::encode(digest.finalize()) == hash,
        "Размер или SHA-256 скачанного файла не совпадает с GitHub; установка отменена."
    );
    file.sync_all()?;
    executable_permissions(path)
}
pub async fn prepare(release: &Release, store: &Store) -> Result<PreparedUpdate> {
    ensure!(
        cfg!(target_arch = "x86_64") && (cfg!(windows) || cfg!(target_os = "linux")),
        "Эта платформа не поддерживает обновление."
    );
    ensure!(
        version(&release.version)?.pre.is_empty(),
        "Предварительные версии не устанавливаются."
    );
    if crate::service::installed() {
        return prepare_package(release, store).await;
    }
    let executable = std::env::current_exe()?.canonicalize()?;
    let names = installation_names(&executable)?;
    let directory = executable
        .parent()
        .context("Не найден каталог программы.")?;
    for name in &names {
        regular_file(&directory.join(name))
            .context("Рядом с программой нужны оба бинарника КРОТ.")?;
    }
    let mut selected = Vec::new();
    for name in asset_names() {
        let matches: Vec<_> = release
            .assets
            .iter()
            .filter(|asset| asset.name == name)
            .collect();
        ensure!(
            matches.len() == 1,
            "В релизе отсутствует единственный файл {name}; установка отменена."
        );
        asset_digest(matches[0])?;
        let url = reqwest::Url::parse(&matches[0].browser_download_url)?;
        ensure!(
            version(url.path_segments().unwrap().nth(4).unwrap())? == version(&release.version)?,
            "Версия файла отличается от версии релиза."
        );
        selected.push(matches[0]);
    }
    let staging = tempfile::Builder::new()
        .prefix(".krot-update-")
        .tempdir_in(directory)
        .context("Нет прав на создание обновления рядом с программой.")?;
    restrict_access(staging.path())?;
    let client = client()?;
    for (index, asset) in selected.iter().enumerate() {
        download(&client, asset, &staging.path().join(format!("new-{index}"))).await?;
    }
    let helper = staging.path().join(helper_name());
    fs::copy(executable, &helper)?;
    executable_permissions(&helper)?;
    let manifest = Manifest {
        version: release.version.clone(),
        config: store.path.clone(),
        names,
        hashes: [asset_digest(selected[0])?, asset_digest(selected[1])?],
        sizes: [selected[0].size, selected[1].size],
    };
    atomic_json(
        &staging.path().join("manifest.json"),
        &manifest,
        Some(16384),
    )?;
    Ok(PreparedUpdate {
        staging,
        package: false,
    })
}
/// The installed copy cannot replace files in its protected directory: it downloads the
/// release's installer package next to a copy of itself in the user's temporary directory.
async fn prepare_package(release: &Release, store: &Store) -> Result<PreparedUpdate> {
    let directory = crate::service::install_dir().context("Не найден каталог установки КРОТа.")?;
    let name = package_name(&release.version);
    let matches: Vec<_> = release
        .assets
        .iter()
        .filter(|asset| asset.name == name)
        .collect();
    ensure!(
        matches.len() == 1,
        "В релизе отсутствует установщик {name}; обновление отменено."
    );
    let asset = matches[0];
    let hash = asset_digest(asset)?;
    let url = reqwest::Url::parse(&asset.browser_download_url)?;
    ensure!(
        version(url.path_segments().unwrap().nth(4).unwrap())? == version(&release.version)?,
        "Версия файла отличается от версии релиза."
    );
    let staging = tempfile::Builder::new()
        .prefix(".krot-update-")
        .tempdir()
        .context("Не удалось создать каталог обновления.")?;
    restrict_access(staging.path())?;
    let package = staging.path().join(&name);
    download(&client()?, asset, &package).await?;
    // Windows Installer reads the package as LocalSystem; nobody else may change it.
    #[cfg(windows)]
    crate::config::restrict_access_for_installer(&package)?;
    let helper = staging.path().join(helper_name());
    fs::copy(std::env::current_exe()?, &helper)?;
    executable_permissions(&helper)?;
    atomic_json(
        &staging.path().join("package.json"),
        &PackageManifest {
            version: release.version.clone(),
            config: store.path.clone(),
            directory,
            name,
            hash,
            size: asset.size,
        },
        Some(16384),
    )?;
    Ok(PreparedUpdate {
        staging,
        package: true,
    })
}
/// Starts a just-written executable.
///
/// On Linux `execve` fails with `ETXTBSY` while any process holds the file open for
/// writing. A `fork` from another thread inherits our write descriptor and keeps it
/// until its own `exec` closes it, so a freshly written file can be briefly busy even
/// after we closed it. The window is short, so a few retries outlast it.
fn spawn_fresh_executable(command: &mut Command) -> std::io::Result<std::process::Child> {
    const ATTEMPTS: u32 = 20;
    let mut attempt = 1;
    loop {
        match command.spawn() {
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < ATTEMPTS =>
            {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            result => return result,
        }
    }
}
fn installer_command(prepared: &PreparedUpdate) -> Result<Command> {
    let (command, manifest) = if prepared.package {
        ("apply-package", "package.json")
    } else {
        ("apply-update", "manifest.json")
    };
    // Match the helper's canonical current_exe even when Windows temp_dir lacks the \\?\ prefix.
    let staging = prepared.staging.path().canonicalize()?;
    let mut installer = Command::new(staging.join(helper_name()));
    installer
        .arg(command)
        .arg(staging.join(manifest))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(installer)
}
pub fn launch_installer(prepared: PreparedUpdate) -> Result<()> {
    let mut installer = installer_command(&prepared)?;
    spawn_fresh_executable(&mut installer)
        .context("Не удалось запустить установщик обновления.")?;
    let _ = prepared.staging.keep();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn release(tag: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"tag_name":tag,"draft":false,"prerelease":false,"assets":[]}))
            .unwrap()
    }
    #[test]
    fn release_comparison_is_semantic_and_skip_is_exact() {
        assert!(
            parse_release(&release("v0.10.0"), "0.9.0", None)
                .unwrap()
                .is_some()
        );
        for tag in ["v0.9.0", "0.8.9", "v0.10.0-beta.1"] {
            assert!(
                parse_release(&release(tag), "0.9.0", None)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            parse_release(&release("0.10.0"), "0.9.0", Some("0.10.0"))
                .unwrap()
                .is_none()
        );
        assert!(
            parse_release(&release("0.11.0"), "0.9.0", Some("0.10.0"))
                .unwrap()
                .is_some()
        );
    }
    #[test]
    fn invalid_release_metadata_is_rejected() {
        for tag in ["garbage", "../../1.0.0", ""] {
            assert!(parse_release(&release(tag), "0.9.0", None).is_err());
        }
        assert!(parse_release(b"broken", "0.9.0", None).is_err());
        for field in ["draft", "prerelease"] {
            let mut data: serde_json::Value = serde_json::from_slice(&release("1.0.0")).unwrap();
            data[field] = true.into();
            assert!(
                parse_release(&serde_json::to_vec(&data).unwrap(), "0.9.0", None)
                    .unwrap()
                    .is_none()
            );
        }
    }
    fn notes(body: serde_json::Value) -> Vec<String> {
        let mut data: serde_json::Value = serde_json::from_slice(&release("1.0.0")).unwrap();
        data["body"] = body;
        parse_release(&serde_json::to_vec(&data).unwrap(), "0.9.0", None)
            .unwrap()
            .unwrap()
            .notes
    }
    #[test]
    fn release_notes_take_the_summary_block_as_plain_text() {
        let body = "**Кратко:**\n\n\
            - Новый [установщик](https://evil.test/a) ![x](https://evil.test/i.png) MSI.\n\
            - Журнал <b>диагностики</b> <https://evil.test> `krot-cli diagnostics`.\n\
            * Команда `krot-cli test <туннель>` и **тест**\u{202e} \u{1b}[31mскорости\u{7}.\n\
            - \n\
            - Четвёртый.\n- Пятый.\n- Шестой.\n\
            \n### Добавлено\n\n- Подробности.\n";
        assert_eq!(
            notes(body.into()),
            [
                "Новый установщик x MSI.",
                "Журнал диагностики krot-cli diagnostics.",
                "Команда krot-cli test <туннель> и тест [31mскорости .",
                "Четвёртый.",
                "Пятый.",
            ]
        );
        let body = "**Кратко:**\n\n- Перенесённый\n  пункт.\n\n\
            - `krot-cli diagnose <host[:port]> [--json]` и `*.log`.\n\
            - Задержка a < b, 5 * 3 и <без закрытия.\n-\nТекст после блока.\n- Не пункт блока.\n";
        assert_eq!(
            notes(body.into()),
            [
                "Перенесённый пункт.",
                "krot-cli diagnose <host[:port]> [--json] и *.log.",
                "Задержка a < b, 5 * 3 и <без закрытия.",
            ]
        );
        let long = format!("**Кратко:**\n- {}\n", "длинно ".repeat(100));
        let [note] = notes(long.into()).try_into().unwrap();
        assert_eq!(note.chars().count(), MAX_NOTE_CHARS);
        assert!(note.ends_with("длинн…"));
    }
    #[test]
    fn release_notes_without_summary_list_sections_and_first_items() {
        let body = "### Добавлено\n\n- Журнал для [диагностики](https://evil.test).\n- Второй.\n\n\
            ### Изменено\n\nТекст без списка.\n\n### Исправлено\n\n- Задания планировщика.\n";
        assert_eq!(
            notes(body.into()),
            [
                "Добавлено: Журнал для диагностики.",
                "Исправлено: Задания планировщика.",
            ]
        );
        let empty = format!("**Кратко:**\n\n{body}");
        assert_eq!(notes(empty.into()), notes(body.into()));
        assert!(notes(serde_json::Value::Null).is_empty());
        assert!(notes("Просто текст.".into()).is_empty());
        assert!(
            parse_release(&release("1.0.0"), "0.9.0", None)
                .unwrap()
                .unwrap()
                .notes
                .is_empty()
        );
    }
    #[test]
    fn skip_is_private_sidecar_and_leaves_config_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("config.json")).unwrap();
        std::fs::write(&store.path, b"original").unwrap();
        skip_version(&store, "v1.2.3").unwrap();
        assert_eq!(skipped(&store).unwrap().as_deref(), Some("1.2.3"));
        assert_eq!(std::fs::read(&store.path).unwrap(), b"original");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(store.sidecar(".updates.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
    #[test]
    fn asset_validation_rejects_foreign_urls_and_bad_hashes() {
        let mut asset = Asset {
            name: "krot-linux-x64".into(),
            browser_download_url:
                "https://github.com/Dudod1n/KPOT/releases/download/v1.0.0/krot-linux-x64".into(),
            size: 10,
            digest: Some(format!("sha256:{}", "a".repeat(64))),
        };
        assert!(asset_digest(&asset).is_ok());
        for url in [
            "http://github.com/Dudod1n/KPOT/releases/download/v1/a",
            "https://evil.test/a",
            "https://github.com/other/KPOT/releases/download/v1/a",
        ] {
            asset.browser_download_url = url.into();
            assert!(asset_digest(&asset).is_err());
        }
    }
}

struct Installation {
    directory: PathBuf,
    staging: PathBuf,
    manifest: Manifest,
}
fn regular_file(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_file(),
        "Ожидался обычный файл без символической ссылки: {}",
        path.display()
    );
    Ok(())
}
fn file_hash(path: &Path, limit: u64) -> Result<(u64, String)> {
    regular_file(path)?;
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        ensure!(
            size <= limit,
            "Файл обновления превышает допустимый размер."
        );
        digest.update(&buffer[..count]);
    }
    Ok((size, hex::encode(digest.finalize())))
}
fn validate_install(path: &Path, helper: &Path) -> Result<Installation> {
    ensure!(
        path.is_absolute() && path.file_name() == Some(std::ffi::OsStr::new("manifest.json")),
        "Некорректный путь плана установки."
    );
    regular_file(path)?;
    regular_file(helper)?;
    let staging = path
        .parent()
        .context("Не найден каталог обновления.")?
        .canonicalize()?;
    ensure!(
        path == staging.join("manifest.json")
            && helper == staging.join(helper_name())
            && helper.canonicalize()? == helper,
        "Установщик и план должны находиться в одном каталоге обновления."
    );
    ensure!(
        staging
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|name| name.starts_with(".krot-update-")),
        "Некорректный каталог обновления."
    );
    let directory = staging
        .parent()
        .context("Не найден каталог программы.")?
        .to_owned();
    let mut raw = Vec::new();
    File::open(path)?.take(16385).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 16384, "План установки слишком велик.");
    let manifest: Manifest = serde_json::from_slice(&raw)?;
    ensure!(
        version(&manifest.version)?.pre.is_empty(),
        "Некорректная версия в плане установки."
    );
    ensure!(
        manifest.names == installed_names().map(str::to_owned)
            || manifest.names == asset_names().map(str::to_owned),
        "План установки пытается изменить посторонние файлы."
    );
    ensure!(
        manifest.config.is_absolute(),
        "Путь конфигурации должен быть абсолютным."
    );
    for index in 0..2 {
        regular_file(&directory.join(&manifest.names[index]))?;
        ensure!(
            !staging.join(format!("old-{index}")).try_exists()?,
            "Этот план установки уже использован; резервные копии сохранены."
        );
        ensure!(
            manifest.sizes[index] > 0 && manifest.sizes[index] <= MAX_ASSET,
            "Недопустимый размер файла в плане установки."
        );
        let (size, hash) = file_hash(&staging.join(format!("new-{index}")), manifest.sizes[index])?;
        ensure!(
            size == manifest.sizes[index] && hash == manifest.hashes[index],
            "Проверка SHA-256 перед установкой не пройдена; исходная программа сохранена."
        );
    }
    Ok(Installation {
        directory,
        staging,
        manifest,
    })
}
fn rollback(install: &Installation) -> Result<()> {
    let mut errors = Vec::new();
    for index in 0..2 {
        let backup = install.staging.join(format!("old-{index}"));
        if !backup.exists() {
            continue;
        }
        let target = install.directory.join(&install.manifest.names[index]);
        if let Err(error) = (|| -> std::io::Result<()> {
            if target.try_exists()? {
                fs::remove_file(&target)?;
            }
            rename_file(&backup, &target)
        })() {
            errors.push(format!("{}: {error}", target.display()));
        }
    }
    ensure!(
        errors.is_empty(),
        "Не удалось полностью восстановить программу: {}. Резервные копии сохранены в {}",
        errors.join("; "),
        install.staging.display()
    );
    Ok(())
}
fn replace_pair(
    install: &Installation,
    mut rename: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<()> {
    let result = (|| -> Result<()> {
        for index in 0..2 {
            rename(
                &install.directory.join(&install.manifest.names[index]),
                &install.staging.join(format!("old-{index}")),
            )?;
        }
        for index in 0..2 {
            rename(
                &install.staging.join(format!("new-{index}")),
                &install.directory.join(&install.manifest.names[index]),
            )?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        rollback(install).with_context(|| format!("Ошибка замены: {error:#}"))?;
        return Err(error)
            .context("Не удалось установить обновление; прежние файлы восстановлены.");
    }
    Ok(())
}
fn rename_file(source: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match fs::rename(source, target) {
                Err(error)
                    if matches!(error.raw_os_error(), Some(5 | 32 | 33))
                        && std::time::Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(100))
                }
                result => return result,
            }
        }
    }
    #[cfg(not(windows))]
    fs::rename(source, target)
}
fn lock_directory() -> PathBuf {
    #[cfg(test)]
    {
        std::env::temp_dir().join(format!("krot-update-locks-test-{}", std::process::id()))
    }
    #[cfg(not(test))]
    {
        crate::config::default_config_path()
            .parent()
            .expect("default config has parent")
            .join("updates")
    }
}
async fn install_guard(directory: &Path, exclusive: bool, root: &Path) -> Result<File> {
    fs::create_dir_all(root)?;
    restrict_access(root)?;
    let key = hex::encode(Sha256::digest(directory.as_os_str().as_encoded_bytes()));
    let path = root.join(format!("{key}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    restrict_access(&path)?;
    let until = tokio::time::Instant::now()
        + if exclusive {
            LOCK_TIMEOUT
        } else {
            Duration::from_secs(10)
        };
    loop {
        let result = if exclusive {
            fs2::FileExt::try_lock_exclusive(&file)
        } else {
            fs2::FileExt::try_lock_shared(&file)
        };
        match result {
            Ok(()) => return Ok(file),
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {}
            Err(error) => {
                return Err(error).context("Не удалось заблокировать установку обновления.");
            }
        }
        ensure!(
            tokio::time::Instant::now() < until,
            "Обновление уже выполняется; дождитесь завершения и запустите КРОТ снова."
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
/// Hold only while acquiring process ownership, never for the lifetime of a GUI or daemon.
pub async fn startup_guard() -> Result<File> {
    let executable = std::env::current_exe()?
        .canonicalize()
        .context("Программа была обновлена; запустите КРОТ снова.")?;
    #[cfg(not(test))]
    startup_directory(&executable)?;
    #[cfg(target_os = "linux")]
    let before = fs::metadata("/proc/self/exe")?;
    #[cfg(not(target_os = "linux"))]
    let before = fs::metadata(&executable)?;
    let guard = install_guard(
        executable
            .parent()
            .context("Не найден каталог программы.")?,
        false,
        &lock_directory(),
    )
    .await?;
    let after =
        fs::metadata(&executable).context("Программа была обновлена; запустите КРОТ снова.")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            (before.dev(), before.ino()) == (after.dev(), after.ino()),
            "Программа была обновлена; запустите КРОТ снова."
        );
    }
    #[cfg(not(unix))]
    ensure!(
        before.len() == after.len() && before.modified()? == after.modified()?,
        "Программа была обновлена; запустите КРОТ снова."
    );
    Ok(guard)
}
fn restart(install: &Installation, skip_check: bool) -> Result<std::process::Child> {
    let mut command = Command::new(install.directory.join(&install.manifest.names[0]));
    command.arg("--config").arg(&install.manifest.config);
    if skip_check {
        command.arg("--skip-update-check");
    } else {
        command
            .arg("--update-ready")
            .arg(install.staging.join("ready.json"));
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    spawn_fresh_executable(&mut command)
        .context("Не удалось запустить КРОТ; запустите программу вручную.")
}
pub async fn apply_install(manifest: &Path) -> Result<()> {
    let helper = std::env::current_exe()?.canonicalize()?;
    let install = validate_install(manifest, &helper)?;
    let _transaction = install_guard(
        &install.directory,
        true,
        &lock_directory().join("transactions"),
    )
    .await?;
    let guard = install_guard(&install.directory, true, &lock_directory()).await?;
    // Recheck under the installation lock before stopping any running tunnels.
    let install = validate_install(manifest, &helper)?;
    let store = Store::new(&install.manifest.config)?;
    crate::background::stop_and_wait(&store).await?;
    if let Err(error) = replace_pair(&install, rename_file) {
        drop(guard);
        if (0..2).any(|index| install.staging.join(format!("old-{index}")).exists()) {
            return Err(error)
                .context("Откат не завершён; резервные копии сохранены. Запуск отменён.");
        }
        let recovery = restart(&install, true);
        return match recovery {
            Ok(_) => Err(error),
            Err(recovery) => {
                Err(error).context(format!("Не удалось открыть прежний КРОТ: {recovery:#}"))
            }
        };
    }
    let started = restart(&install, false);
    drop(guard);
    let mut owner = None;
    let mut process = None;
    let readiness = match started {
        Ok(mut spawned) => {
            let result =
                await_ready(&install, &mut spawned, &mut owner, Duration::from_secs(30)).await;
            process = Some(spawned);
            result
        }
        Err(error) => Err(error),
    };
    let readiness = match readiness {
        Ok(()) => {
            async {
                let snapshot = crate::background::Client::new(&store).snapshot().await?;
                ensure!(
                    snapshot.version.as_deref() == Some(install.manifest.version.as_str()),
                    "Фоновый КРОТ не подтвердил новую версию."
                );
                ensure!(
                    process
                        .as_mut()
                        .context("Новый процесс не запущен.")?
                        .try_wait()?
                        .is_none(),
                    "Новое окно завершилось до окончания проверки."
                );
                Ok(())
            }
            .await
        }
        Err(error) => Err(error),
    };
    if let Err(error) = readiness {
        let guard = install_guard(&install.directory, true, &lock_directory()).await?;
        if let Err(recovery) = restore_failed_restart(&install, &mut process, owner.as_ref()).await
        {
            return Err(error).context(format!("Автоматический откат невозможен: {recovery:#}. Закройте КРОТ; резервные копии old-0 и old-1 сохранены в {}", install.staging.display()));
        }
        drop(guard);
        restart(&install, true)
            .context("Прежние файлы восстановлены, но КРОТ нужно открыть вручную.")?;
        return Err(error).context("Новая версия не запустилась; прежние файлы восстановлены.");
    }
    // Windows keeps the running helper locked until the installer exits.
    let _ = fs::remove_dir_all(&install.staging);
    Ok(())
}

fn validate_package(path: &Path, helper: &Path) -> Result<(PathBuf, PackageManifest)> {
    ensure!(
        path.is_absolute() && path.file_name() == Some(std::ffi::OsStr::new("package.json")),
        "Некорректный путь плана установки."
    );
    regular_file(path)?;
    let staging = path
        .parent()
        .context("Не найден каталог обновления.")?
        .canonicalize()?;
    ensure!(
        path == staging.join("package.json")
            && helper == staging.join(helper_name())
            && staging
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".krot-update-")),
        "Установщик и план должны находиться в одном каталоге обновления."
    );
    let mut raw = Vec::new();
    File::open(path)?.take(16385).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 16384, "План установки слишком велик.");
    let manifest: PackageManifest = serde_json::from_slice(&raw)?;
    ensure!(
        version(&manifest.version)?.pre.is_empty()
            && manifest.name == package_name(&manifest.version)
            && manifest.size > 0
            && manifest.size <= MAX_ASSET
            && manifest.hash.len() == 64
            && manifest.config.is_absolute(),
        "Некорректный план установки."
    );
    Ok((staging, manifest))
}
/// msiexec rejects the verbatim prefix returned by Windows canonicalize (error 1619).
#[cfg(windows)]
fn msiexec_path(package: &Path) -> Result<PathBuf> {
    use std::ffi::OsString;
    use std::path::{Component, Prefix};

    let mut parts = package.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        bail!("Нет префикса пути установщика.");
    };
    let mut path = match prefix.kind() {
        Prefix::VerbatimDisk(drive) => OsString::from(format!("{}:", char::from(drive))),
        Prefix::VerbatimUNC(server, share) => {
            let mut unc = OsString::from(r"\\");
            unc.push(server);
            unc.push(r"\");
            unc.push(share);
            unc
        }
        _ => bail!("Неподдерживаемый путь установщика."),
    };
    path.push(parts.as_path());
    Ok(PathBuf::from(path))
}
/// Runs the release's Windows Installer package and waits for it. The package is held open
/// against changes from the check of its SHA-256 until Windows Installer has read it.
#[cfg(windows)]
fn install_package(package: &Path, manifest: &PackageManifest) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ: others may read the package, but nobody may write, rename or delete it.
    let held = OpenOptions::new()
        .read(true)
        .share_mode(0x0000_0001)
        .open(package)
        .context("Не удалось открыть скачанный установщик.")?;
    let (size, hash) = hash_reader(&held, manifest.size)?;
    ensure!(
        size == manifest.size && hash == manifest.hash,
        "Проверка SHA-256 установщика не пройдена; обновление отменено."
    );
    let path = msiexec_path(package)?;
    ensure!(
        path.is_absolute() && path.canonicalize()? == package,
        "Путь для Windows Installer не совпадает с путём проверенного пакета."
    );
    // Windows Installer asks for administrator rights itself and shows the package's name.
    let status = Command::new(crate::service::system_program("msiexec.exe"))
        .arg("/i")
        .arg(path)
        // The user already agreed in КРОТ. Wait for Finish before restarting the app.
        .args(["/qf", "/norestart", "KROT_UPDATE_FROM_APP=1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Не удалось запустить установщик Windows.")?;
    drop(held);
    match status.code() {
        Some(0) => Ok(()),
        Some(3010) => {
            bail!("Обновление установлено; перезагрузите компьютер, чтобы завершить его.")
        }
        Some(1602) => bail!("Установка обновления отменена."),
        code => bail!(
            "Установщик Windows завершился с кодом {}; прежняя версия сохранена.",
            code.map_or_else(|| "?".into(), |code| code.to_string())
        ),
    }
}
#[cfg(not(windows))]
fn install_package(_package: &Path, _manifest: &PackageManifest) -> Result<()> {
    bail!("Установщик есть только в Windows.")
}
#[cfg(windows)]
fn hash_reader(mut reader: impl Read, limit: u64) -> Result<(u64, String)> {
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        ensure!(
            size <= limit,
            "Файл обновления превышает допустимый размер."
        );
        digest.update(&buffer[..count]);
    }
    Ok((size, hex::encode(digest.finalize())))
}
/// Updates the installed copy: stops КРОТ, runs the package and starts КРОТ again. Windows
/// Installer rolls a failed installation back by itself, so the copy that starts afterwards
/// is either the new version or the previous one.
pub async fn apply_package(manifest: &Path) -> Result<()> {
    let helper = std::env::current_exe()?.canonicalize()?;
    let (staging, manifest) = validate_package(manifest, &helper)?;
    let directory = crate::service::install_dir().context("КРОТ больше не установлен.")?;
    ensure!(
        directory == manifest.directory,
        "План обновления относится к другой установке КРОТа."
    );
    let package = staging.join(&manifest.name);
    regular_file(&package)?;
    // The same locks as a file-by-file update, keyed like `startup_guard`: КРОТ does not start
    // from the installation while Windows Installer replaces it, nor does a second update.
    let locked = directory.canonicalize()?;
    let _transaction = install_guard(&locked, true, &lock_directory().join("transactions")).await?;
    let guard = install_guard(&locked, true, &lock_directory()).await?;
    let store = Store::new(&manifest.config)?;
    crate::background::stop_and_wait(&store).await?;
    let result = install_package(&package, &manifest);
    drop(guard);
    let _ = fs::remove_file(&package);
    let mut command = Command::new(directory.join(installed_names()[0]));
    command.arg("--config").arg(&manifest.config);
    if result.is_err() {
        command.arg("--skip-update-check");
    }
    let started = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    result?;
    started.context("Обновление установлено, но КРОТ нужно открыть вручную.")?;
    Ok(())
}

#[cfg(test)]
mod install_tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn msiexec_uses_ordinary_drive_and_unc_paths() {
        for (verbatim, ordinary) in [
            (r"\\?\C:\Новая папка\КРОТ.msi", r"C:\Новая папка\КРОТ.msi"),
            (r"\\?\UNC\сервер\файлы\КРОТ.msi", r"\\сервер\файлы\КРОТ.msi"),
        ] {
            assert_eq!(
                msiexec_path(Path::new(verbatim)).unwrap(),
                Path::new(ordinary)
            );
        }
    }
    fn prepared_package() -> PreparedUpdate {
        let staging = tempfile::Builder::new()
            .prefix(".krot-update-")
            .tempdir()
            .unwrap();
        let version = env!("CARGO_PKG_VERSION");
        fs::write(staging.path().join(helper_name()), b"helper").unwrap();
        atomic_json(
            &staging.path().join("package.json"),
            &PackageManifest {
                version: version.into(),
                config: staging.path().join("config.json"),
                directory: staging.path().join("KROT"),
                name: package_name(version),
                hash: hex::encode(Sha256::digest(b"msi")),
                size: 3,
            },
            None,
        )
        .unwrap();
        PreparedUpdate {
            staging,
            package: true,
        }
    }
    #[test]
    fn package_command_passes_a_valid_plan_from_the_temp_directory() {
        let prepared = prepared_package();
        let command = installer_command(&prepared).unwrap();
        let helper = Path::new(command.get_program()).canonicalize().unwrap();
        let mut args = command.get_args();
        assert_eq!(args.next().unwrap(), "apply-package");
        let path = Path::new(args.next().unwrap());
        let (staging, _) = validate_package(path, &helper).unwrap();
        assert_eq!(staging, prepared.staging.path().canonicalize().unwrap());
    }
    #[test]
    fn package_plan_rejects_a_helper_from_another_update() {
        let prepared = prepared_package();
        let other = prepared_package();
        let command = installer_command(&prepared).unwrap();
        let path = Path::new(command.get_args().nth(1).unwrap());
        let helper = other
            .staging
            .path()
            .join(helper_name())
            .canonicalize()
            .unwrap();
        assert!(validate_package(path, &helper).is_err());
    }
    pub(super) fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().canonicalize().unwrap().join(".krot-update-test");
        fs::create_dir(&stage).unwrap();
        for (i, name) in installed_names().iter().enumerate() {
            fs::write(dir.path().join(name), format!("old{i}")).unwrap();
            fs::write(stage.join(format!("new-{i}")), format!("new{i}")).unwrap();
        }
        let manifest = Manifest {
            version: env!("CARGO_PKG_VERSION").into(),
            config: dir.path().join("config.json"),
            names: installed_names().map(str::to_owned),
            hashes: [
                hex::encode(Sha256::digest(b"new0")),
                hex::encode(Sha256::digest(b"new1")),
            ],
            sizes: [4, 4],
        };
        let path = stage.join("manifest.json");
        atomic_json(&path, &manifest, None).unwrap();
        let helper = stage.join(helper_name());
        fs::write(&helper, b"helper").unwrap();
        (dir, path, helper)
    }
    #[test]
    fn installs_both_real_files() {
        let (dir, path, helper) = fixture();
        let install = validate_install(&path, &helper).unwrap();
        replace_pair(&install, |a, b| fs::rename(a, b)).unwrap();
        for (i, name) in installed_names().iter().enumerate() {
            assert_eq!(
                fs::read(dir.path().join(name)).unwrap(),
                format!("new{i}").as_bytes()
            );
            assert_eq!(
                fs::read(install.staging.join(format!("old-{i}"))).unwrap(),
                format!("old{i}").as_bytes()
            );
        }
    }
    #[test]
    fn failed_second_replacement_restores_both_originals() {
        let (dir, path, helper) = fixture();
        let install = validate_install(&path, &helper).unwrap();
        let mut calls = 0;
        let result = replace_pair(&install, |a, b| {
            calls += 1;
            if calls == 4 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "fixture",
                ))
            } else {
                fs::rename(a, b)
            }
        });
        assert!(result.is_err());
        for (i, name) in installed_names().iter().enumerate() {
            assert_eq!(
                fs::read(dir.path().join(name)).unwrap(),
                format!("old{i}").as_bytes()
            );
        }
    }
    #[test]
    fn manifest_cannot_change_other_paths_or_use_other_helper() {
        let (dir, path, helper) = fixture();
        assert!(validate_install(&path, &dir.path().join(helper_name())).is_err());
        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        raw["names"][0] = "../config.json".into();
        atomic_json(&path, &raw, None).unwrap();
        assert!(validate_install(&path, &helper).is_err());
    }
    #[test]
    fn corrupt_download_is_rejected_before_any_replacement() {
        let (dir, path, helper) = fixture();
        fs::write(path.parent().unwrap().join("new-1"), b"evil").unwrap();
        assert!(validate_install(&path, &helper).is_err());
        assert_eq!(
            fs::read(dir.path().join(installed_names()[0])).unwrap(),
            b"old0"
        );
    }
    #[cfg(unix)]
    #[test]
    fn staged_symlink_is_rejected() {
        let (_dir, path, helper) = fixture();
        let staged = path.parent().unwrap().join("new-1");
        fs::remove_file(&staged).unwrap();
        std::os::unix::fs::symlink("new-0", staged).unwrap();
        assert!(validate_install(&path, &helper).is_err());
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn response(
        status: u16,
        body: &[u8],
        declared: Option<usize>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/fixture", listener.local_addr().unwrap());
        let body = body.to_vec();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await;
            let header = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                declared.unwrap_or(body.len())
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        });
        (url, task)
    }
    #[tokio::test]
    async fn manual_check_finds_skipped_version_without_changing_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("config.json")).unwrap();
        skip_version(&store, "0.6.0").unwrap();
        let original = fs::read(store.sidecar(".updates.json")).unwrap();
        let client = client().unwrap();
        for manual in [false, true] {
            let (url, server) = response(
                200,
                br#"{"tag_name":"v0.6.0","draft":false,"prerelease":false,"assets":[]}"#,
                None,
            )
            .await;
            let result = fetch_release(&client, &url, "0.5.0", &store, manual)
                .await
                .unwrap();
            if manual {
                assert_eq!(result.unwrap().version, "0.6.0");
            } else {
                assert!(result.is_none());
            }
            server.await.unwrap();
        }
        assert_eq!(fs::read(store.sidecar(".updates.json")).unwrap(), original);
    }
    #[tokio::test]
    async fn network_statuses_and_size_limit() {
        let client = client().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().join("config.json")).unwrap();
        for (status, body, declared, expected) in [
            (404, b"private".as_slice(), None, 0),
            (403, b"rate limited".as_slice(), None, -1),
            (500, b"failed".as_slice(), None, -1),
            (200, b"malformed".as_slice(), None, -1),
            (200, b"".as_slice(), Some(MAX_METADATA + 1), -1),
            (
                200,
                b"{\"tag_name\":\"v0.6.0\",\"draft\":false,\"prerelease\":false,\"assets\":[]}"
                    .as_slice(),
                None,
                1,
            ),
        ] {
            let (url, server) = response(status, body, declared).await;
            let result = fetch_release(&client, &url, "0.5.0", &store, true).await;
            match expected {
                0 => assert!(result.unwrap().is_none()),
                1 => assert!(result.unwrap().is_some()),
                _ => assert!(result.is_err()),
            }
            server.await.unwrap();
        }
    }
    #[test]
    fn build_metadata_does_not_create_a_new_release() {
        let data = br#"{"tag_name":"v0.5.0+rebuilt","draft":false,"prerelease":false,"assets":[]}"#;
        assert!(parse_release(data, "0.5.0", None).unwrap().is_none());
    }
    #[tokio::test]
    async fn install_lock_serializes_startup_and_second_installer() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("locks");
        let first = install_guard(dir.path(), true, &root).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(120),
                install_guard(dir.path(), false, &root)
            )
            .await
            .is_err()
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(120),
                install_guard(dir.path(), true, &root)
            )
            .await
            .is_err()
        );
        drop(first);
        let shared = install_guard(dir.path(), false, &root).await.unwrap();
        let shared2 = install_guard(dir.path(), false, &root).await.unwrap();
        drop((shared, shared2));
        assert!(install_guard(dir.path(), true, &root).await.is_ok());
    }
}

#[cfg(test)]
mod download_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn driver_files_are_written_only_when_every_download_matches_its_pin() {
        use crate::divert::Component;
        async fn serve(
            bodies: Vec<&'static [u8]>,
        ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}/v1/", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let mut paths = Vec::new();
                for body in bodies {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut request = [0; 4096];
                    let read = stream.read(&mut request).await.unwrap();
                    let line = String::from_utf8_lossy(&request[..read]);
                    paths.push(line.split(' ').nth(1).unwrap_or_default().to_owned());
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                }
                paths
            });
            (base, server)
        }
        let sha = |data: &[u8]| -> &'static str { hex::encode(Sha256::digest(data)).leak() };
        let library = Component {
            name: "WinDivert.dll",
            sha256: sha(b"library"),
            size: 7,
        };
        let driver = Component {
            name: "WinDivert64.sys",
            sha256: sha(b"driver"),
            size: 6,
        };
        let client = client().unwrap();
        let directory = tempfile::tempdir().unwrap();

        // The second file is wrong: the first must not be left behind either.
        let (base, server) = serve(vec![b"library", b"forged"]).await;
        let result =
            fetch_components_from(&client, &base, directory.path(), &[&library, &driver]).await;
        assert!(result.unwrap_err().to_string().contains("WinDivert64.sys"));
        server.await.unwrap();
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

        // A longer body is refused by size before it is hashed.
        let (base, server) = serve(vec![b"library and more"]).await;
        assert!(
            fetch_components_from(&client, &base, directory.path(), &[&library])
                .await
                .is_err()
        );
        server.abort();
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

        fs::write(directory.path().join("WinDivert.dll"), b"stale").unwrap();
        let (base, server) = serve(vec![b"library", b"driver"]).await;
        fetch_components_from(&client, &base, directory.path(), &[&library, &driver])
            .await
            .unwrap();
        assert_eq!(
            server.await.unwrap(),
            ["/v1/WinDivert.dll", "/v1/WinDivert64.sys"]
        );
        assert_eq!(
            fs::read(directory.path().join("WinDivert.dll")).unwrap(),
            b"library"
        );
        assert_eq!(
            fs::read(directory.path().join("WinDivert64.sys")).unwrap(),
            b"driver"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }
    #[tokio::test]
    async fn real_download_rejects_bad_digest_and_size_and_writes_verified_file() {
        let dir = tempfile::tempdir().unwrap();
        let client = client().unwrap();
        for (index, size, digest, success) in [
            (0, 4, "bad".to_string(), false),
            (1, 5, hex::encode(Sha256::digest(b"data")), false),
            (2, 4, hex::encode(Sha256::digest(b"data")), true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata",
                    )
                    .await
                    .unwrap();
            });
            let response = client
                .get(format!("http://{address}/"))
                .send()
                .await
                .unwrap();
            let asset = Asset {
                name: "krot-linux-x64".into(),
                browser_download_url:
                    "https://github.com/Dudod1n/KPOT/releases/download/v1.0.0/krot-linux-x64".into(),
                size,
                digest: Some(format!(
                    "sha256:{}",
                    if digest == "bad" {
                        "a".repeat(64)
                    } else {
                        digest
                    }
                )),
            };
            let path = dir.path().join(index.to_string());
            let result = write_download(response, &asset, &path).await;
            assert_eq!(result.is_ok(), success);
            if success {
                assert_eq!(fs::read(path).unwrap(), b"data");
            }
            server.await.unwrap();
        }
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    #[test]
    fn startup_rejects_staged_backups_even_with_a_known_binary_name() {
        assert!(startup_directory(Path::new("/opt/krot/.krot-update-x/old-0")).is_err());
        assert!(startup_directory(Path::new("/opt/krot/.krot-update-x/krot")).is_err());
        assert!(startup_directory(Path::new("/opt/krot/unrelated")).is_err());
        assert_eq!(
            startup_directory(&Path::new("/opt/krot").join(installed_names()[0])).unwrap(),
            Path::new("/opt/krot")
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn readiness_checks_identity_version_config_and_malformed_data() {
        let (_dir, path, helper) = super::install_tests::fixture();
        let install = validate_install(&path, &helper).unwrap();
        for case in ["valid", "pid", "version", "config", "owner", "malformed"] {
            // The child must outlive the check however slow the machine is; it is killed below.
            let mut child = Command::new("/bin/sh")
                .args(["-c", "sleep 30"])
                .spawn()
                .unwrap();
            let ack = Readiness {
                pid: child.id(),
                version: install.manifest.version.clone(),
                config: install.manifest.config.clone(),
                owner: Some(
                    serde_json::from_value(
                        serde_json::json!({"port":12345,"token":"a".repeat(64)}),
                    )
                    .unwrap(),
                ),
                ready: true,
            };
            let mut raw = serde_json::to_value(ack).unwrap();
            match case {
                "pid" => raw["pid"] = 0.into(),
                "version" => raw["version"] = "99.0.0".into(),
                "config" => raw["config"] = "/wrong/config".into(),
                "owner" => raw["owner"] = serde_json::Value::Null,
                _ => {}
            }
            let ready = install.staging.join("ready.json");
            atomic_json(&ready, &raw, None).unwrap();
            if case == "malformed" {
                fs::write(&ready, b"broken").unwrap();
            }
            let mut owner = None;
            assert_eq!(
                await_ready(&install, &mut child, &mut owner, Duration::from_secs(1))
                    .await
                    .is_ok(),
                case == "valid"
            );
            let _ = child.kill();
            child.wait().unwrap();
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn occupied_daemon_keeps_backups_and_new_files() {
        let (_dir, path, helper) = super::install_tests::fixture();
        let install = validate_install(&path, &helper).unwrap();
        replace_pair(&install, rename_file).unwrap();
        let store = Store::new(&install.manifest.config).unwrap();
        let lease = store.lock().unwrap();
        assert!(
            restore_failed_restart(&install, &mut None, None)
                .await
                .is_err()
        );
        assert_eq!(fs::read(install.staging.join("old-0")).unwrap(), b"old0");
        assert_eq!(
            fs::read(install.directory.join(installed_names()[0])).unwrap(),
            b"new0"
        );
        drop(lease);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_waits_until_the_executable_is_no_longer_open_for_writing() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("script");
        let mut file = File::create(&script).unwrap();
        file.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
        file.flush().unwrap();
        executable_permissions(&script).unwrap();
        // The open write descriptor plays the part of one inherited by a concurrent fork.
        let busy = Command::new(&script).spawn().unwrap_err();
        assert_eq!(busy.kind(), std::io::ErrorKind::ExecutableFileBusy);
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(file);
        });
        let mut child = spawn_fresh_executable(&mut Command::new(&script)).unwrap();
        assert!(child.wait().unwrap().success());
        writer.join().unwrap();
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn successful_spawn_with_early_exit_is_not_a_successful_update() {
        let (dir, path, helper) = super::install_tests::fixture();
        let install = validate_install(&path, &helper).unwrap();
        fs::write(install.staging.join("new-0"), b"#!/bin/sh\nexit 127\n").unwrap();
        executable_permissions(&install.staging.join("new-0")).unwrap();
        replace_pair(&install, rename_file).unwrap();
        let mut child = restart(&install, false).unwrap();
        let mut owner = None;
        assert!(
            await_ready(&install, &mut child, &mut owner, Duration::from_secs(2))
                .await
                .is_err()
        );
        rollback(&install).unwrap();
        assert_eq!(
            fs::read(dir.path().join(installed_names()[0])).unwrap(),
            b"old0"
        );
        assert_eq!(
            fs::read(dir.path().join(installed_names()[1])).unwrap(),
            b"old1"
        );
    }
}

fn startup_directory(path: &Path) -> Result<&Path> {
    installation_names(path)?;
    ensure!(
        !path.ancestors().any(|part| part
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(".krot-update-"))),
        "Нельзя запускать КРОТ из каталога обновления или резервной копии. Запустите программу из каталога установки."
    );
    path.parent().context("Не найден каталог программы.")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Readiness {
    pid: u32,
    version: String,
    config: PathBuf,
    owner: Option<crate::background::Owner>,
    ready: bool,
}
pub(crate) fn acknowledge_startup(path: &Path, store: &Store, ready: bool) -> Result<()> {
    let executable = std::env::current_exe()?.canonicalize()?;
    let directory = startup_directory(&executable)?;
    let staging = path
        .parent()
        .context("Не найден каталог подтверждения обновления.")?
        .canonicalize()?;
    ensure!(
        path == staging.join("ready.json")
            && staging.parent() == Some(directory)
            && staging
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".krot-update-")),
        "Некорректный путь подтверждения обновления."
    );
    atomic_json(
        path,
        &Readiness {
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").into(),
            config: store.path.clone(),
            owner: Some(
                crate::background::observe_owner(store)?
                    .context("Фоновый процесс не подтвердил владение конфигурацией.")?,
            ),
            ready,
        },
        Some(4096),
    )
}
fn read_ready(install: &Installation, pid: u32) -> Result<Option<Readiness>> {
    let path = install.staging.join("ready.json");
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    regular_file(&path)?;
    let mut data = Vec::new();
    file.take(4097).read_to_end(&mut data)?;
    ensure!(data.len() <= 4096, "Подтверждение запуска слишком велико.");
    let ack: Readiness =
        serde_json::from_slice(&data).context("Некорректное подтверждение запуска обновления.")?;
    ensure!(
        ack.pid == pid
            && ack.version == install.manifest.version
            && ack.config == install.manifest.config,
        "Подтверждение запуска относится к другому процессу, версии или конфигурации."
    );
    ensure!(
        !ack.ready || ack.owner.is_some(),
        "Подтверждение готовности не содержит владельца фонового процесса."
    );
    Ok(Some(ack))
}
async fn await_ready(
    install: &Installation,
    child: &mut std::process::Child,
    owner: &mut Option<crate::background::Owner>,
    timeout: Duration,
) -> Result<()> {
    let until = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(ack) = read_ready(install, child.id())? {
            *owner = ack.owner;
            ensure!(
                child.try_wait()?.is_none(),
                "Обновлённый КРОТ завершился во время запуска."
            );
            if ack.ready {
                return Ok(());
            }
        }
        ensure!(
            child.try_wait()?.is_none(),
            "Обновлённый КРОТ завершился до подтверждения готовности."
        );
        ensure!(
            tokio::time::Instant::now() < until,
            "Обновлённый КРОТ не подтвердил готовность вовремя."
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
async fn restore_failed_restart(
    install: &Installation,
    child: &mut Option<std::process::Child>,
    owner: Option<&crate::background::Owner>,
) -> Result<()> {
    let store = Store::new(&install.manifest.config)?;
    if owner.is_some() {
        crate::background::stop_selected_and_wait(&store, owner).await?;
    }
    if let Some(child) = child {
        let until = tokio::time::Instant::now() + Duration::from_secs(3);
        while child.try_wait()?.is_none() {
            ensure!(
                tokio::time::Instant::now() < until,
                "Новый процесс ещё работает. Закройте его перед восстановлением резервных копий."
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let ui = Store::new(store.sidecar(".ui"))?;
    let _daemon = crate::background::try_lease(&store)?
        .context("Фоновый процесс занят; автоматический откат отменён.")?;
    let _window = crate::background::try_lease(&ui)?
        .context("Окно ещё открыто; автоматический откат отменён.")?;
    rollback(install)
}
