#![cfg(windows)]
//! Tasks of the Windows Task Scheduler through the real `schtasks.exe`.
//!
//! The tests change the system scheduler, the user's `Run` key, local accounts and, for the part
//! that runs as a standard user, the UAC policy, so they run only with `CI=true`: the
//! hosted runner is a disposable administrator account. Elsewhere they are skipped and leave
//! the user's tasks alone.
use krot::{
    autostart,
    config::{Config, Store},
    tasks::{self, Kind},
};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

fn schtasks(arguments: &[&str]) -> Output {
    Command::new("schtasks.exe")
        .args(arguments)
        .output()
        .expect("schtasks.exe starts")
}

/// `schtasks` prints XML in UTF-16 or in the console code page.
fn text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes.len().is_multiple_of(2) && bytes.contains(&0) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// Names of every task that starts with `prefix`, if the scheduler lists them.
fn query(prefix: &str) -> Option<Vec<String>> {
    let output = Command::new("schtasks.exe")
        .args(["/query", "/fo", "csv", "/nh"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let names = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('"')?.split('"').next())
        .filter(|name| {
            name.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
        .map(str::to_owned)
        .collect();
    Some(names)
}

fn listed(prefix: &str) -> Vec<String> {
    query(prefix).expect("schtasks /query lists the tasks")
}

fn name(config: &Path) -> String {
    autostart::registration(config).unwrap().1
}

fn prefix(config: &Path, kind: &str) -> String {
    format!("\\{}-{kind}-", name(config))
}

/// Standard output followed by standard error.
fn combined(output: &Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

/// Runs `program` with `config` and returns its success and output.
fn krot(
    program: &Path,
    config: &Path,
    arguments: &[&str],
    environment: &[(&str, &Path)],
) -> (bool, String) {
    let child = Command::new(program)
        .arg("--config")
        .arg(config)
        .args(arguments)
        .envs(environment.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child, &format!("{} {arguments:?}", program.display()))
}

/// Waits for `child` and returns its success and output. Threads read its pipes, so a long
/// output never blocks it. A program that does not finish in two minutes, for example one
/// that waits for an elevation prompt, is ended and fails the test.
fn finish(mut child: std::process::Child, what: &str) -> (bool, String) {
    use std::io::Read;
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = read(child.stdout.take().map(|pipe| Box::new(pipe) as _));
    let stderr = read(child.stderr.take().map(|pipe| Box::new(pipe) as _));
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("{what} did not finish");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let output = Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    };
    (status.success(), combined(&output))
}

fn cli(config: &Path, arguments: &[&str]) -> (bool, String) {
    krot(
        env!("CARGO_BIN_EXE_krot-cli").as_ref(),
        config,
        arguments,
        &[],
    )
}

fn ci() -> bool {
    let ci = std::env::var("CI").as_deref() == Ok("true");
    if !ci {
        eprintln!("Skipped: the test changes the Task Scheduler and runs only with CI=true.");
    }
    ci
}

const RUN_KEY: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";

fn run_key(config: &Path) -> bool {
    Command::new("reg.exe")
        .args(["query", RUN_KEY, "/v", &name(config)])
        .output()
        .unwrap()
        .status
        .success()
}

/// Removes every task and `Run` entry of the test configurations, also after a failure.
/// It never panics: a panic while the test unwinds would abort before the rest is removed.
struct Cleanup(Vec<String>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for name in &self.0 {
            for task in query(&format!("\\{name}-")).unwrap_or_default() {
                let _ = Command::new("schtasks.exe")
                    .args(["/delete", "/tn", &task, "/f"])
                    .output();
            }
            let _ = Command::new("reg.exe")
                .args(["delete", RUN_KEY, "/v", name, "/f"])
                .output();
        }
    }
}

fn store(path: PathBuf) -> PathBuf {
    let store = Store::new(path).unwrap();
    store.save(&Config::default()).unwrap();
    store.path
}

#[test]
fn tasks_are_registered_found_and_removed_through_the_real_scheduler() {
    if !ci() {
        return;
    }
    assert!(tasks::elevated(), "The CI runner runs as an administrator");
    let temp = tempfile::tempdir().unwrap();
    let first = store(temp.path().join("first").join("config.json"));
    let second = store(temp.path().join("second").join("config.json"));
    let cleanup = Cleanup(vec![name(&first), name(&second)]);
    let divert = prefix(&first, "divert");
    assert!(listed(&divert).is_empty());

    // Remembering is off until the user turns it on.
    assert!(!tasks::remembering(&first));
    let (ok, printed) = cli(&first, &["elevation", "status"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("выключен"), "{printed}");

    // `register` creates the task of this copy with its command and user.
    tasks::register(&first, Kind::Divert).unwrap();
    assert!(tasks::registered(&first, Kind::Divert, false).unwrap());
    assert!(tasks::registered(&first, Kind::Divert, true).unwrap());
    let names = listed(&divert);
    assert_eq!(names.len(), 1, "{names:?}");
    let output = schtasks(&["/query", "/tn", &names[0], "/xml"]);
    assert!(output.status.success());
    let xml = text(&output.stdout).to_lowercase();
    let program = tasks::program().unwrap();
    let program = program.to_str().unwrap().to_lowercase();
    assert!(
        xml.contains(&format!("<command>{program}</command>")),
        "{xml}"
    );
    assert!(
        xml.contains(&first.to_str().unwrap().to_lowercase()),
        "{xml}"
    );
    assert!(xml.contains("divert</arguments>"), "{xml}");
    assert!(
        xml.contains("<runlevel>highestavailable</runlevel>"),
        "{xml}"
    );
    let sid = tasks::user_sid().unwrap().to_lowercase();
    let user = std::env::var("USERNAME").unwrap().to_lowercase();
    assert!(
        xml.contains(&format!("<userid>{sid}</userid>")) || xml.contains(&user),
        "{xml}"
    );

    // A second registration replaces the task instead of adding one.
    tasks::register(&first, Kind::Divert).unwrap();
    assert_eq!(listed(&divert), names);

    // Another configuration has a task of its own, and removing it leaves the first.
    tasks::register(&second, Kind::Divert).unwrap();
    assert_eq!(listed(&prefix(&second, "divert")).len(), 1);
    assert_eq!(listed(&divert), names);
    tasks::unregister(&second, Kind::Divert, false).unwrap();
    assert!(!tasks::registered(&second, Kind::Divert, true).unwrap());
    assert_eq!(listed(&divert), names);

    // Another copy of КРОТ (the windowed program next to krot-cli) replaces the task of
    // this one, which no longer takes it for its own.
    let (ok, printed) = cli(&first, &["elevation", "enable"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("включён"), "{printed}");
    assert!(tasks::remembering(&first));
    let copies = listed(&divert);
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert_ne!(copies, names);
    assert!(!tasks::registered(&first, Kind::Divert, false).unwrap());
    assert!(tasks::registered(&first, Kind::Divert, true).unwrap());
    let (ok, printed) = cli(&first, &["elevation", "status"]);
    assert!(ok && printed.contains("включён"), "{printed}");

    // Turning remembering off removes the task and the choice.
    let (ok, printed) = cli(&first, &["elevation", "disable"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("выключен"), "{printed}");
    assert!(!printed.contains("осталось"), "{printed}");
    assert!(!tasks::remembering(&first));
    assert!(!tasks::registered(&first, Kind::Divert, true).unwrap());
    assert!(listed(&divert).is_empty());

    // An elevated КРОТ turns autostart on through the Run key only, and replaces a logon task
    // that an older elevated КРОТ registered: one way of starting at logon.
    let logon = prefix(&second, "logon");
    tasks::register(&second, Kind::Logon).unwrap();
    assert_eq!(listed(&logon).len(), 1);
    let (ok, printed) = cli(&second, &["autostart", "enable"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("включён"), "{printed}");
    assert!(listed(&logon).is_empty());
    assert!(run_key(&second));
    // The elevated background leaves the move to a logon task to the user's own КРОТ.
    autostart::migrate(&second);
    assert!(listed(&logon).is_empty());
    assert!(run_key(&second));
    let (ok, printed) = cli(&second, &["autostart", "disable"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("выключен"), "{printed}");
    assert!(!run_key(&second));
    assert!(listed(&logon).is_empty());

    drop(cleanup);
    for config in [&first, &second] {
        let left = listed(&format!("\\{}-", name(config)));
        assert!(left.is_empty(), "{left:?}");
        assert!(!run_key(config));
    }
}

/// Runs `krot-cli` where it cannot start any other process, `schtasks.exe` included: a job
/// that allows one active process stands for a Task Scheduler that is not available.
fn without_scheduler(config: &Path, arguments: &[&str]) -> (bool, String) {
    use std::os::windows::{io::AsRawHandle, process::CommandExt};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First,
                Thread32Next,
            },
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JobObjectExtendedLimitInformation, SetInformationJobObject,
            },
            Threading::{
                CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
            },
        },
    };
    /// Closing the job ends the processes in it.
    struct Job(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is owned here.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    // SAFETY: an unnamed job; the limits are a plain structure of the size passed.
    let job = unsafe {
        let job = Job(CreateJobObjectW(std::ptr::null(), std::ptr::null()));
        assert!(!job.0.is_null(), "{}", std::io::Error::last_os_error());
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        assert!(
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) != 0,
            "{}",
            std::io::Error::last_os_error()
        );
        job
    };
    // The process joins the job before its first instruction, so it never starts a child.
    let mut child = Command::new(env!("CARGO_BIN_EXE_krot-cli"))
        .arg("--config")
        .arg(config)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW)
        .spawn()
        .unwrap();
    // SAFETY: the handles are valid and closed here; the entry has the declared size.
    unsafe {
        if AssignProcessToJobObject(job.0, child.as_raw_handle()) == 0 {
            let error = std::io::Error::last_os_error();
            let _ = child.kill();
            panic!("{error}");
        }
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        assert!(snapshot != INVALID_HANDLE_VALUE);
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = size_of::<THREADENTRY32>() as u32;
        let mut more = Thread32First(snapshot, &mut entry) != 0;
        let mut resumed = 0;
        while more {
            if entry.th32OwnerProcessID == child.id() {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                assert!(!thread.is_null(), "{}", std::io::Error::last_os_error());
                assert_ne!(ResumeThread(thread), u32::MAX);
                CloseHandle(thread);
                resumed += 1;
            }
            more = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        assert_eq!(resumed, 1, "The suspended process has one thread");
    }
    finish(
        child,
        &format!("krot-cli {arguments:?} without the Task Scheduler"),
    )
}

#[test]
fn the_elevated_task_definition_and_the_autostart_status_need_no_user_environment() {
    if !ci() {
        return;
    }
    assert!(tasks::elevated(), "The CI runner runs as an administrator");
    let temp = tempfile::tempdir().unwrap();
    let config = store(temp.path().join("environment").join("config.json"));
    let cleanup = Cleanup(vec![name(&config)]);
    let divert = prefix(&config, "divert");

    // An elevated process writes the task definition into the system temporary directory, not
    // into the user's one, which programs without administrator rights could change.
    let missing = temp.path().join("missing");
    let (ok, printed) = krot(
        env!("CARGO_BIN_EXE_krot-cli").as_ref(),
        &config,
        &["elevation", "enable"],
        &[("TMP", &missing), ("TEMP", &missing)],
    );
    assert!(ok, "{printed}");
    assert!(printed.contains("включён"), "{printed}");
    assert_eq!(listed(&divert).len(), 1);
    let (ok, printed) = cli(&config, &["elevation", "disable"]);
    assert!(ok && printed.contains("выключен"), "{printed}");
    assert!(listed(&divert).is_empty());

    // Without the Task Scheduler autostart works through the Run key alone, and its status
    // tells whether the Run key is there instead of failing.
    let (ok, printed) = without_scheduler(&config, &["autostart", "status"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("выключен"), "{printed}");
    let (ok, printed) = without_scheduler(&config, &["autostart", "enable"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("включён"), "{printed}");
    assert!(run_key(&config));
    let (ok, printed) = without_scheduler(&config, &["autostart", "disable"]);
    assert!(ok, "{printed}");
    assert!(printed.contains("выключен"), "{printed}");
    assert!(!run_key(&config));

    drop(cleanup);
    assert!(listed(&format!("\\{}-", name(&config))).is_empty());
    assert!(!run_key(&config));
}

/// A batch logon need not give a split token. Use it only for enable, then sign the same
/// local administrator in with Start-Process -Credential for status and disable.
const FILTERED_ADMIN: &str = r#"
param($Program, $Config, $Sid, [switch]$Elevated)
$ErrorActionPreference = 'Stop'
$done = Join-Path $PSScriptRoot 'done'
if (-not $Program) {
    $name = $env:KROT_TEST_TASK
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" "{1}" "{2}" "{3}" -Elevated' -f $PSCommandPath, $env:KROT_TEST_PROGRAM, $env:KROT_TEST_CONFIG, $env:KROT_TEST_SID
    $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument $arguments -WorkingDirectory $PSScriptRoot
    $user = "$env:COMPUTERNAME\$env:KROT_TEST_USER"
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 90)
    Register-ScheduledTask -TaskName $name -Action $action -User $user -Password $env:KROT_TEST_PASSWORD -RunLevel Highest -Settings $settings | Out-Null
    try {
        Start-ScheduledTask -TaskName $name
        $timer = [Diagnostics.Stopwatch]::StartNew()
        # The script writes done before PowerShell exits. Wait for the scheduler as well.
        while (-not (Test-Path -LiteralPath $done) -or (Get-ScheduledTask -TaskName $name).State -ne 'Ready') {
            if ($timer.Elapsed.TotalSeconds -gt 95) {
                $result = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
                throw "Elevated administrator task did not finish (LastTaskResult=$result)"
            }
            Start-Sleep -Milliseconds 200
        }
    } catch {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        throw
    }
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    return
}

try {
    $env:TEMP = $env:TMP = $PSScriptRoot
    Add-Type -Name Token -Namespace Krot -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError=true)]
public static extern bool GetTokenInformation(System.IntPtr token, int info, out int value, int size, out int length);
'@
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $type = $length = 0
    # For the interactive logon, TokenElevationType (18) must be TokenElevationTypeLimited (3).
    if (-not [Krot.Token]::GetTokenInformation($identity.Token, 18, [ref]$type, 4, [ref]$length)) {
        throw 'GetTokenInformation failed'
    }
    $admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($identity.User.Value -ne $Sid -or $admin -ne $Elevated.IsPresent -or (-not $Elevated -and $type -ne 3)) {
        throw "Unexpected token (expected elevated=$Elevated, same SID=$($identity.User.Value -eq $Sid), admin=$admin, TokenElevationType=$type)"
    }
    $actions = if ($Elevated) { 'enable' } else { 'status', 'disable' }
    foreach ($action in $actions) {
        $start = [Diagnostics.ProcessStartInfo]::new($Program, ('--config "{0}" elevation {1}' -f $Config, $action))
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $start.RedirectStandardError = $true
        $start.StandardOutputEncoding = $start.StandardErrorEncoding = [Text.Encoding]::UTF8
        $process = [Diagnostics.Process]::Start($start)
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            [IO.File]::WriteAllText("$PSScriptRoot\$action", 'Timed out')
            continue
        }
        [IO.File]::WriteAllText("$PSScriptRoot\$action", "$($process.ExitCode)`n$($stdout.Result)$($stderr.Result)")
    }
} catch {
    [IO.File]::WriteAllText("$PSScriptRoot\error", $_.ToString())
} finally {
    if ($Elevated) { [IO.File]::WriteAllText($done, '') }
}
"#;

#[test]
fn the_filtered_administrator_sees_the_elevated_task_and_cannot_silently_leave_it_behind() {
    use std::{fs, io::Write};
    if !ci() {
        return;
    }
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted"),
        "Creating a local administrator requires a disposable hosted runner"
    );
    assert!(tasks::elevated(), "The CI runner runs as an administrator");
    let policy = Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "/v",
            "EnableLUA",
        ])
        .output()
        .unwrap();
    assert!(
        policy.status.success() && combined(&policy).split_whitespace().last() == Some("0x1"),
        "Expected EnableLUA=1: {}",
        combined(&policy)
    );

    // The probe's creation time predates every process of this temporary account.
    let probe = scripts();
    let workspace = Workspace::create(Account::Administrator);
    let config = store(workspace.config.clone());
    let directory = config.parent().unwrap();
    let cleanup = Cleanup(vec![name(&config)]);
    let all = format!("\\{}-", name(&config));
    let divert = prefix(&config, "divert");

    let script = directory.join("filtered.ps1");
    fs::write(&script, FILTERED_ADMIN).unwrap();
    let output = powershell(
        directory,
        "filtered.ps1",
        &workspace.user.name,
        &[
            ("KROT_TEST_PASSWORD", workspace.user.password.as_ref()),
            (
                "KROT_TEST_TASK",
                format!("{}-enable", name(&config)).as_ref(),
            ),
            ("KROT_TEST_PROGRAM", workspace.program.as_os_str()),
            ("KROT_TEST_CONFIG", config.as_os_str()),
            ("KROT_TEST_SID", workspace.user.sid.as_ref()),
        ],
    );
    assert!(output.status.success(), "{}", combined(&output));
    if let Ok(error) = fs::read_to_string(directory.join("error")) {
        panic!("{error}");
    }
    let enable = fs::read_to_string(directory.join("enable")).unwrap();
    assert!(
        enable.starts_with("0\n") && enable.contains("включён"),
        "{enable}"
    );
    let before = listed(&divert);
    // The test runner is a different administrator from the one in both tokens.
    let marker = Store::new(&config).unwrap().sidecar(".elevation-on");
    let choice = fs::read(&marker).unwrap();
    assert_eq!(before.len(), 1, "{before:?}");

    let (ok, printed) = workspace.user.run(
        directory,
        Path::new("powershell.exe"),
        &[
            "-NoProfile".as_ref(),
            "-NonInteractive".as_ref(),
            "-ExecutionPolicy".as_ref(),
            "Bypass".as_ref(),
            "-File".as_ref(),
            script.as_os_str(),
            workspace.program.as_os_str(),
            config.as_os_str(),
            workspace.user.sid.as_ref(),
        ],
    );
    let error = fs::read_to_string(directory.join("error")).ok();
    let status = fs::read_to_string(directory.join("status")).unwrap_or_default();
    let disable = fs::read_to_string(directory.join("disable")).unwrap_or_default();
    let after = listed(&divert);
    let remembered = marker.try_exists().unwrap();
    let report = format!(
        "EnableLUA=1, same SID, TokenElevationTypeLimited\nenable: {enable}\n\
         Divert tasks before status: {}, marker present\n\
         status: {status}\ndisable: {disable}\n\
         Divert tasks after disable: {}, remembered: {remembered}",
        before.len(),
        after.len()
    );
    // Keep both answers in the CI log even when libtest hides a passing test's output.
    if ok && error.is_none() {
        writeln!(std::io::stderr(), "Scheduler #143: {report}").unwrap();
    }
    if remembered {
        assert!(fs::read(&marker).unwrap() == choice);
    }
    drop(cleanup);
    let (account, sid) = (workspace.user.name.clone(), workspace.user.sid.clone());
    drop(workspace);
    assert!(listed(&all).is_empty());
    let output = powershell(
        probe.path(),
        "admin-left.ps1",
        &account,
        &[("KROT_TEST_SID", sid.as_ref())],
    );
    assert!(output.status.success(), "{}", combined(&output));
    // Windows may cache this interactive logon on the disposable runner. Standard
    // users store autostart in their Run key, so their profile must always be gone.
    match String::from_utf8_lossy(&output.stdout).trim() {
        "clean" => {}
        "loaded" => writeln!(
            std::io::stderr(),
            "::warning::The deleted test administrator's profile is still loaded in Windows"
        )
        .unwrap(),
        _ => panic!("Unexpected cleanup result: {}", combined(&output)),
    }
    assert!(ok, "{printed}");
    if let Some(error) = error {
        panic!("{error}");
    }
    assert!(
        status.starts_with("0\n") && status.contains("включён"),
        "{report}"
    );
    if disable.starts_with("0\n") {
        assert!(
            disable.contains("выключен") && after.is_empty() && !remembered,
            "{report}"
        );
    } else {
        assert!(
            disable.contains("задани") && after == before && remembered,
            "{report}"
        );
    }
}

/// PowerShell scripts for the temporary account. Values come in environment variables.
const SCRIPTS: [(&str, &str); 5] = [
    (
        "create.ps1",
        r#"$ErrorActionPreference = 'Stop'
if ($env:KROT_TEST_ADMIN -ne '1') {
    $policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $values = Get-ItemProperty -Path $policy
    [Console]::Error.WriteLine("EnableLUA=$($values.EnableLUA) ConsentPromptBehaviorUser=$($values.ConsentPromptBehaviorUser)")
    $consent = if ($null -eq $values.ConsentPromptBehaviorUser) { 'absent' } else { [string]$values.ConsentPromptBehaviorUser }
    Write-Output "consent=$consent"
    # Elevation requests of standard users are denied at once: nobody would answer a prompt.
    Set-ItemProperty -Path $policy -Name ConsentPromptBehaviorUser -Value 0 -Type DWord
}
$password = ConvertTo-SecureString $env:KROT_TEST_PASSWORD -AsPlainText -Force
$user = New-LocalUser -Name $env:KROT_TEST_USER -Password $password -PasswordNeverExpires -AccountNeverExpires -Description 'KROT scheduler test'
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
if ($env:KROT_TEST_ADMIN -eq '1') { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user }
Write-Output "sid=$($user.SID.Value)"
"#,
    ),
    (
        "run.ps1",
        r#"$ErrorActionPreference = 'Stop'
try {
    $password = ConvertTo-SecureString $env:KROT_TEST_PASSWORD -AsPlainText -Force
    $credential = New-Object System.Management.Automation.PSCredential ("$env:COMPUTERNAME\$env:KROT_TEST_USER", $password)
    $process = Start-Process -FilePath $env:KROT_TEST_PROGRAM -ArgumentList $env:KROT_TEST_ARGUMENTS -Credential $credential -LoadUserProfile -WorkingDirectory $env:KROT_TEST_DIRECTORY -RedirectStandardOutput $env:KROT_TEST_STDOUT -RedirectStandardError $env:KROT_TEST_STDERR -PassThru
} catch {
    [Console]::Error.WriteLine($_)
    exit 200
}
$null = $process.Handle
if (-not $process.WaitForExit(120000)) {
    $process.Kill()
    exit 201
}
exit $process.ExitCode
"#,
    ),
    (
        "remove.ps1",
        r#"$name = $env:KROT_TEST_USER
$failed = @()
& taskkill.exe /f /fi "USERNAME eq $name" 2>&1 | Out-Null
$user = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
if ($user) {
    $sid = $user.SID.Value
    for ($i = 0; $i -lt 30; $i++) {
        $profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")
        if ($profiles.Count -eq 0) { break }
        try { $profiles | Remove-CimInstance -ErrorAction Stop; break } catch { Start-Sleep -Seconds 1 }
    }
    if (@(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'").Count -gt 0) { $failed += "profile of $name" }
    try { Remove-LocalUser -Name $name -ErrorAction Stop } catch { $failed += "account ${name}: $_" }
}
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
try {
    if ($env:KROT_TEST_CONSENT -eq 'absent') {
        Remove-ItemProperty -Path $policy -Name ConsentPromptBehaviorUser -ErrorAction Stop
    } elseif ($env:KROT_TEST_CONSENT) {
        Set-ItemProperty -Path $policy -Name ConsentPromptBehaviorUser -Value ([int]$env:KROT_TEST_CONSENT) -Type DWord -ErrorAction Stop
    }
} catch { $failed += "UAC policy: $_" }
if ($failed.Count -gt 0) { [Console]::Error.WriteLine(($failed -join '; ')); exit 1 }
"#,
    ),
    (
        "left.ps1",
        r#"$user = [bool](Get-LocalUser -Name $env:KROT_TEST_USER -ErrorAction SilentlyContinue)
$profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$env:KROT_TEST_SID'").Count
$hive = Test-Path "Registry::HKEY_USERS\$env:KROT_TEST_SID"
Write-Output "user=$user profiles=$profiles hive=$hive"
"#,
    ),
    (
        "admin-left.ps1",
        r#"$ErrorActionPreference = 'Stop'
$sid = $env:KROT_TEST_SID
$users = @(Get-LocalUser)
if (-not $users.Count) { throw 'No local accounts returned' }
if ($users | Where-Object { $_.Name -eq $env:KROT_TEST_USER -or $_.SID.Value -eq $sid }) {
    throw 'Test administrator account still exists'
}
# Older system processes cannot belong to this user and may deny owner queries.
$since = (Get-Item -LiteralPath $PSCommandPath).CreationTime
$processes = @(Get-CimInstance Win32_Process)
if ($processes.ProcessId -notcontains $PID) { throw 'Incomplete process list' }
foreach ($process in $processes) {
    if ($process.ProcessId -in 0, 4) { continue } # Idle and System
    if ($process.CreationDate -and $process.CreationDate -lt $since) { continue }
    try {
        $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or -not $owner.Sid) { throw 'Cannot verify process owner' }
    } catch {
        # A process can exit between enumeration and GetOwnerSid.
        if (Get-CimInstance Win32_Process -Filter "ProcessId=$($process.ProcessId)") { throw }
        continue
    }
    if ($owner.Sid -eq $sid) { throw 'Test administrator process still running' }
}
$profiles = @(Get-CimInstance Win32_UserProfile -Filter "SID='$sid'")
$hive = Test-Path "Registry::HKEY_USERS\$sid"
if ($profiles.Count -eq 0 -and -not $hive) {
    Write-Output 'clean'
} elseif ($profiles.Count -eq 1 -and $profiles[0].Loaded -and $hive) {
    Write-Output 'loaded'
} else {
    throw 'Unexpected test administrator profile or registry hive'
}
"#,
    ),
];

fn scripts() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    for (name, script) in SCRIPTS {
        std::fs::write(directory.path().join(name), script).unwrap();
    }
    directory
}

fn powershell(scripts: &Path, script: &str, user: &str, environment: &[(&str, &OsStr)]) -> Output {
    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(scripts.join(script))
        // The modules of PowerShell 7, which runs the CI steps, do not load in Windows
        // PowerShell: without the variable it finds its own.
        .env_remove("PSModulePath")
        .env("KROT_TEST_USER", user)
        .envs(environment.iter().copied())
        .stdin(Stdio::null())
        .output()
        .expect("powershell.exe starts")
}

enum Account {
    Standard,
    Administrator,
}

impl Account {
    fn admin_flag(&self) -> &'static OsStr {
        match self {
            Self::Standard => "0".as_ref(),
            Self::Administrator => "1".as_ref(),
        }
    }
}

/// A temporary local account with a password made for this run only.
/// Dropping it ends its processes, tries to remove its profile, removes the account
/// and restores any changed UAC policy. It never panics, like [`Cleanup`].
struct StandardUser {
    name: String,
    password: String,
    sid: String,
    consent: Option<String>,
    scripts: tempfile::TempDir,
    /// One test user at a time: standard-user tests change the UAC policy.
    _turn: std::sync::MutexGuard<'static, ()>,
}

static ACCOUNTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl StandardUser {
    fn create(account: Account) -> Self {
        let mut user = StandardUser {
            name: format!("krot{}", hex::encode(rand::random::<[u8; 4]>())),
            // Upper and lower case letters, digits and a symbol satisfy the password policy.
            password: format!("Kr0t!{}", hex::encode(rand::random::<[u8; 16]>())),
            sid: String::new(),
            consent: None,
            scripts: scripts(),
            _turn: ACCOUNTS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        };
        let output = powershell(
            user.scripts.path(),
            "create.ps1",
            &user.name,
            &[
                ("KROT_TEST_PASSWORD", user.password.as_ref()),
                ("KROT_TEST_ADMIN", account.admin_flag()),
            ],
        );
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some(consent) = line.strip_prefix("consent=") {
                user.consent = Some(consent.trim().to_owned());
            } else if let Some(sid) = line.strip_prefix("sid=") {
                user.sid = sid.trim().to_owned();
            }
        }
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        assert!(
            output.status.success() && user.sid.starts_with("S-1-5-21-"),
            "{}",
            combined(&output)
        );
        user
    }

    /// Runs `program` as this user, without administrator rights: its success and output.
    fn run(&self, directory: &Path, program: &Path, arguments: &[&OsStr]) -> (bool, String) {
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let run = RUNS.fetch_add(1, Ordering::Relaxed);
        let stdout = self.scripts.path().join(format!("{run}.out"));
        let stderr = self.scripts.path().join(format!("{run}.err"));
        let arguments = arguments
            .iter()
            .map(|argument| {
                let argument = argument.to_str().unwrap();
                // Plain quoting: a quote or a final backslash would join it with the next one.
                assert!(
                    !argument.contains('"') && !argument.ends_with('\\'),
                    "{argument}"
                );
                format!("\"{argument}\"")
            })
            .collect::<Vec<_>>()
            .join(" ");
        let output = powershell(
            self.scripts.path(),
            "run.ps1",
            &self.name,
            &[
                ("KROT_TEST_PASSWORD", self.password.as_ref()),
                ("KROT_TEST_PROGRAM", program.as_os_str()),
                ("KROT_TEST_ARGUMENTS", arguments.as_ref()),
                ("KROT_TEST_DIRECTORY", directory.as_os_str()),
                ("KROT_TEST_STDOUT", stdout.as_os_str()),
                ("KROT_TEST_STDERR", stderr.as_os_str()),
            ],
        );
        let code = output.status.code();
        assert!(
            !matches!(code, Some(200 | 201) | None),
            "{} did not run as the standard user (code {code:?}): {}",
            program.display(),
            combined(&output)
        );
        let mut text = String::new();
        for path in [stdout, stderr] {
            text.push_str(&String::from_utf8_lossy(
                &std::fs::read(path).unwrap_or_default(),
            ));
        }
        (code == Some(0), text)
    }

    fn krot(&self, program: &Path, config: &Path, arguments: &[&str]) -> (bool, String) {
        let mut all: Vec<&OsStr> = vec!["--config".as_ref(), config.as_os_str()];
        all.extend(arguments.iter().map(OsStr::new));
        self.run(config.parent().unwrap(), program, &all)
    }

    /// The `Run` entry of `config` exists in this user's own registry.
    fn run_key(&self, config: &Path) -> bool {
        self.reg(config, "query", &[])
    }

    /// Runs `reg.exe <verb>` on the `Run` entry of `config` in this user's own registry.
    fn reg(&self, config: &Path, verb: &str, more: &[&str]) -> bool {
        let reg = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join("reg.exe");
        let name = name(config);
        let mut arguments: Vec<&OsStr> = vec![
            verb.as_ref(),
            RUN_KEY.as_ref(),
            "/v".as_ref(),
            name.as_ref(),
        ];
        arguments.extend(more.iter().map(OsStr::new));
        self.run(config.parent().unwrap(), &reg, &arguments).0
    }
}

impl Drop for StandardUser {
    fn drop(&mut self) {
        let consent = self.consent.clone().unwrap_or_default();
        let output = powershell(
            self.scripts.path(),
            "remove.ps1",
            &self.name,
            &[("KROT_TEST_CONSENT", consent.as_ref())],
        );
        if !output.status.success() {
            eprintln!("Removing the test user failed: {}", combined(&output));
        }
    }
}

/// Task Scheduler 1.2 definition of a task of `user`, with the security that an elevated
/// process registering it gives. The logon trigger is off: the test signs the user in, and the
/// task must not start КРОТ then.
fn task_xml(user: &str, command: &Path, arguments: &str, logon: bool) -> String {
    let (triggers, level) = if logon {
        (
            format!(
                "<Triggers><LogonTrigger><Enabled>false</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>"
            ),
            "LeastPrivilege",
        )
    } else {
        (String::new(), "HighestAvailable")
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
{triggers}\
<Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>{level}</RunLevel></Principal></Principals>\
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><Enabled>true</Enabled></Settings>\
<Actions Context=\"Author\"><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions>\
</Task>\r\n",
        escape(&command.display().to_string()),
        escape(arguments)
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Registers `task` from this elevated process, replacing a task of that name.
fn register_elevated(directory: &Path, task: &str, xml: &str) {
    let path = directory.join("task.xml");
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(&path, bytes).unwrap();
    let output = schtasks(&["/create", "/tn", task, "/xml", path.to_str().unwrap(), "/f"]);
    assert!(output.status.success(), "{}", combined(&output));
    std::fs::remove_file(path).unwrap();
}

/// A temporary user with a directory on the system drive that it may use, holding a copy of
/// krot-cli and a configuration path: the build directory and the administrator's profile
/// are closed to other accounts.
struct Workspace {
    user: StandardUser,
    program: PathBuf,
    config: PathBuf,
    _shared: tempfile::TempDir,
}

impl Workspace {
    fn create(account: Account) -> Self {
        let user = StandardUser::create(account);
        let drive = PathBuf::from(format!("{}\\", std::env::var("SystemDrive").unwrap()));
        let shared = tempfile::Builder::new()
            .prefix("krot-test-")
            .tempdir_in(&drive)
            .unwrap();
        let output = Command::new("icacls.exe")
            .arg(shared.path())
            .args(["/grant", &format!("*{}:(OI)(CI)F", user.sid)])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", combined(&output));
        let program = shared.path().join("krot-cli.exe");
        std::fs::copy(env!("CARGO_BIN_EXE_krot-cli"), &program).unwrap();
        let directory = shared.path().join("config");
        std::fs::create_dir(&directory).unwrap();
        let config = Store::new(directory.join("config.json")).unwrap().path;
        Workspace {
            user,
            program,
            config,
            _shared: shared,
        }
    }

    fn krot(&self, arguments: &[&str]) -> (bool, String) {
        self.user.krot(&self.program, &self.config, arguments)
    }

    /// Removes the account and checks that neither it nor its profile and `Run` key is left.
    fn remove(self) {
        let (account, sid) = (self.user.name.clone(), self.user.sid.clone());
        drop(self);
        let probe = scripts();
        let output = powershell(
            probe.path(),
            "left.ps1",
            &account,
            &[("KROT_TEST_SID", sid.as_ref())],
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "user=False profiles=0 hive=False",
            "{}",
            combined(&output)
        );
    }
}

#[test]
fn a_standard_user_turns_autostart_on_and_off_through_its_own_logon_task() {
    if !ci() {
        return;
    }
    assert!(tasks::elevated(), "The CI runner runs as an administrator");
    let workspace = Workspace::create(Account::Standard);
    let config = workspace.config.clone();
    let cleanup = Cleanup(vec![name(&config)]);
    let logon = prefix(&config, "logon");

    // The check of the user's Run key tells an entry from none.
    assert!(workspace.user.reg(&config, "add", &["/d", "test", "/f"]));
    assert!(workspace.user.run_key(&config));
    assert!(workspace.user.reg(&config, "delete", &["/f"]));
    assert!(!workspace.user.run_key(&config));

    let (ok, printed) = workspace.krot(&["elevation", "status"]);
    assert!(ok && printed.contains("выключен"), "{printed}");
    // A standard user's КРОТ starts at logon through a task of its own, not through Run.
    let (ok, printed) = workspace.krot(&["autostart", "enable"]);
    assert!(ok && printed.contains("включён"), "{printed}");
    assert_eq!(listed(&logon).len(), 1);
    assert!(!workspace.user.run_key(&config));
    let (ok, printed) = workspace.krot(&["autostart", "status"]);
    assert!(ok && printed.contains("включён"), "{printed}");
    let (ok, printed) = workspace.krot(&["autostart", "disable"]);
    assert!(ok && printed.contains("выключен"), "{printed}");
    assert!(listed(&logon).is_empty());
    assert!(!workspace.user.run_key(&config));

    drop(cleanup);
    assert!(listed(&format!("\\{}-", name(&config))).is_empty());
    workspace.remove();
}

/// Check the helper's registration path without opening the driver. Registration
/// joins on exit even if another helper already holds the interception lock.
fn confirm_as_admin(program: &Path, config: &Path, sid: &str) {
    let store = Store::new(config).unwrap();
    let _lease = Store::new(store.sidecar(".divert"))
        .unwrap()
        .lock()
        .unwrap();
    let (ok, printed) = krot(program, config, &["divert", "--remember", sid], &[]);
    assert!(!ok && printed.contains("другом экземпляре"));
}

#[test]
fn elevation_retries_after_a_reader_denied_writing_or_deleting_the_marker() {
    use std::{fs, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    if !ci() {
        return;
    }
    assert!(tasks::elevated());
    let temp = tempfile::tempdir().unwrap();
    let config = store(temp.path().join("config.json"));
    let marker = Store::new(&config).unwrap().sidecar(".elevation-on");
    let _cleanup = Cleanup(vec![name(&config)]);
    let divert = prefix(&config, "divert");
    let elevation = |action| cli(&config, &["elevation", action]);
    let locked = || {
        fs::File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&marker)
            .unwrap()
    };

    let sid = tasks::user_sid().unwrap();
    let pending = format!("P {sid}");
    fs::write(&marker, &pending).unwrap();
    let reader = locked();
    assert!(!elevation("enable").0);
    assert!(listed(&divert).is_empty());
    assert!(fs::read(&marker).unwrap() == pending.as_bytes());
    drop(reader);
    let (ok, printed) = elevation("enable");
    assert!(ok && printed.contains("включён"));
    let names = listed(&divert);
    assert_eq!(names.len(), 1);
    let definition = || {
        let output = schtasks(&["/query", "/tn", &names[0], "/xml"]);
        assert!(output.status.success() && !output.stdout.is_empty());
        output.stdout
    };
    let original = definition();
    let choice = fs::read(&marker).unwrap();
    assert!(choice == format!("R {sid}").as_bytes());
    let rejected = || {
        assert!(!elevation("disable").0);
        assert!(fs::read(&marker).unwrap() == choice);
        assert_eq!(listed(&divert), names);
        assert!(definition() == original);
    };
    let reader = locked();
    rejected();
    drop(reader);
    let permissions = fs::metadata(&marker).unwrap().permissions();
    let mut readonly = permissions.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&marker, readonly).unwrap();
    rejected();
    fs::set_permissions(&marker, permissions).unwrap();

    let (ok, printed) = elevation("disable");
    assert!(ok && printed.contains("выключен"));
    assert!(listed(&divert).is_empty());
    assert!(!marker.try_exists().unwrap());
}

#[test]
fn elevation_requires_a_readable_choice_and_a_confirmed_task_after_consent() {
    use std::{fs, os::windows::fs::OpenOptionsExt};
    if !ci() {
        return;
    }
    assert!(tasks::elevated());
    let temp = tempfile::tempdir().unwrap();
    let config = store(temp.path().join("config.json"));
    let marker = Store::new(&config).unwrap().sidecar(".elevation-on");
    let _cleanup = Cleanup(vec![name(&config)]);
    let divert = prefix(&config, "divert");
    let elevation = |action| cli(&config, &["elevation", action]);
    let reject = |(ok, printed): (bool, String)| {
        assert!(!ok && printed.contains("Не удалось"));
        assert!(!printed.contains("выключен") && !printed.contains("включён"));
    };

    // An empty legacy marker alone gives no proof of ownership.
    fs::write(&marker, b"").unwrap();
    let sid = tasks::user_sid().unwrap();
    confirm_as_admin(env!("CARGO_BIN_EXE_krot-cli").as_ref(), &config, &sid);
    assert!(listed(&divert).is_empty());
    assert!(fs::read(&marker).unwrap().is_empty());
    for action in ["status", "disable", "enable"] {
        reject(elevation(action));
        assert!(fs::read(&marker).unwrap().is_empty());
        assert!(listed(&divert).is_empty());
    }

    // The first confirmation with the requesting account's own token creates Divert.
    fs::write(&marker, format!("P {sid}")).unwrap();
    confirm_as_admin(env!("CARGO_BIN_EXE_krot-cli").as_ref(), &config, "S-1-5-18");
    assert!(listed(&divert).is_empty());
    confirm_as_admin(env!("CARGO_BIN_EXE_krot-cli").as_ref(), &config, &sid);
    let names = listed(&divert);
    assert_eq!(names.len(), 1);
    let choice = fs::read(&marker).unwrap();
    let (ok, printed) = elevation("status");
    assert!(ok && printed.contains("включён"));

    let moved = temp.path().join("krot-cli.exe");
    fs::copy(env!("CARGO_BIN_EXE_krot-cli"), &moved).unwrap();
    let (ok, printed) = krot(&moved, &config, &["elevation", "status"], &[]);
    assert!(ok && printed.contains("следующем подтверждении") && !printed.contains("disable"));
    assert!(printed.contains("той же учётной записью"));
    assert!(printed.contains("Задание планировщика прежней копии осталось"));
    assert!(
        schtasks(&["/change", "/tn", &names[0], "/disable"])
            .status
            .success()
    );
    let (ok, printed) = elevation("status");
    assert!(ok && printed.contains("следующем подтверждении") && !printed.contains("disable"));
    assert!(!printed.contains("прежней копии"));
    assert!(
        schtasks(&["/change", "/tn", &names[0], "/enable"])
            .status
            .success()
    );

    for action in ["status", "disable", "enable"] {
        reject(without_scheduler(&config, &["elevation", action]));
        assert!(fs::read(&marker).unwrap() == choice);
        let exclusive = fs::File::options()
            .read(true)
            .share_mode(0)
            .open(&marker)
            .unwrap();
        reject(elevation(action));
        drop(exclusive);
        assert!(fs::read(&marker).unwrap() == choice);
        fs::write(&marker, b"bad data").unwrap();
        reject(elevation(action));
        assert!(fs::read(&marker).unwrap() == b"bad data");
        fs::write(&marker, &choice).unwrap();
        assert_eq!(listed(&divert), names);
    }

    // A readable task of this same account makes a legacy choice unambiguous.
    fs::write(&marker, b"").unwrap();
    let (ok, printed) = elevation("status");
    assert!(ok && printed.contains("включён"));
    assert!(elevation("enable").0);
    assert!(fs::read(&marker).unwrap().is_empty());
    assert!(elevation("disable").0);
    assert!(!marker.try_exists().unwrap());
    assert!(listed(&divert).is_empty());

    // A task removed manually can only be recreated by an explicit elevated
    // enable from its owner. An automatic helper must not undo the deletion.
    assert!(elevation("enable").0);
    assert!(fs::read(&marker).unwrap() == choice);
    assert!(
        schtasks(&["/delete", "/tn", &names[0], "/f"])
            .status
            .success()
    );
    reject(elevation("status"));
    reject(elevation("disable"));
    confirm_as_admin(env!("CARGO_BIN_EXE_krot-cli").as_ref(), &config, &sid);
    assert!(listed(&divert).is_empty());
    assert!(fs::read(&marker).unwrap() == choice);
    let (ok, printed) = elevation("enable");
    assert!(ok && printed.contains("включён"));
    assert_eq!(listed(&divert), names);
    assert!(fs::read(&marker).unwrap() == choice);
    assert!(elevation("disable").0);
    assert!(listed(&divert).is_empty());
    assert!(!marker.try_exists().unwrap());
}

#[test]
fn a_standard_user_cannot_take_over_or_clear_the_administrators_elevation_choice() {
    use std::fs;
    if !ci() {
        return;
    }
    assert!(tasks::elevated(), "The CI runner runs as an administrator");
    let workspace = Workspace::create(Account::Standard);
    let (user, program) = (&workspace.user, &workspace.program);
    let sid = tasks::user_sid().unwrap();
    assert!(sid != user.sid);
    let other = workspace.config.with_file_name("reregistered.json");
    let cleanup = Cleanup(vec![name(&workspace.config), name(&other)]);

    // Standard user opts in before the first prompt. Confirmation from a different
    // account does not bind that account to the choice. The user can still cancel.
    let config = &workspace.config;
    let marker = Store::new(config).unwrap().sidecar(".elevation-on");
    let (ok, printed) = workspace.krot(&["elevation", "enable"]);
    assert!(ok && printed.contains("следующем подтверждении"));
    assert!(printed.contains("той же учётной записью"));
    let pending = fs::read(&marker).unwrap();
    confirm_as_admin(program, config, &user.sid);
    assert!(listed(&prefix(config, "divert")).is_empty());
    assert!(fs::read(&marker).unwrap() == pending);
    let (ok, printed) = workspace.krot(&["elevation", "disable"]);
    assert!(ok && printed.contains("выключен"));
    assert!(!marker.try_exists().unwrap());

    for (reregister, config) in [(false, &workspace.config), (true, &other)] {
        let admin = |action| krot(program, config, &["elevation", action], &[]);
        let (ok, printed) = admin("enable");
        assert!(ok && printed.contains("включён"));
        let divert = prefix(config, "divert");
        let names = listed(&divert);
        assert_eq!(names.len(), 1);
        let marker = Store::new(config).unwrap().sidecar(".elevation-on");
        let choice = fs::read(&marker).unwrap();

        // First the unchanged task. In the original #125 reproduction the elevated
        // process then replaced its principal with the standard user's SID.
        if reregister {
            let arguments = format!("--config \"{}\" divert", config.display());
            register_elevated(
                user.scripts.path(),
                &names[0],
                &task_xml(&user.sid, program, &arguments, false),
            );
        }
        let definition = || {
            let output = schtasks(&["/query", "/tn", &names[0], "/xml"]);
            assert!(output.status.success() && !output.stdout.is_empty());
            output.stdout
        };
        let original = definition();
        let unchanged = || {
            assert_eq!(listed(&divert), names);
            assert!(definition() == original);
            assert!(fs::read(&marker).unwrap() == choice);
        };
        for action in ["status", "disable", "enable"] {
            let (ok, printed) = user.krot(program, config, &["elevation", action]);
            assert!(!ok && printed.contains("учётн"), "standard user {action}");
            assert!(!printed.contains("выключен") && !printed.contains("включён"));
            if reregister {
                // Even the marker's owner cannot overwrite or delete a foreign task.
                let (ok, printed) = admin(action);
                assert!(!ok && printed.contains("учётн"), "administrator {action}");
                // The build directory contains another copy with a different task name.
                assert!(!cli(config, &["elevation", action]).0);
            } else {
                let (ok, printed) = admin("status");
                assert!(ok && printed.contains("включён"));
            }
            unchanged();
        }
        if reregister {
            confirm_as_admin(program, config, &sid);
            unchanged();
            // Only a confirmed choice reaches the scheduler's foreign principal.
            let run_error = || tasks::run(config, Kind::Divert).unwrap_err().to_string();
            assert!(run_error().contains("учётн"));
            fs::write(&marker, format!("P {sid}")).unwrap();
            assert!(run_error().contains("не подтверждено"));
            fs::write(&marker, &choice).unwrap();
            unchanged();
        }
    }

    drop(cleanup);
    for config in [&workspace.config, &other] {
        assert!(listed(&prefix(config, "divert")).is_empty());
    }
    workspace.remove();
}

#[test]
fn a_standard_user_reports_an_elevated_logon_task_without_hanging_or_adding_run() {
    if !ci() {
        return;
    }
    assert!(tasks::elevated(), "The CI runner runs as an administrator");
    let workspace = Workspace::create(Account::Standard);
    let (user, program, config) = (&workspace.user, &workspace.program, &workspace.config);
    let cleanup = Cleanup(vec![name(config)]);
    let logon = prefix(config, "logon");

    // Learn the task name from this copy. Delete it first so the administrator creates
    // a new task with its own permissions instead of updating the user's task.
    assert!(workspace.krot(&["autostart", "enable"]).0);
    let names = listed(&logon);
    assert_eq!(names.len(), 1);
    let task = &names[0];
    assert!(workspace.krot(&["autostart", "disable"]).0);
    assert!(listed(&logon).is_empty());
    assert!(!user.run_key(config));

    let arguments = format!("--config \"{}\" serve", config.display());
    register_elevated(
        user.scripts.path(),
        task,
        &task_xml(&user.sid, program, &arguments, true),
    );
    let definition = || {
        let output = schtasks(&["/query", "/tn", task, "/xml"]);
        assert!(output.status.success() && !output.stdout.is_empty());
        output.stdout
    };
    let original = definition();
    for action in ["enable", "disable"] {
        eprintln!("Checking autostart {action} with elevation denied");
        let start = Instant::now();
        let (ok, printed) = workspace.krot(&["autostart", action]);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(30),
            "autostart {action} took {elapsed:?}"
        );
        assert!(!ok, "autostart {action} unexpectedly succeeded");
        assert!(
            printed.contains("задани"),
            "autostart {action} failed without mentioning the task"
        );
        assert!(!user.run_key(config), "{action}: unexpected Run entry");
        assert_eq!(listed(&logon), names);
        assert!(definition() == original, "{action}: logon task changed");
    }

    drop(cleanup);
    assert!(listed(&format!("\\{}-", name(config))).is_empty());
    workspace.remove();
}
