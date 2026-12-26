//! Portable elevation belongs to one Windows account. The marker records the choice,
//! not the rights: only the scheduler can confirm the task and its principal.
use anyhow::{Context, Result, ensure};
#[cfg(windows)]
use std::os::windows::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};
use std::{
    fs::{File, OpenOptions},
    io::{ErrorKind, Read, Seek, Write},
    path::Path,
};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::GENERIC_READ,
    Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT,
        FileDispositionInfo, SetFileInformationByHandle,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Choice {
    Missing,
    Legacy,
    Pending,
    Registered,
}

impl Choice {
    pub(super) fn read(path: &Path, sid: &str) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() => Self::parse(&File::open(path)?, sid),
            Ok(_) => anyhow::bail!("Не удалось прочитать отметку запоминания прав."),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Self::Missing),
            Err(error) => Err(error).context("Не удалось прочитать отметку запоминания прав."),
        }
    }

    fn parse(file: &File, sid: &str) -> Result<Self> {
        // Even a malformed marker must never be treated as an absent choice.
        let mut bytes = Vec::new();
        file.take(256).read_to_end(&mut bytes)?;
        if bytes.is_empty() {
            return Ok(Self::Legacy);
        }
        let (state, owner) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.split_once(' '))
            .context("Не удалось определить владельца отметки запоминания прав.")?;
        ensure!(
            owner == sid,
            "Отметка запоминания прав другой учётной записи Windows или повреждена."
        );
        match state {
            "P" => Ok(Self::Pending),
            "R" => Ok(Self::Registered),
            _ => anyhow::bail!("Не удалось определить состояние запоминания прав."),
        }
    }

    pub(super) fn create(path: &Path, sid: &str, has_task: bool) -> Result<Self> {
        let (choice, state) = if has_task {
            (Self::Registered, "R")
        } else {
            (Self::Pending, "P")
        };
        Self::publish(path, |file| write!(file, "{state} {sid}"))?;
        Ok(choice)
    }

    // A failed write must never publish an empty (legacy) marker.
    fn publish(path: &Path, write: impl FnOnce(&mut File) -> std::io::Result<()>) -> Result<()> {
        let parent = path
            .parent()
            .context("Нет каталога для отметки запоминания прав.")?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        write(file.as_file_mut())?;
        file.as_file().sync_all()?;
        file.persist_noclobber(path)?;
        Ok(())
    }

    /// Reserve the operation before changing the scheduler. Re-read from the same
    /// handle that will be used to update or delete the marker.
    fn reserve(self, path: &Path, sid: &str, options: &mut OpenOptions) -> Result<File> {
        #[cfg(windows)]
        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = options.open(path)?;
        #[cfg(windows)]
        ensure!(
            file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Отметка запоминания прав не должна быть ссылкой."
        );
        ensure!(
            Self::parse(&file, sid)? == self,
            "Отметка запоминания прав изменилась."
        );
        Ok(file)
    }

    pub(super) fn for_confirmation(self, path: &Path, sid: &str) -> Result<Option<File>> {
        if self == Self::Missing {
            return Ok(None);
        }
        self.reserve(
            path,
            sid,
            File::options().read(true).write(self == Self::Pending),
        )
        .map(Some)
        .context("Не удалось проверить отметку запоминания прав перед регистрацией.")
    }

    pub(super) fn confirm(file: &mut File) -> Result<()> {
        // Change only the state byte. A short write cannot damage the verified SID.
        file.rewind()?;
        file.write_all(b"R")?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(windows)]
    pub(super) fn for_removal(self, path: &Path, sid: &str) -> Result<Option<File>> {
        if self == Self::Missing {
            ensure!(
                Self::read(path, sid)
                    .context("Не удалось проверить отметку перед удалением задания.")?
                    == Self::Missing,
                "Отметка запоминания прав изменилась."
            );
            return Ok(None);
        }
        let file = self
            .reserve(
                path,
                sid,
                File::options().access_mode(GENERIC_READ | DELETE),
            )
            .context("Не удалось открыть отметку запоминания прав для удаления.")?;
        ensure!(
            !file.metadata()?.permissions().readonly(),
            "Отметка запоминания прав доступна только для чтения."
        );
        Ok(Some(file))
    }

    #[cfg(windows)]
    pub(super) fn remove(file: File) -> Result<()> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: the live handle was opened with DELETE. The structure matches
        // FileDispositionInfo and stays valid until the call returns.
        let deleted = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&raw const disposition).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        ensure!(deleted != 0, std::io::Error::last_os_error());
        Ok(())
    }

    /// The caller has already checked the principals of *all* visible copies.
    pub(super) fn check(self, has_task: bool) -> Result<()> {
        ensure!(
            has_task || matches!(self, Self::Missing | Self::Pending),
            "Не удалось подтвердить задание и учётную запись Windows для запоминания прав."
        );
        Ok(())
    }
}

/// Read the principal, never the author of the registration or a trigger's UserId.
/// schtasks serializes a single Principal with an optional id and indented child elements.
pub(super) fn principal(xml: &str) -> Result<&str> {
    let principal = xml
        .split_once("<Principals>")
        .and_then(|(_, rest)| rest.split_once("</Principals>"))
        .map(|(body, _)| body.trim())
        .filter(|body| {
            (body.starts_with("<Principal ") || body.starts_with("<Principal>"))
                && body.ends_with("</Principal>")
                && body.matches("<Principal").count() == 1
                && body.matches("<UserId>").count() == 1
                && !body.contains("<GroupId>")
        })
        .and_then(|body| body.split_once("<UserId>"))
        .and_then(|(_, rest)| rest.split_once("</UserId>"))
        .map(|(user, _)| user.trim())
        .filter(|user| !user.contains(['<', '\0', '\u{fffd}']))
        // A bare user name can refer to a local account or a domain account.
        .filter(|user| {
            user.starts_with("S-1-")
                || user.split_once('\\').is_some_and(|(domain, name)| {
                    !domain.is_empty() && !name.is_empty() && !name.contains('\\')
                })
        });
    principal.context("Не удалось определить учётную запись задания перехвата.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_failed_write_leaves_no_marker_and_allows_retry() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("config.json.elevation-on");
        let result = Choice::publish(&marker, |file| {
            file.write_all(b"P ")?;
            Err(ErrorKind::StorageFull.into())
        });
        assert!(result.is_err());
        assert!(fs::read_dir(directory.path()).unwrap().next().is_none());
        Choice::create(&marker, "S-1-5-21-1", false).unwrap();
        assert_eq!(fs::read(&marker).unwrap(), b"P S-1-5-21-1");
    }

    #[test]
    fn only_a_pending_choice_can_be_cancelled_before_the_task_exists() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("config.json.elevation-on");
        let sid = "S-1-5-21-1";
        let read = || Choice::read(&marker, sid);
        assert_eq!(read().unwrap(), Choice::Missing);
        Choice::create(&marker, sid, false).unwrap();
        assert_eq!(read().unwrap(), Choice::Pending);
        read().unwrap().check(false).unwrap();
        assert!(Choice::read(&marker, "S-1-5-21-2").is_err());
        assert!(Choice::create(&marker, "S-1-5-21-2", true).is_err());
        assert_eq!(read().unwrap(), Choice::Pending);
        assert!(
            Choice::Pending
                .for_confirmation(&marker, "S-1-5-21-2")
                .is_err()
        );
        let mut file = read()
            .unwrap()
            .for_confirmation(&marker, sid)
            .unwrap()
            .unwrap();
        Choice::confirm(&mut file).unwrap();
        assert_eq!(file.stream_position().unwrap(), 1);
        drop(file);
        assert_eq!(fs::read(&marker).unwrap(), b"R S-1-5-21-1");
        assert_eq!(read().unwrap(), Choice::Registered);
        assert!(read().unwrap().check(false).is_err());
        read().unwrap().check(true).unwrap();
        fs::write(&marker, b"").unwrap();
        assert_eq!(read().unwrap(), Choice::Legacy);
        assert!(read().unwrap().check(false).is_err());
        read().unwrap().check(true).unwrap();
        assert!(fs::read(&marker).unwrap().is_empty());
        for invalid in [b"broken".as_slice(), b"broken S-1-5-21-1", b"\xff"] {
            fs::write(&marker, invalid).unwrap();
            assert!(read().is_err());
        }
    }

    #[test]
    fn registration_rechecks_and_holds_an_existing_choice_without_rewriting_it() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("config.json.elevation-on");
        let sid = "S-1-5-21-1";
        for contents in ["", "R S-1-5-21-1"] {
            fs::write(&marker, contents).unwrap();
            let choice = Choice::read(&marker, sid).unwrap();
            fs::write(&marker, "R S-1-5-21-2").unwrap();
            assert!(choice.for_confirmation(&marker, sid).is_err());
            fs::write(&marker, contents).unwrap();
            let mut held = choice.for_confirmation(&marker, sid).unwrap().unwrap();
            assert!(held.write_all(b"changed").is_err());
            #[cfg(windows)]
            assert!(fs::remove_file(&marker).is_err());
            drop(held);
            assert!(fs::read(&marker).unwrap() == contents.as_bytes());
        }
    }

    #[cfg(windows)]
    #[test]
    fn removal_refuses_a_choice_created_while_scanning_tasks() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("config.json.elevation-on");
        let sid = "S-1-5-21-1";
        let missing = Choice::read(&marker, sid).unwrap();
        assert!(missing.for_removal(&marker, sid).unwrap().is_none());
        Choice::create(&marker, sid, true).unwrap();
        assert!(missing.for_removal(&marker, sid).is_err());
        assert_eq!(Choice::read(&marker, sid).unwrap(), Choice::Registered);
    }

    #[cfg(windows)]
    #[test]
    fn confirmation_does_not_follow_a_replaced_pending_marker() {
        if !crate::tasks::elevated() {
            return; // Windows normally requires elevation to create a symbolic link.
        }
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("config.json.elevation-on");
        let target = directory.path().join("target");
        let sid = "S-1-5-21-1";
        Choice::create(&marker, sid, false).unwrap();
        let pending = Choice::read(&marker, sid).unwrap();
        fs::rename(&marker, &target).unwrap();
        std::os::windows::fs::symlink_file(&target, &marker).unwrap();
        assert!(pending.for_confirmation(&marker, sid).is_err());
        assert_eq!(Choice::read(&target, sid).unwrap(), Choice::Pending);
    }

    #[test]
    fn task_identity_comes_from_one_principal_only() {
        let xml = |body: &str| {
            format!(
                "<Task><Triggers><LogonTrigger><UserId>other</UserId></LogonTrigger></Triggers>\
                 <Principals>\r\n  {body}\r\n</Principals></Task>"
            )
        };
        let user = r#"<Principal id="Author"><UserId>DOMAIN\user</UserId></Principal>"#;
        assert_eq!(principal(&xml(user)).unwrap(), r"DOMAIN\user");
        assert!(principal(&xml("<Principal><UserId>user</UserId></Principal>")).is_err());
        assert!(principal(&xml("")).is_err());
        assert!(principal(&xml(&user.repeat(2))).is_err());
        assert!(principal(&xml("<Principal><GroupId>group</GroupId></Principal>")).is_err());
        let task =
            crate::tasks::task_xml(crate::tasks::Kind::Divert, "S-1-5-21-1", "krot", "", true);
        assert_eq!(principal(&task).unwrap(), "S-1-5-21-1");
    }
}
