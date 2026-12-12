use std::{fs, io, time::SystemTime};

/// Ephemeral identity and change metadata from a pinned source descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceFileSnapshot {
    file_id: (u64, u128),
    bytes: u64,
    modified: SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

impl SourceFileSnapshot {
    #[cfg(any(unix, windows))]
    pub fn capture(file: &fs::File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source is not a regular file",
            ));
        }
        #[cfg(unix)]
        let (file_id, changed) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                (metadata.dev(), u128::from(metadata.ino())),
                (metadata.ctime(), metadata.ctime_nsec()),
            )
        };
        #[cfg(windows)]
        let file_id = super::windows_security::open_file_identity(file)?;
        Ok(Self {
            file_id,
            bytes: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(unix)]
            changed,
        })
    }

    #[cfg(not(any(windows, unix)))]
    pub fn capture(_file: &fs::File) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "source file identity is unavailable",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_detect_mutation_and_same_size_replacement() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("source");
        fs::write(&path, b"synthetic A")?;
        let file = fs::File::open(&path)?;
        let before = SourceFileSnapshot::capture(&file)?;
        assert_eq!(before, SourceFileSnapshot::capture(&file)?);

        fs::write(&path, b"synthetic B plus bytes")?;
        assert_ne!(before, SourceFileSnapshot::capture(&file)?);

        let replacement_path = root.path().join("replacement");
        fs::write(&replacement_path, b"synthetic A")?;
        let replacement = fs::File::options()
            .read(true)
            .write(true)
            .open(&replacement_path)?;
        replacement.set_times(fs::FileTimes::new().set_modified(before.modified))?;
        let replacement = SourceFileSnapshot::capture(&replacement)?;
        assert_eq!(
            (before.bytes, before.modified),
            (replacement.bytes, replacement.modified)
        );
        assert_ne!(before.file_id, replacement.file_id);
        Ok(())
    }
}
