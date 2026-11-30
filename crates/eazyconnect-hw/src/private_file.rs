use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Serializes cooperating processes across atomic replacements of a secret file.
/// The sibling lock keeps a stable inode and is released by the OS on process exit.
pub struct PrivateFile {
    path: PathBuf,
    parent: PathBuf,
    _guard: File,
}

impl PrivateFile {
    pub fn lock(path: &Path) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let mut lock_name = path.as_os_str().to_owned();
        lock_name.push(".lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let guard = options.open(lock_name)?;
        guard.lock()?;
        Ok(Self {
            path: path.to_owned(),
            parent: parent.to_owned(),
            _guard: guard,
        })
    }

    pub fn write(&self, contents: &[u8]) -> io::Result<()> {
        // NamedTempFile creates mode 0600 on Unix before any data is written.
        let mut staged = tempfile::NamedTempFile::new_in(&self.parent)?;
        staged.write_all(contents)?;
        staged.as_file().sync_all()?;
        staged.persist(&self.path).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(&self.parent)?.sync_all()?;
        Ok(())
    }
}
