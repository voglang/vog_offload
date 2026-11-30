use super::{controlled_file, err, private_dir, sync_dir};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) struct PinnedProfile {
    pub(super) receipt_field: &'static str,
    pub(super) label: &'static str,
    pub(super) size_limit: usize,
}

impl PinnedProfile {
    fn path(&self, control: &Path) -> PathBuf {
        control.join(format!("{}-profile.json", self.label))
    }

    pub(super) fn persist(&self, control: &Path, text: &str) -> Result<PathBuf, String> {
        // The stage and registry locks serialize publication with receipt acceptance.
        let path = self.path(control);
        let temporary = path.with_extension("new");
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(err(error)),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(err)?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(err)?;
        fs::rename(temporary, &path).map_err(err)?;
        sync_dir(control)?;
        Ok(path)
    }

    pub(super) fn verify(&self, control: &Path, digest: &str) -> Result<PathBuf, String> {
        private_dir(control, false)?;
        let path = self.path(control);
        let label = self.label;
        let file = controlled_file(&path, false)
            .map_err(|error| format!("cannot open pinned {label} profile: {error}"))?;
        let metadata = file.metadata().map_err(err)?;
        if metadata.nlink() != 1 || metadata.mode() & 0o7777 != 0o600 {
            return Err(format!("unsafe pinned {label} profile file"));
        }
        let mut bytes = Vec::new();
        file.take(self.size_limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(err)?;
        if bytes.len() > self.size_limit || crate::digest(&bytes)? != digest {
            return Err(format!("pinned {label} profile failed its integrity check"));
        }
        Ok(path)
    }
}
