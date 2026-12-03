use super::{effective_uid, err, owned_receipt, Config};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub(super) const LIMIT: usize = 16 * 1024;
const HEADER_BYTES: usize = size_of::<u64>();

#[derive(Clone, Copy)]
pub(super) struct Stream {
    snapshot: &'static str,
    staging: &'static str,
    legacy: &'static str,
    receipt_count: &'static str,
}

pub(super) const STDOUT: Stream = Stream {
    snapshot: "stdout.tail",
    staging: "stdout.tail.new",
    legacy: "stdout.log",
    receipt_count: "stdout_bytes",
};

pub(super) const STDERR: Stream = Stream {
    snapshot: "stderr.tail",
    staging: "stderr.tail.new",
    legacy: "stderr.log",
    receipt_count: "stderr_bytes",
};

pub(super) struct Capture {
    directory: PathBuf,
    snapshot: PathBuf,
    staging: PathBuf,
    published: File,
}

impl Capture {
    pub(super) fn init(directory: &Path, stream: Stream) -> io::Result<Self> {
        let snapshot = directory.join(stream.snapshot);
        let staging = directory.join(stream.staging);
        match fs::symlink_metadata(&snapshot) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "log already exists",
                ))
            }
        }
        let published = publish(&snapshot, &staging, 0, &VecDeque::new())?;
        Ok(Self {
            directory: directory.to_owned(),
            snapshot,
            staging,
            published,
        })
    }

    pub(super) fn run(mut self, mut input: impl Read) -> io::Result<u64> {
        let mut buffer = [0; 4096];
        let mut recent = VecDeque::with_capacity(LIMIT);
        let mut total = 0u64;
        let mut write_error = None;
        loop {
            let length = match input.read(&mut buffer) {
                Ok(0) => break,
                Ok(length) => length,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            // Keep draining the pipe after a publication error so the launcher
            // can finish and the controller can record its outcome.
            if write_error.is_some() {
                continue;
            }
            total = total.saturating_add(length as u64);
            recent.drain(..(recent.len() + length).saturating_sub(LIMIT));
            recent.extend(&buffer[..length]);
            match publish(&self.snapshot, &self.staging, total, &recent) {
                Ok(file) => self.published = file,
                Err(error) => write_error = Some(error),
            }
        }
        self.published.sync_all()?;
        File::open(&self.directory)?.sync_all()?;
        if let Some(error) = write_error {
            return Err(error);
        }
        Ok(total)
    }
}

fn publish(snapshot: &Path, staging: &Path, total: u64, recent: &VecDeque<u8>) -> io::Result<File> {
    // The byte count and ordered output are published together. A reader with
    // an open descriptor keeps that version even after the next rename.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staging)?;
    let (first, second) = recent.as_slices();
    let result = file
        .write_all(&total.to_be_bytes())
        .and_then(|()| file.write_all(first))
        .and_then(|()| file.write_all(second))
        .and_then(|()| fs::rename(staging, snapshot));
    if let Err(error) = result {
        let _ = fs::remove_file(staging);
        return Err(error);
    }
    Ok(file)
}

fn open_log(path: &Path) -> Result<Option<(File, fs::Metadata)>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(err(error)),
    };
    let metadata = file.metadata().map_err(err)?;
    // A newer publication can unlink this descriptor's snapshot after open.
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() > 1
    {
        return Err("unsafe job log file".into());
    }
    Ok(Some((file, metadata)))
}

fn read_file(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, String> {
    let Some((file, _)) = open_log(path)? else {
        return Ok(None);
    };
    let mut data = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(err)?;
    if data.len() > limit {
        return Err("job log exceeds its retention limit".into());
    }
    Ok(Some(data))
}

fn output_modified_ms(metadata: &fs::Metadata) -> Option<u64> {
    let age = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(age.as_millis()).ok()
}

fn sample(control: &Path, stream: Stream) -> Result<(Option<u64>, Option<u64>), String> {
    if let Some((mut file, metadata)) = open_log(&control.join(stream.snapshot))? {
        // Read only the count header. A single open descriptor pins both the
        // header and its metadata to the same published snapshot.
        let mut count = [0; HEADER_BYTES];
        file.read_exact(&mut count).map_err(err)?;
        let total = u64::from_be_bytes(count);
        if metadata.len() != HEADER_BYTES as u64 + total.min(LIMIT as u64) {
            return Err("job log snapshot length does not match its byte count".into());
        }
        let modified_ms = if total > 0 {
            output_modified_ms(&metadata)
        } else {
            None
        };
        return Ok((Some(total), modified_ms));
    }
    if let Some((_, metadata)) = open_log(&control.join(stream.legacy))? {
        let length = metadata.len();
        if length > LIMIT as u64 {
            return Err("job log exceeds its retention limit".into());
        }
        // Once a legacy prefix reaches its limit, the file cannot tell us
        // whether capture discarded subsequent bytes.
        let total = (length < LIMIT as u64).then_some(length);
        let modified_ms = if length > 0 {
            output_modified_ms(&metadata)
        } else {
            None
        };
        return Ok((total, modified_ms));
    }
    Ok((None, None))
}

pub(super) fn observation(
    control: &Path,
    receipt: &Value,
    stream: Stream,
) -> (Option<u64>, Option<u64>) {
    let (sampled, last_output_ms) = sample(control, stream).unwrap_or((None, None));
    let recorded = receipt[stream.receipt_count].as_u64();
    (recorded.or(sampled), last_output_ms)
}

fn read_stream(control: &Path, receipt: &Value, stream: Stream) -> Result<Value, String> {
    if let Some(data) = read_file(&control.join(stream.snapshot), HEADER_BYTES + LIMIT)? {
        let (count, bytes) = data
            .split_first_chunk::<HEADER_BYTES>()
            .ok_or("incomplete job log snapshot")?;
        let total = u64::from_be_bytes(*count);
        if bytes.len() as u64 != total.min(LIMIT as u64) {
            return Err("job log snapshot length does not match its byte count".into());
        }
        // A missing final count can leave a valid earlier snapshot. Its bytes
        // are useful even when the full-stream total is unavailable.
        let terminal = matches!(
            receipt["state"].as_str(),
            Some("completed" | "cancelled" | "cleaned")
        );
        let not_started = crate::not_started::Reason::verified_receipt(receipt).is_some();
        let final_count = receipt[stream.receipt_count].as_u64();
        if (terminal || not_started) && final_count.is_some_and(|count| count != total) {
            return Err("job log snapshot does not match its final byte count".into());
        }
        let total = if terminal && !not_started {
            final_count
        } else {
            Some(total)
        };
        return Ok(view(bytes, total, "tail", true));
    }
    if let Some(bytes) = read_file(&control.join(stream.legacy), LIMIT)? {
        let total = receipt[stream.receipt_count].as_u64();
        if total.is_some_and(|count| count < bytes.len() as u64) {
            return Err("job log length exceeds its recorded byte count".into());
        }
        return Ok(view(&bytes, total, "prefix", true));
    }
    Ok(view(&[], None, "tail", false))
}

fn view(bytes: &[u8], total_bytes: Option<u64>, retention: &str, available: bool) -> Value {
    json!({
        "text": String::from_utf8_lossy(bytes),
        "bytes": bytes.len(),
        "total_bytes": total_bytes,
        "retention": retention,
        "available": available,
    })
}

pub(super) fn inspect(config: &Config, submitter: &str, id: &str) -> Result<Value, String> {
    let receipt = owned_receipt(config, submitter, id)?;
    let control = config.control(id);
    Ok(json!({
        "id": id,
        "worker": config.worker,
        "account": config.account,
        "submitter": submitter,
        "stdout": read_stream(&control, &receipt, STDOUT)?,
        "stderr": read_stream(&control, &receipt, STDERR)?,
    }))
}
