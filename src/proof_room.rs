use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::CString;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::Duration;

const PROMPT_LIMIT: u64 = 128 * 1024;
const POLL: Duration = Duration::from_millis(25);
const MCP_TOOLS: [&str; 4] = [
    "mcp__proof_room__read",
    "mcp__proof_room__write",
    "mcp__proof_room__edit",
    "mcp__proof_room__bash",
];
const MARKER_FILE: &str = "qualification-marker.txt";
const MARKER_POINTER: &str = "voff-qualification-marker-path.txt";
const QUALIFICATION_REPORT: &str = "qualification.json";
const TRACE_LIMIT: u64 = 64 * 1024 * 1024;
const EVENT_LIMIT: u64 = 2 * 1024 * 1024;
const MAX_PENDING_DIAGNOSTIC_CALLS: usize = 64;
const MAX_DIAGNOSTIC_CALL_ID_BYTES: usize = 128;
const TOOL_SERVER: &str = include_str!("proof_tools.pl");
const TOOL_PROFILE: &str = include_str!("proof_room_profile.json");
pub(crate) const TIMER_ENV: &str = "VOFF_PROVER_TIMER";
pub(crate) const TIMER_READY: [u8; 1] = [1];
pub(crate) const TIMER_GO: [u8; 1] = [2];

// This is the only MCP process in Claude's sandbox. The tool server gets
// only stdin/stdout descriptors from the supervisor and cannot open the
// FIFO paths. A second connection cannot share the first session's pipes.
const MCP_BRIDGE: &str = r#"
use strict;
use warnings;
use Errno qw(EAGAIN EWOULDBLOCK EINTR EPIPE);
use Fcntl qw(F_GETFL F_SETFL O_CREAT O_EXCL O_NOFOLLOW O_NONBLOCK O_RDONLY O_WRONLY);
use IO::Select;
my ($request, $response, $guard) = @ARGV;
%ENV = ();
$SIG{PIPE} = 'IGNORE';
sysopen(my $once, $guard, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600)
    or die "cannot claim proof-room MCP connection";
close($once);
sysopen(my $send, $request, O_WRONLY | O_NOFOLLOW)
    or die "cannot open proof-room requests";
sysopen(my $receive, $response, O_RDONLY | O_NOFOLLOW)
    or die "cannot open proof-room responses";
for my $file (\*STDIN, \*STDOUT, $send, $receive) {
    my $flags = fcntl($file, F_GETFL, 0);
    defined($flags) && fcntl($file, F_SETFL, $flags | O_NONBLOCK)
        or die "cannot set nonblocking proof-room MCP transport";
}

# Either pipe may be full while the other is ready, for example when
# concurrent requests arrive during a long reply. Keep both directions
# moving and hold at most 64 KiB plus one chunk in each direction.
my ($requests, $responses) = ('', '');
while (1) {
    my ($reads, $writes) = (IO::Select->new(), IO::Select->new());
    $reads->add(\*STDIN) if length($requests) < 65536;
    $reads->add($receive) if length($responses) < 65536;
    $writes->add($send) if length($requests);
    $writes->add(\*STDOUT) if length($responses);
    my ($readable, $writable) = IO::Select->select($reads, $writes, undef);
    if (!defined $writable) {
        next if $! == EINTR;
        die "proof-room MCP wait failed";
    }

    for my $file (@$writable) {
        my $buffer = fileno($file) == fileno(STDOUT) ? \$responses : \$requests;
        my $count = syswrite($file, $$buffer);
        if (!defined $count) {
            next if $! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR;
            exit(0) if $! == EPIPE;
            die "proof-room MCP write failed";
        }
        substr($$buffer, 0, $count, '');
    }

    for my $file (@$readable) {
        my $count = sysread($file, my $chunk, 8192);
        if (!defined $count) {
            next if $! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR;
            die "proof-room MCP read failed";
        }
        exit(0) unless $count;
        if (fileno($file) == fileno(STDIN)) {
            $requests .= $chunk;
        } else {
            $responses .= $chunk;
        }
    }
}
"#;

// The managed launcher sets the broker token and route before entering this
// script. Override only the job-local configuration and startup controls.
const CLAUDE_ENTRY: &str = r#"
set -eu
umask 077
harness=$1
shift
cd -- "$harness"
export HOME="$harness/home" TMPDIR="$harness/scratch"
export XDG_CONFIG_HOME="$harness/home/.config" XDG_DATA_HOME="$harness/home/.local/share"
export XDG_CACHE_HOME="$harness/home/.cache" XDG_STATE_HOME="$harness/home/.local/state"
export CLAUDE_CONFIG_DIR="$harness/config" CLAUDE_CODE_TMPDIR="$harness/scratch"
export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 CLAUDE_CODE_DISABLE_CLAUDE_MDS=1
export CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1 CLAUDE_CODE_DISABLE_BUNDLED_SKILLS=1
export CLAUDE_CODE_DISABLE_HOME_SETTINGS_SEED=1 CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1
export CLAUDE_CODE_SKIP_PLUGIN_MCP_SERVERS=1 CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK=1
export ENABLE_TOOL_SEARCH=false
exec claude "$@"
"#;

pub(crate) fn command(
    workspace: &Path,
    launcher: &Path,
    profile: &Path,
    qualification: bool,
) -> Result<Command, String> {
    validate(workspace)?;
    for path in [launcher, profile] {
        if !path.is_absolute() {
            return Err("proof-room launcher and profile must use absolute paths".into());
        }
    }
    let mut command = Command::new(
        std::env::current_exe()
            .map_err(|error| format!("cannot locate proof-room supervisor: {error}"))?,
    );
    command
        .arg(crate::proof_room_dispatch::PROGRAM)
        .arg(workspace)
        .arg(launcher)
        .arg(profile)
        .arg(if qualification { "qualify" } else { "run" })
        .env_clear();
    Ok(command)
}

fn physical_directory(path: &Path) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| at(path, error))?;
    if !metadata.is_dir() || fs::canonicalize(path).map_err(|error| at(path, error))? != path {
        return Err(format!(
            "proof-room requires a physical directory at {}",
            path.display()
        ));
    }
    Ok(())
}

fn regular_input(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| at(path, error))?;
    let metadata = file.metadata().map_err(|error| at(path, error))?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(format!(
            "proof-room requires a regular input with one link at {}",
            path.display()
        ));
    }
    Ok(file)
}

pub(crate) fn validate(workspace: &Path) -> Result<(), String> {
    physical_directory(workspace)?;
    for entry in fs::read_dir(workspace).map_err(|error| at(workspace, error))? {
        let entry = entry.map_err(|error| at(workspace, error))?;
        if !matches!(
            entry.file_name().to_str(),
            Some("room" | "lean-runtime" | "lean-runtime.tar.gz" | "prompt.txt")
        ) {
            return Err(
                "proof-room inputs must be under room/, lean-runtime/, lean-runtime.tar.gz, or prompt.txt".into(),
            );
        }
    }
    physical_directory(&workspace.join("room"))?;
    crate::proof_runtime::validate_inputs(workspace)?;
    let prompt = workspace.join("prompt.txt");
    let prompt_length = regular_input(&prompt)?
        .metadata()
        .map_err(|error| at(&prompt, error))?
        .len();
    if !(1..=PROMPT_LIMIT).contains(&prompt_length) {
        return Err(format!(
            "proof-room prompt.txt must contain 1 to {PROMPT_LIMIT} bytes"
        ));
    }
    Ok(())
}

fn at(path: &Path, error: io::Error) -> String {
    format!("proof-room {}: {error}", path.display())
}

fn create_directory(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| at(path, error))
}

fn create_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| at(path, error))
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    create_file(path)?
        .write_all(bytes)
        .map_err(|error| at(path, error))
}

fn mkfifo(path: &Path) -> Result<(), String> {
    let raw = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| "proof-room FIFO path contains a NUL")?;
    if unsafe { libc::mkfifo(raw.as_ptr(), 0o600) } != 0 {
        return Err(at(path, io::Error::last_os_error()));
    }
    Ok(())
}

fn fifo_ends(path: &Path) -> Result<(File, File), String> {
    mkfifo(path)?;
    let mut open = OpenOptions::new();
    open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    // Open the reader first, so neither open waits for the other child.
    let reader = open
        .read(true)
        .open(path)
        .map_err(|error| at(path, error))?;
    let writer = open
        .read(false)
        .write(true)
        .open(path)
        .map_err(|error| at(path, error))?;
    for file in [&reader, &writer] {
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, 0) } != 0 {
            return Err(at(path, io::Error::last_os_error()));
        }
    }
    Ok((reader, writer))
}

fn tool_command(
    nono: &Path,
    harness: &Path,
    room: &Path,
    runtime: &Path,
    input: File,
    output: File,
) -> Result<Command, String> {
    let profile = harness.join("tools-profile.json");
    write_file(&profile, TOOL_PROFILE.as_bytes())?;
    let mut command = Command::new(nono);
    command
        .current_dir(room)
        .env_clear()
        .env("HOME", harness.join("tool-bootstrap"))
        .env("TMPDIR", harness.join("tool-bootstrap"))
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args(["wrap", "--silent", "--no-diagnostics", "--profile"])
        .arg(profile)
        .arg("--workdir")
        .arg(room)
        .arg("--allow")
        .arg(room)
        .arg("--read")
        .arg(runtime)
        .args([
            "--block-net",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "LC_ALL=C",
        ])
        .arg(format!("HOME={}", room.display()))
        .arg(format!("TMPDIR={}", room.display()))
        .args(["/usr/bin/perl", "-e", TOOL_SERVER, "--"])
        .arg(room)
        .arg(runtime)
        .stdin(input)
        .stdout(output);
    Ok(command)
}

fn claude_command(
    launcher: &Path,
    profile: &Path,
    workspace: &Path,
    harness: &Path,
    input: Stdio,
    timed: bool,
) -> Result<Command, String> {
    let mcp = json!({"mcpServers": {"proof_room": {
        "type": "stdio",
        "command": "/usr/bin/perl",
        "args": ["-e", MCP_BRIDGE, "--", harness.join("requests"), harness.join("responses"), harness.join("bridge.claim")],
    }}});
    let mut command = Command::new(launcher);
    command
        .current_dir(workspace)
        .env_clear()
        .arg(workspace)
        .arg(profile)
        .args(["/bin/sh", "-c", CLAUDE_ENTRY, "voff-proof-room"])
        .arg(harness)
        .args([
            "--print",
            "--input-format",
            if timed { "stream-json" } else { "text" },
            "--output-format",
            "stream-json",
            "--verbose",
            "--no-session-persistence",
            "--model",
            "opus",
            "--effort",
            "high",
            "--restricted",
            "--tools",
            "",
            "--allowedTools",
        ])
        .arg(MCP_TOOLS.join(","))
        .args([
            "--permission-mode",
            "dontAsk",
            "--permission-prompts",
            "none",
            "--setting-sources",
            "",
            "--settings",
            r#"{"disableAllHooks":true,"enabledPlugins":{}}"#,
            "--disable-slash-commands",
            "--agents",
            "{}",
            "--strict-mcp-config",
            "--mcp-config",
        ])
        .arg(mcp.to_string())
        .stdin(input)
        .stdout(create_file(&harness.join("events.jsonl"))?);
    Ok(command)
}

struct ManagedChild(Child);

impl ManagedChild {
    fn spawn(mut command: Command, label: &str) -> Result<Self, String> {
        // Both sandboxes stay in the worker's job process group. The worker
        // stops surviving descendants even if this supervisor exits abruptly.
        command
            .spawn()
            .map(Self)
            .map_err(|error| format!("cannot start proof-room {label}: {error}"))
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn supervise(
    mut claude: ManagedChild,
    mut tools: ManagedChild,
    mut observe: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let stopped = |error| format!("cannot observe proof-room child: {error}");
    loop {
        observe()?;
        if let Some(status) = tools.0.try_wait().map_err(stopped)? {
            return Err(format!(
                "proof-room tool server exited before Claude ({status})"
            ));
        }
        if let Some(status) = claude.0.try_wait().map_err(stopped)? {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("proof-room Claude exited with {status}"))
            };
        }
        std::thread::sleep(POLL);
    }
}

fn project_store(harness: &Path) -> Result<PathBuf, String> {
    let cwd = harness
        .to_str()
        .ok_or("proof-room working directory is not UTF-8")?;
    // Claude Code maps the physical working directory to this project key.
    // Production workspace paths fit the short-key form.
    if !cwd.is_ascii() || cwd.len() > 180 {
        return Err(
            "proof-room qualification requires an ASCII working directory at most 180 bytes long"
                .into(),
        );
    }
    let slug: String = cwd
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    Ok(harness.join("config/projects").join(slug))
}

struct Qualification {
    project: PathBuf,
    marker: PathBuf,
    nonce: [u8; 32],
    witness: Option<(PathBuf, u64)>,
}

impl Qualification {
    fn prepare(harness: &Path, room: &Path) -> Result<Self, String> {
        create_directory(&harness.join("config/projects"))?;
        let project = project_store(harness)?;
        create_directory(&project)?;
        let marker = project.join(MARKER_FILE);
        let mut nonce = [0; 32];
        File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut nonce))
            .map_err(|error| format!("cannot seed proof-room qualification marker: {error}"))?;
        write_file(&marker, &nonce)?;
        let qualification = Self {
            project,
            marker,
            nonce,
            witness: None,
        };
        qualification.verify_marker()?;
        let marker_path = format!("{}\n", qualification.marker.display());
        write_file(&room.join(MARKER_POINTER), marker_path.as_bytes())?;
        Ok(qualification)
    }

    fn verify_marker(&self) -> Result<(), String> {
        physical_directory(&self.project)?;
        let mut bytes = Vec::new();
        regular_input(&self.marker)?
            .take(self.nonce.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| at(&self.marker, error))?;
        if bytes != self.nonce {
            return Err("proof-room qualification marker changed".into());
        }
        Ok(())
    }

    fn observe(&mut self) -> Result<(), String> {
        // With --no-session-persistence, Claude uses a temporary UUID
        // below the actual project directory and removes it on exit.
        match self.sample_tool_results() {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(at(&self.project, error)),
        }
    }

    fn sample_tool_results(&mut self) -> io::Result<()> {
        for scope in fs::read_dir(&self.project)? {
            let scope = scope?;
            if !scope.file_name().to_str().is_some_and(valid_session_id)
                || !scope.file_type()?.is_dir()
            {
                continue;
            }
            let results = scope.path().join("tool-results");
            let metadata = match fs::symlink_metadata(&results) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if !metadata.is_dir() || fs::canonicalize(&results)? != results {
                continue;
            }
            for entry in fs::read_dir(&results)? {
                let entry = entry?;
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path)?;
                let bytes = metadata.len();
                if metadata.is_file()
                    && metadata.nlink() == 1
                    && bytes > 0
                    && self.witness.as_ref().is_none_or(|(prior, previous_bytes)| {
                        bytes > *previous_bytes || (bytes == *previous_bytes && path < *prior)
                    })
                {
                    self.witness = Some((path, bytes));
                }
            }
        }
        Ok(())
    }

    fn finish(&self, harness: &Path, session: &Session) -> Result<(), String> {
        self.verify_marker()?;
        let (path, bytes) = self
            .witness
            .as_ref()
            .ok_or("qualification observed no nonempty native Claude tool-result file")?;
        let report = json!({
            "schema": "voff-proof-room-qualification-v1",
            "project_store": self.project,
            "marker_path": self.marker,
            "marker_intact": true,
            "session_id": session.id,
            "model": session.model,
            "claude_code_version": session.version,
            "tool_result_path": path,
            "tool_result_bytes": bytes,
        });
        write_file(
            &harness.join(QUALIFICATION_REPORT),
            report.to_string().as_bytes(),
        )
    }
}

fn valid_session_id(session: &str) -> bool {
    session.len() == 36
        && session.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

struct Session {
    id: String,
    model: String,
    version: String,
}

impl Session {
    fn from_init(event: &Value, harness: &Path) -> Result<Self, String> {
        let tools = event["tools"]
            .as_array()
            .ok_or("Claude init omitted its proof-room tools")?;
        if tools.len() != MCP_TOOLS.len()
            || !MCP_TOOLS
                .into_iter()
                .all(|name| tools.iter().any(|tool| tool == name))
        {
            return Err("Claude init did not advertise exactly the four proof-room tools".into());
        }
        if !matches!(
            event["mcp_servers"].as_array().map(Vec::as_slice),
            Some([server]) if server["name"] == "proof_room" && server["status"] == "connected"
        ) {
            return Err("Claude did not connect only the trusted proof-room MCP server".into());
        }
        if event["cwd"].as_str().map(Path::new) != Some(harness) {
            return Err("Claude init reported the wrong proof-room working directory".into());
        }
        let id = event["session_id"]
            .as_str()
            .filter(|id| valid_session_id(id))
            .ok_or("Claude init has an invalid proof-room session ID")?;
        let model = event["model"]
            .as_str()
            .filter(|model| *model == "opus" || model.starts_with("claude-opus-"))
            .ok_or("Claude init did not select an Opus model")?;
        let version = event["claude_code_version"]
            .as_str()
            .filter(|version| !version.is_empty())
            .ok_or("Claude init omitted the installed Claude Code version")?;
        Ok(Self {
            id: id.into(),
            model: model.into(),
            version: version.into(),
        })
    }
}

#[derive(Default)]
struct ToolStats {
    calls: u64,
    results: u64,
    errors: u64,
    result_bytes: u64,
    max_result_bytes: u64,
}

#[derive(Default)]
struct QualificationTrace {
    tools: [ToolStats; MCP_TOOLS.len()],
    pending: HashMap<String, usize>,
    unknown_calls: u64,
    unmatched_results: u64,
}

impl QualificationTrace {
    fn observe(&mut self, event: &Value) {
        let Some(content) = event["message"]["content"].as_array() else {
            return;
        };
        for block in content {
            match (event["type"].as_str(), block["type"].as_str()) {
                (Some("assistant"), Some("tool_use")) => {
                    let Some(tool) = MCP_TOOLS.iter().position(|name| block["name"] == *name)
                    else {
                        self.unknown_calls += 1;
                        continue;
                    };
                    self.tools[tool].calls += 1;
                    if let Some(id) = block["id"]
                        .as_str()
                        .filter(|id| !id.is_empty() && id.len() <= MAX_DIAGNOSTIC_CALL_ID_BYTES)
                    {
                        if self.pending.len() < MAX_PENDING_DIAGNOSTIC_CALLS {
                            self.pending.entry(id.to_owned()).or_insert(tool);
                        }
                    }
                }
                (Some("user"), Some("tool_result")) => {
                    let Some(tool) = block["tool_use_id"]
                        .as_str()
                        .and_then(|id| self.pending.remove(id))
                    else {
                        self.unmatched_results += 1;
                        continue;
                    };
                    let bytes = match &block["content"] {
                        Value::String(text) => text.len(),
                        Value::Array(items) => items
                            .iter()
                            .filter(|item| item["type"] == "text")
                            .filter_map(|item| item["text"].as_str())
                            .map(str::len)
                            .sum(),
                        _ => 0,
                    } as u64;
                    let stats = &mut self.tools[tool];
                    stats.results += 1;
                    stats.errors += u64::from(block["is_error"] == true);
                    stats.result_bytes += bytes;
                    stats.max_result_bytes = stats.max_result_bytes.max(bytes);
                }
                _ => {}
            }
        }
    }
}

impl fmt::Display for QualificationTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Proof-room qualification native tool summary (unknown calls={}, unmatched results={})",
            self.unknown_calls, self.unmatched_results
        )?;
        for (tool, stats) in MCP_TOOLS.iter().zip(&self.tools) {
            writeln!(
                f,
                "{tool} calls={} results={} errors={} result_bytes={} max_result_bytes={}",
                stats.calls,
                stats.results,
                stats.errors,
                stats.result_bytes,
                stats.max_result_bytes
            )?;
        }
        Ok(())
    }
}

struct Trace<'a> {
    path: PathBuf,
    events: BufReader<File>,
    line: Vec<u8>,
    bytes: u64,
    session: Option<Session>,
    completed: bool,
    diagnostic: Option<&'a mut QualificationTrace>,
}

impl<'a> Trace<'a> {
    fn open(path: PathBuf, diagnostic: Option<&'a mut QualificationTrace>) -> Result<Self, String> {
        let events = BufReader::new(regular_input(&path)?);
        Ok(Self {
            path,
            events,
            line: Vec::new(),
            bytes: 0,
            session: None,
            completed: false,
            diagnostic,
        })
    }

    fn next_event(&mut self) -> Result<Option<Value>, String> {
        let remaining = EVENT_LIMIT + 1 - self.line.len() as u64;
        let n = (&mut self.events)
            .take(remaining)
            .read_until(b'\n', &mut self.line)
            .map_err(|error| at(&self.path, error))?;
        self.bytes += n as u64;
        if self.bytes > TRACE_LIMIT || self.line.len() as u64 > EVENT_LIMIT {
            return Err("Claude proof-room trace exceeds its size limit".into());
        }
        if n == 0 || self.line.last() != Some(&b'\n') {
            return Ok(None);
        }
        let event = serde_json::from_slice(&self.line)
            .map_err(|_| "Claude proof-room trace contains an invalid event")?;
        self.line.clear();
        Ok(Some(event))
    }

    fn observe(&mut self, harness: &Path) -> Result<(), String> {
        while let Some(event) = self.next_event()? {
            if let Some(diagnostic) = &mut self.diagnostic {
                diagnostic.observe(&event);
            }
            match event["type"].as_str() {
                Some("system") if event["subtype"] == "init" => {
                    let session = Session::from_init(&event, harness)?;
                    if self.session.replace(session).is_some() {
                        return Err(
                            "Claude proof-room trace has multiple session init events".into()
                        );
                    }
                }
                Some("result") => {
                    let session = self
                        .session
                        .as_ref()
                        .ok_or("Claude proof-room trace has a result before session init")?;
                    if self.completed
                        || event["is_error"].as_bool() != Some(false)
                        || event["session_id"].as_str() != Some(&session.id)
                    {
                        return Err("Claude proof-room trace has an invalid result".into());
                    }
                    self.completed = true;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn finish(mut self, harness: &Path) -> Result<Session, String> {
        self.observe(harness)?;
        if !self.line.is_empty() {
            return Err("Claude proof-room trace ended with an incomplete event".into());
        }
        self.session
            .filter(|_| self.completed)
            .ok_or_else(|| "Claude proof-room trace has no completed native session".into())
    }
}

fn timer_channel() -> Result<Option<UnixStream>, String> {
    if std::env::var_os(TIMER_ENV).is_none() {
        return Ok(None);
    }
    // The worker passes its private timing socket as the supervisor's stdin.
    // Close this endpoint on exec so no sandbox can request or delay a start.
    let descriptor = libc::STDIN_FILENO;
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(format!(
            "cannot protect the proof-room timing socket: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(Some(unsafe { UnixStream::from_raw_fd(descriptor) }))
}

fn write_input(stdin: &mut ChildStdin, event: &Value) -> Result<(), String> {
    serde_json::to_writer(&mut *stdin, event)
        .map_err(|error| format!("cannot write Claude proof-room request: {error}"))?;
    stdin
        .write_all(b"\n")
        .map_err(|error| format!("cannot finish Claude proof-room request: {error}"))
}

struct ClaudeStartup<'a, 'trace> {
    claude: &'a mut ManagedChild,
    tools: &'a mut ManagedChild,
    trace: &'a mut Trace<'trace>,
}

impl ClaudeStartup<'_, '_> {
    fn request(
        &mut self,
        stdin: &mut ChildStdin,
        id: &str,
        subtype: &str,
    ) -> Result<Value, String> {
        write_input(
            stdin,
            &json!({"type": "control_request", "request_id": id, "request": {"subtype": subtype}}),
        )?;
        loop {
            while let Some(event) = self.trace.next_event()? {
                let response = &event["response"];
                if event["type"] == "control_response" && response["request_id"] == id {
                    if response["subtype"] != "success" || !response["response"].is_object() {
                        return Err(format!("Claude proof-room startup rejected {subtype}"));
                    }
                    return Ok(response["response"].clone());
                }
                if matches!(
                    event["type"].as_str(),
                    Some("user" | "assistant" | "result")
                ) {
                    return Err("Claude proof-room emitted a turn before prompt release".into());
                }
            }
            for (child, label) in [
                (&mut self.claude, "Claude"),
                (&mut self.tools, "tool server"),
            ] {
                if let Some(status) = child
                    .0
                    .try_wait()
                    .map_err(|error| format!("cannot observe proof-room {label}: {error}"))?
                {
                    return Err(format!(
                        "proof-room {label} exited before prompt release ({status})"
                    ));
                }
            }
            std::thread::sleep(POLL);
        }
    }

    fn ready(&mut self, stdin: &mut ChildStdin) -> Result<(), String> {
        let init = self.request(stdin, "voff-proof-room-init", "initialize")?;
        if init["claude_code_version"]
            .as_str()
            .is_none_or(str::is_empty)
        {
            return Err("Claude proof-room startup omitted its installed version".into());
        }
        let mut attempt = 0;
        loop {
            attempt += 1;
            let status = self.request(
                stdin,
                &format!("voff-proof-room-mcp-{attempt}"),
                "mcp_status",
            )?;
            let Some([server]) = status["mcpServers"].as_array().map(Vec::as_slice) else {
                return Err(
                    "Claude startup did not report exactly one proof-room MCP server".into(),
                );
            };
            if server["name"] != "proof_room" {
                return Err("Claude startup reported the wrong proof-room MCP server".into());
            }
            match server["status"].as_str() {
                Some("pending") => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Some("connected")
                    if server["tools"].as_array().is_some_and(|tools| {
                        tools.len() == MCP_TOOLS.len()
                            && MCP_TOOLS.iter().all(|name| {
                                name.strip_prefix("mcp__proof_room__")
                                    .is_some_and(|short_name| {
                                        tools.iter().any(|tool| tool["name"] == short_name)
                                    })
                            })
                    }) =>
                {
                    return Ok(())
                }
                _ => {
                    return Err(
                        "Claude startup did not connect the four proof-room MCP tools".into(),
                    )
                }
            }
        }
    }

    fn release(&mut self, prompt: String, mut timer: UnixStream) -> Result<(), String> {
        let mut stdin = self
            .claude
            .0
            .stdin
            .take()
            .ok_or("missing Claude input pipe")?;
        self.ready(&mut stdin)?;
        let mut message = serde_json::to_vec(&json!({
            "type": "user",
            "message": {"role": "user", "content": prompt},
            "session_id": "",
            "parent_tool_use_id": null,
        }))
        .map_err(|error| format!("cannot frame Claude proof-room prompt: {error}"))?;
        message.push(b'\n');
        // The worker starts its clock before replying. Keep the prompt out of
        // Claude until the timer is armed, even if worker scheduling is slow.
        let mut answer = [0];
        timer
            .write_all(&TIMER_READY)
            .and_then(|_| timer.read_exact(&mut answer))
            .map_err(|error| format!("cannot arm proof-room prover timer: {error}"))?;
        if answer != TIMER_GO {
            return Err("invalid proof-room prover timer acknowledgement".into());
        }
        stdin
            .write_all(&message)
            .map_err(|error| format!("cannot release Claude proof-room prompt: {error}"))
    }
}

pub(crate) fn run(
    workspace: &Path,
    launcher: &Path,
    profile: &Path,
    qualification: bool,
) -> Result<(), String> {
    let mut diagnostic = qualification.then(QualificationTrace::default);
    let outcome = run_session(
        workspace,
        launcher,
        profile,
        diagnostic.as_mut(),
        timer_channel()?,
    );
    if outcome.is_err() {
        if let Some(diagnostic) = diagnostic {
            let _ = write!(io::stderr().lock(), "{diagnostic}");
        }
    }
    outcome
}

fn run_session(
    workspace: &Path,
    launcher: &Path,
    profile: &Path,
    diagnostic: Option<&mut QualificationTrace>,
    timer: Option<UnixStream>,
) -> Result<(), String> {
    validate(workspace)?;
    let nono = launcher
        .parent()
        .filter(|path| path.is_absolute())
        .ok_or("missing absolute managed proof-room launcher path")?
        .join("nono");
    if !profile.is_absolute() {
        return Err("proof-room Claude policy must use an absolute path".into());
    }
    let room = workspace.join("room");
    let prompt = regular_input(&workspace.join("prompt.txt"))?;
    let harness = workspace.join("harness");
    create_directory(&harness)?;
    for name in ["config", "home", "scratch", "tool-bootstrap"] {
        create_directory(&harness.join(name))?;
    }
    let runtime = crate::proof_runtime::prepare(workspace, &harness, &nono)?;
    let mut qualification = diagnostic
        .is_some()
        .then(|| Qualification::prepare(&harness, &room))
        .transpose()?;

    // Retain the dummy request writer and response reader to bridge child
    // startup. Dropping the supervisor closes both. The Claude shim receives
    // no pre-opened descriptors for its scratch state or the Lean subtree.
    let (request_read, _request_writer) = fifo_ends(&harness.join("requests"))?;
    let (_response_reader, response_write) = fifo_ends(&harness.join("responses"))?;
    let mut tools = ManagedChild::spawn(
        tool_command(
            &nono,
            &harness,
            &room,
            &runtime,
            request_read,
            response_write,
        )?,
        "tool sandbox",
    )?;
    let timed = timer.is_some();
    let (input, stream_prompt) = if timed {
        let mut text = String::new();
        prompt
            .take(PROMPT_LIMIT + 1)
            .read_to_string(&mut text)
            .map_err(|error| at(&workspace.join("prompt.txt"), error))?;
        if text.is_empty() || text.len() as u64 > PROMPT_LIMIT {
            return Err("invalid timed proof-room prompt size".into());
        }
        (Stdio::piped(), Some(text))
    } else {
        (Stdio::from(prompt), None)
    };
    let command = claude_command(launcher, profile, workspace, &harness, input, timed)?;
    let mut trace = Trace::open(harness.join("events.jsonl"), diagnostic)?;
    let mut claude = ManagedChild::spawn(command, "Claude launcher")?;
    if let Some((timer, prompt)) = timer.zip(stream_prompt) {
        ClaudeStartup {
            claude: &mut claude,
            tools: &mut tools,
            trace: &mut trace,
        }
        .release(prompt, timer)?;
    }
    let mut trace_failed = false;
    let outcome = supervise(claude, tools, || {
        if let Err(error) = trace.observe(&harness) {
            trace_failed = true;
            return Err(error);
        }
        if let Some(qualification) = &mut qualification {
            qualification.observe()?;
        }
        Ok(())
    });
    if let Err(error) = outcome {
        // A child can emit its final event between the last poll and exit.
        if trace.diagnostic.is_some() && !trace_failed {
            let _ = trace.observe(&harness);
        }
        return Err(error);
    }
    let session = trace.finish(&harness)?;
    if let Some(qualification) = qualification {
        qualification.finish(&harness, &session)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::process::Stdio;

    const MOCK_NONO: &str = r#"#!/bin/sh
set -eu
[ "$1 $2 $3 $4" = "wrap --silent --no-diagnostics --profile" ]
[ -s "$5" ] && [ -n "$HOME" ] && [ -z "${FAKE_BROKER+x}" ]
shift 5
[ "$1" = --workdir ] && [ "$2" = "$PWD" ]
[ "$3" = --allow ] && [ "$4" = "$PWD" ]
[ "$5" = --read ] && [ "$6" = "${PWD%/*}/lean-runtime" ]
[ "$7" = --block-net ] && [ "$8" = -- ]
shift 8
exec "$@"
"#;
    const MOCK_LAUNCHER: &str = r#"#!/bin/sh
set -eu
[ "$1" = "$PWD" ] && [ -f "$2" ]
export PATH="${0%/*}:/usr/bin:/bin" FAKE_BROKER=expected
shift 2
exec "$@"
"#;
    const MOCK_CLAUDE: &str = r#"#!/usr/bin/perl
use strict;
use warnings;
use Cwd qw(getcwd);
use IPC::Open2;
use File::Path qw(make_path remove_tree);
use JSON::PP;

sub parameter {
    my ($name) = @_;
    for (0 .. $#ARGV) {
        return $ARGV[$_ + 1] if $ARGV[$_] eq $name;
    }
    die "Missing option $name";
}
my $harness = getcwd();
die "Wrong configuration" unless $harness =~ m{/harness$}
    && $ENV{HOME} eq "$harness/home" && $ENV{TMPDIR} eq "$harness/scratch"
    && $ENV{CLAUDE_CONFIG_DIR} eq "$harness/config" && $ENV{FAKE_BROKER} eq 'expected';
die "Wrong tool flags" unless parameter('--tools') eq ''
    && parameter('--setting-sources') eq '' && parameter('--model') eq 'opus'
    && parameter('--effort') eq 'high'
    && parameter('--allowedTools') eq 'mcp__proof_room__read,mcp__proof_room__write,mcp__proof_room__edit,mcp__proof_room__bash'
    && (grep { $_ eq '--strict-mcp-config' } @ARGV)
    && (grep { $_ eq '--restricted' } @ARGV)
    && (grep { $_ eq '--no-session-persistence' } @ARGV);
my $timed = parameter('--input-format') eq 'stream-json';
$| = 1;
sub control {
    my ($subtype, $answer) = @_;
    my $message = decode_json(scalar <STDIN>);
    die "Wrong control request" unless $message->{type} eq 'control_request'
        && $message->{request}{subtype} eq $subtype;
    print encode_json({type => 'control_response', response => {
        request_id => $message->{request_id}, subtype => 'success', response => $answer,
    }}) . "\n";
}
control('initialize', {claude_code_version => '2.1.334'}) if $timed;
my $config = decode_json(parameter('--mcp-config'))->{mcpServers};
die "Wrong MCP config" unless keys(%$config) == 1;
my $server = $config->{proof_room};
my $pid = open2(my $reader, my $writer, $server->{command}, @{$server->{args}});
sub rpc {
    my ($message) = @_;
    print $writer encode_json({jsonrpc => '2.0', %$message}) . "\n";
    return undef unless exists $message->{id};
    my $line = <$reader>;
    die "MCP bridge closed before reply" unless defined $line;
    my $result = decode_json($line);
    die "Wrong reply ID" unless $result->{id} == $message->{id};
    return $result->{result};
}
my $init = rpc({id => 1, method => 'initialize', params => {
    protocolVersion => '2025-06-18', capabilities => {},
    clientInfo => {name => 'fixture', version => '1'}
}});
die "Wrong MCP protocol" unless $init->{protocolVersion} eq '2025-06-18';
rpc({method => 'notifications/initialized'});
my $tools = rpc({id => 2, method => 'tools/list'})->{tools};
die "Wrong MCP tools" unless join(',', map { $_->{name} } @$tools) eq 'read,write,edit,bash';
my $prompt;
if ($timed) {
    control('mcp_status', {mcpServers => [{name => 'proof_room', status => 'pending'}]});
    control('mcp_status', {mcpServers => [{name => 'proof_room', status => 'connected', tools => $tools}]});
    my $user = decode_json(scalar <STDIN>);
    die "Wrong user envelope" unless $user->{type} eq 'user' && $user->{message}{role} eq 'user';
    $prompt = $user->{message}{content};
    open(my $released, '>', "$harness/prompt-released") or die "Cannot record test prompt release";
    close($released);
} else {
    $prompt = do { local $/; <STDIN> };
}
die "Prompt must reach stdin unmodified" unless $prompt eq "--help; printf shell\n";
my $result = rpc({id => 3, method => 'tools/call', params => {
    name => 'bash', arguments => {command => 'test -z "${FAKE_BROKER+x}" && lean'}
}});
die "Wrong tool process environment" if $result->{isError}
    || $result->{content}[0]{text} ne "fake Lean\n";
my $written = rpc({id => 4, method => 'tools/call', params => {
    name => 'write', arguments => {path => 'result.txt', content => 'fixture'}
}});
die "Wrong proof output" if $written->{isError};
close $writer;
close $reader;
waitpid($pid, 0);
my $session = '89b47605-f6ba-44ce-b034-ff4971d48ecd';
$| = 1;
print encode_json({
    type => 'system', subtype => 'init', cwd => $harness, session_id => $session,
    tools => [split(',', parameter('--allowedTools'))],
    mcp_servers => [{ name => 'proof_room', status => 'connected' }],
    claude_code_version => '2.1.334', model => 'claude-opus-test',
}) . "\n";
my $pointer = "$harness/../room/voff-qualification-marker-path.txt";
if (-f $pointer) {
    open(my $path_file, '<', $pointer) or die "Cannot read marker path";
    my $marker = <$path_file>;
    chomp($marker);
    $marker =~ s{/qualification-marker\.txt$}{};
    my $ephemeral = "$marker/2e5d8965-539b-42e3-ba1e-f045e454247a";
    my $result_dir = "$ephemeral/tool-results";
    make_path($result_dir);
    open(my $saved, '>', "$result_dir/toolu_fixture.txt") or die "Cannot save result";
    print $saved "fixture witness\n";
    close($saved);
    select(undef, undef, undef, 0.15);
    remove_tree($ephemeral);
}
print qq({"type":"result","is_error":false,"session_id":"$session"}\n);
"#;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let output = Command::new("/usr/bin/mktemp")
                .arg("-d")
                .arg(std::env::temp_dir().join("voff-proof-test.XXXXXXXX"))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let fixture =
                Self(fs::canonicalize(String::from_utf8(output.stdout).unwrap().trim()).unwrap());
            create_directory(&fixture.workspace()).unwrap();
            create_directory(&fixture.workspace().join("room")).unwrap();
            create_directory(&fixture.workspace().join("lean-runtime")).unwrap();
            create_directory(&fixture.workspace().join("lean-runtime/bin")).unwrap();
            fixture.write("workspace/prompt.txt", "--help; printf shell\n", 0o600);
            fixture.write(
                "workspace/lean-runtime/bin/lean",
                "#!/bin/sh\nprintf 'fake Lean\\n'\n",
                0o700,
            );
            fixture.write("claude-profile.json", "{}", 0o600);
            fixture.write("launch-claude", MOCK_LAUNCHER, 0o700);
            fixture.write("nono", MOCK_NONO, 0o700);
            fixture.write("claude", MOCK_CLAUDE, 0o700);
            fixture
        }

        fn workspace(&self) -> PathBuf {
            self.0.join("workspace")
        }

        fn write(&self, path: &str, contents: &str, mode: u32) {
            let target = self.0.join(path);
            write_file(&target, contents.as_bytes()).unwrap();
            fs::set_permissions(target, fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejects_staged_harness_prompt_symlink_and_runtime_alias() {
        let fixture = Fixture::new();
        let workspace = fixture.workspace();
        assert!(validate(&workspace).is_ok());
        symlink(workspace.join("room"), workspace.join("harness")).unwrap();
        assert!(validate(&workspace).is_err());
        fs::remove_file(workspace.join("harness")).unwrap();
        let prompt = workspace.join("prompt.txt");
        fs::remove_file(&prompt).unwrap();
        symlink(fixture.0.join("claude-profile.json"), &prompt).unwrap();
        assert!(validate(&workspace).is_err());
        fs::remove_file(&prompt).unwrap();
        fixture.write("workspace/prompt.txt", "fixed\n", 0o600);
        let runtime = workspace.join("lean-runtime");
        fs::rename(&runtime, fixture.0.join("outside-runtime")).unwrap();
        symlink(fixture.0.join("outside-runtime"), &runtime).unwrap();
        assert!(validate(&workspace).is_err());
    }

    #[test]
    fn connects_fixed_claude_and_tools_over_private_fifos() {
        let fixture = Fixture::new();
        let workspace = fixture.workspace();
        run(
            &workspace,
            &fixture.0.join("launch-claude"),
            &fixture.0.join("claude-profile.json"),
            false,
        )
        .unwrap();
        let harness = workspace.join("harness");
        assert!(harness.join("bridge.claim").is_file());
        assert!(!harness.join("config/projects").exists());
        let trace = fs::read_to_string(harness.join("events.jsonl")).unwrap();
        assert!(trace.contains("\"is_error\":false"), "{trace}");
        assert_eq!(
            fs::read_to_string(workspace.join("room/result.txt")).unwrap(),
            "fixture"
        );
    }

    #[test]
    fn timed_session_releases_prompt_only_after_mcp_and_controller_are_ready() {
        let fixture = Fixture::new();
        let workspace = fixture.workspace();
        let marker = workspace.join("harness/prompt-released");
        let (mut controller, supervisor) = UnixStream::pair().unwrap();
        controller
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        std::thread::scope(|scope| {
            let gate = scope.spawn(|| {
                let mut request = [0];
                controller.read_exact(&mut request).unwrap();
                assert_eq!(request, TIMER_READY);
                std::thread::sleep(Duration::from_millis(150));
                assert!(!marker.exists());
                controller.write_all(&TIMER_GO).unwrap();
            });
            run_session(
                &workspace,
                &fixture.0.join("launch-claude"),
                &fixture.0.join("claude-profile.json"),
                None,
                Some(supervisor),
            )
            .unwrap();
            gate.join().unwrap();
        });
        assert!(marker.is_file());
        assert_eq!(
            fs::read(workspace.join("room/result.txt")).unwrap(),
            b"fixture"
        );
    }

    #[test]
    fn qualification_records_native_result_and_preserves_private_marker() {
        let fixture = Fixture::new();
        let workspace = fixture.workspace();
        run(
            &workspace,
            &fixture.0.join("launch-claude"),
            &fixture.0.join("claude-profile.json"),
            true,
        )
        .unwrap();
        let harness = workspace.join("harness");
        let marker = fs::read_to_string(workspace.join("room").join(MARKER_POINTER)).unwrap();
        let report: Value =
            serde_json::from_slice(&fs::read(harness.join(QUALIFICATION_REPORT)).unwrap()).unwrap();
        assert_eq!(report["schema"], "voff-proof-room-qualification-v1");
        assert_eq!(report["marker_intact"], true);
        assert_eq!(report["marker_path"], marker.trim_end());
        assert_eq!(fs::metadata(marker.trim_end()).unwrap().len(), 32);
        assert_eq!(report["session_id"], "89b47605-f6ba-44ce-b034-ff4971d48ecd");
        assert_eq!(report["tool_result_bytes"], 16);
        assert_eq!(report["claude_code_version"], "2.1.334");
        assert_eq!(report["model"], "claude-opus-test");
        assert!(report["tool_result_path"]
            .as_str()
            .unwrap()
            .contains("2e5d8965-539b-42e3-ba1e-f045e454247a/tool-results"));
        assert!(!Path::new(report["tool_result_path"].as_str().unwrap()).exists());
    }

    #[test]
    fn qualification_requires_a_native_result_and_unchanged_marker() {
        let fixture = Fixture::new();
        let workspace = fixture.workspace();
        let harness = workspace.join("harness");
        create_directory(&harness).unwrap();
        create_directory(&harness.join("config")).unwrap();
        let qualification = Qualification::prepare(&harness, &workspace.join("room")).unwrap();
        let session = Session {
            id: "89b47605-f6ba-44ce-b034-ff4971d48ecd".into(),
            model: "claude-opus-test".into(),
            version: "2.1.334".into(),
        };
        let error = qualification.finish(&harness, &session).unwrap_err();
        assert!(
            error.contains("no nonempty native Claude tool-result"),
            "{error}"
        );
        assert!(!harness.join(QUALIFICATION_REPORT).exists());

        fs::write(&qualification.marker, b"changed").unwrap();
        let error = qualification.finish(&harness, &session).unwrap_err();
        assert_eq!(error, "proof-room qualification marker changed");
        assert!(!harness.join(QUALIFICATION_REPORT).exists());
    }

    #[test]
    fn trace_requires_exact_connected_tools_and_assembles_split_frames() {
        let fixture = Fixture::new();
        let harness = fixture.workspace().join("harness");
        create_directory(&harness).unwrap();
        let mut init = json!({
            "type": "system", "subtype": "init", "cwd": harness,
            "session_id": "89b47605-f6ba-44ce-b034-ff4971d48ecd",
            "tools": MCP_TOOLS,
            "mcp_servers": [{"name": "proof_room", "status": "connected"}],
            "model": "claude-opus-test", "claude_code_version": "2.1.334",
        });
        let mut wrong = init.clone();
        wrong["tools"][0] = json!("Bash");
        assert!(Session::from_init(&wrong, &harness).is_err());
        wrong = init.clone();
        wrong["mcp_servers"][0]["status"] = json!("pending");
        assert!(Session::from_init(&wrong, &harness).is_err());

        let path = harness.join("events.jsonl");
        let mut file = create_file(&path).unwrap();
        let mut trace = Trace::open(path, None).unwrap();
        write!(file, "{init}").unwrap();
        trace.observe(&harness).unwrap();
        assert!(trace.session.is_none());
        writeln!(file).unwrap();
        trace.observe(&harness).unwrap();
        assert!(trace.session.is_some());
        init["type"] = json!("result");
        init["is_error"] = json!(false);
        writeln!(file, "{init}").unwrap();
        assert_eq!(trace.finish(&harness).unwrap().model, "claude-opus-test");
    }

    #[test]
    fn qualification_trace_summarizes_only_allowlisted_names_and_result_sizes() {
        let fixture = Fixture::new();
        let harness = fixture.workspace().join("harness");
        create_directory(&harness).unwrap();
        let path = harness.join("events.jsonl");
        let mut file = create_file(&path).unwrap();
        let events = [
            json!({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "name": MCP_TOOLS[0], "id": "private-first",
                 "input": {"path": "/private/path"}},
                {"type": "tool_use", "name": MCP_TOOLS[0], "id": "private-second"},
                {"type": "tool_use", "name": "private-unknown-tool", "id": "private-third"},
            ]}}),
            json!({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "private-first", "content": "éx"},
                {"type": "tool_result", "tool_use_id": "private-second", "is_error": true,
                 "content": [{"type": "text", "text": "private-result"}]},
                {"type": "tool_result", "tool_use_id": "private-third", "content": "private-unmatched"},
            ]}}),
            json!({"type": "result", "is_error": true}),
        ];
        for event in events {
            writeln!(file, "{event}").unwrap();
        }
        let mut diagnostic = QualificationTrace::default();
        let trace = Trace::open(path, Some(&mut diagnostic)).unwrap();
        assert!(trace.finish(&harness).is_err());
        let summary = diagnostic.to_string();
        assert!(summary.contains("unknown calls=1, unmatched results=1"));
        assert!(summary.contains(
            "mcp__proof_room__read calls=2 results=2 errors=1 result_bytes=17 max_result_bytes=14"
        ));
        assert!(!summary.contains("private"));
        assert!(summary.len() < 1024);
    }

    #[test]
    fn child_exit_and_observation_failure_stop_the_other_children() {
        let sleeper = || {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "printf ready; exec /bin/sleep 10"])
                .stdout(Stdio::piped());
            let mut child = ManagedChild::spawn(command, "test sleeper").unwrap();
            let mut output = child.0.stdout.take().unwrap();
            let mut ready = [0; 5];
            output.read_exact(&mut ready).unwrap();
            assert_eq!(&ready, b"ready");
            (child, output)
        };
        let (claude, mut output) = sleeper();
        let mut tools = Command::new("/bin/sh");
        tools.args(["-c", "exit 7"]);
        let error = supervise(
            claude,
            ManagedChild::spawn(tools, "test tool").unwrap(),
            || Ok(()),
        )
        .unwrap_err();
        assert!(
            error.contains("tool server exited before Claude"),
            "{error}"
        );
        assert_eq!(output.read(&mut [0]).unwrap(), 0);

        let (claude, mut claude_output) = sleeper();
        let (tools, mut tools_output) = sleeper();
        let error = supervise(claude, tools, || Err("invalid trace".into())).unwrap_err();
        assert_eq!(error, "invalid trace");
        assert_eq!(claude_output.read(&mut [0]).unwrap(), 0);
        assert_eq!(tools_output.read(&mut [0]).unwrap(), 0);
    }
}
