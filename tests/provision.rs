use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vog-provision-{}-{timestamp}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        Self(directory)
    }

    #[cfg(target_os = "macos")]
    fn public_key(&self) -> PathBuf {
        let private_key = self.0.join("fixture-key");
        let output = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(private_key)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        self.0.join("fixture-key.pub")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn voff_help_lists_operator_commands_and_the_worker_endpoint() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("voff smoke lifecycle"), "{help}");
    assert!(help.contains("voff provision submitter"), "{help}");
    assert!(
        help.contains("Internal worker endpoint\n  voff worker WORKER.json"),
        "{help}"
    );
}

#[test]
fn both_binaries_offer_worker_provisioning_help_without_shell_startup_files() {
    let fixture = Fixture::new();
    let startup = fixture.0.join("startup");
    fs::write(&startup, "exit 97\n").unwrap();

    for binary in [
        env!("CARGO_BIN_EXE_voff"),
        env!("CARGO_BIN_EXE_vog-offload"),
    ] {
        let output = Command::new(binary)
            .args(["provision", "worker", "--help"])
            .env("BASH_ENV", &startup)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains("--name NAME"), "{help}");
        assert!(help.contains("--submitter NAME"), "{help}");
        assert!(!help.contains("--worker"), "{help}");
        assert!(help.contains("--public-key"), "{help}");
        assert!(help.contains("--preview"), "{help}");
    }
}

#[test]
fn rejects_an_unknown_worker_option() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["provision", "worker", "--unsupported-option"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--unsupported-option"), "{error}");
}

#[test]
fn submitter_help_describes_name_default_worker_address_and_host_key() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["provision", "submitter", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--name NAME"), "{help}");
    assert!(help.contains("--worker NAME"), "{help}");
    assert!(!help.contains("--submitter"), "{help}");
    assert!(help.contains("short local hostname"), "{help}");
    assert!(help.contains("--address"), "{help}");
    assert!(help.contains("--host-key"), "{help}");
}

#[test]
fn missing_provision_values_report_flags_without_a_terminal() {
    for (role, supplied, missing) in [
        ("submitter", "--worker", "--address"),
        ("worker", "--name", "--submitter"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["provision", role, supplied, "synthetic", "--preview"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(missing), "{error}");
        assert!(error.contains("interactive terminal"), "{error}");
    }
}

#[test]
fn provision_rejects_role_specific_spellings_and_repeated_names() {
    for (role, flag) in [("submitter", "--submitter"), ("worker", "--worker")] {
        let old = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["provision", role, flag, "synthetic", "--preview"])
            .output()
            .unwrap();
        assert!(!old.status.success(), "{old:?}");
        assert!(String::from_utf8_lossy(&old.stderr).contains("use --name NAME"));

        let repeated = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["provision", role, "--name", "first", "--name", "second"])
            .output()
            .unwrap();
        assert!(!repeated.status.success(), "{repeated:?}");
        assert!(String::from_utf8_lossy(&repeated.stderr).contains("repeated --name"));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn previews_worker_provisioning_and_declines_apply_at_eof() {
    let fixture = Fixture::new();
    let profile = fixture.0.join("lifecycle profile.json");
    fs::write(&profile, "{}\n").unwrap();
    let public_key = fixture.public_key();

    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_voff"))
            .args([
                "provision",
                "worker",
                "--name",
                "synthetic",
                "--submitter",
                "synthetic-operator",
                "--public-key",
            ])
            .arg(&public_key)
            .arg("--profile")
            .arg(&profile)
            .args(["--nono", "/usr/bin/true"])
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let preview = run(&["--preview"]);
    assert!(preview.status.success(), "{preview:?}");
    assert!(preview.stderr.is_empty(), "{preview:?}");
    let plan = String::from_utf8(preview.stdout).unwrap();
    assert!(plan.contains("synthetic-operator"), "{plan}");
    assert!(plan.contains("vogworker"), "{plan}");
    assert!(plan.contains("Preview only"), "{plan}");
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let declined = run(&[]);
    assert!(declined.status.success(), "{declined:?}");
    let output = String::from_utf8(declined.stdout).unwrap();
    assert!(output.contains("No changes applied."), "{output}");
}
