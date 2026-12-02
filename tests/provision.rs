mod common;

use common::run_in_terminal;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "voff-provision-{}-{timestamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        Self(directory)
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
    assert!(
        help.contains("voff smoke [lifecycle|isolation|watch|cancel|claude|glm|codex]"),
        "{help}"
    );
    assert!(help.contains("voff watch [--after CURSOR]"), "{help}");
    assert!(help.contains("--provider claude|glm|codex"), "{help}");
    assert!(help.contains("[--codex]"), "{help}");
    assert!(
        help.contains("[--claude | --claude-token-file FILE]"),
        "{help}"
    );
    assert!(help.contains("[--glm | --glm-key-file FILE]"), "{help}");
    assert!(
        help.contains("On the submitter\n  voff submitter provision"),
        "{help}"
    );
    assert!(help.contains("voff submitter pair worker"), "{help}");
    assert!(!help.contains("voff route add"), "{help}");
    assert!(
        help.contains("On the worker as administrator\n  sudo voff worker provision"),
        "{help}"
    );
    assert!(help.contains("sudo voff worker status"), "{help}");
    assert!(
        help.contains(
            "sudo voff worker uninstall [--preview] [--archive-dir PATH | --delete-data]"
        ),
        "{help}"
    );
    assert!(
        help.contains("voff submitter share-key [--address HOST]"),
        "{help}"
    );
    assert!(!help.contains("--admin-host"), "{help}");
    assert!(!help.contains("revoke-key"), "{help}");
    assert!(
        help.contains(
            "sudo voff worker authorize submitter [--name NAME --fingerprint SHA256:FINGERPRINT]"
        ),
        "{help}"
    );
    assert!(help.contains("sudo voff worker revoke submitter"), "{help}");
    assert!(
        help.contains("Internal worker endpoint\n  voff worker WORKER.json"),
        "{help}"
    );
}

#[test]
fn role_help_lists_subcommands_without_loading_worker_config() {
    for flag in ["--help", "-h"] {
        for (args, commands) in [
            (
                ["worker", flag].as_slice(),
                [
                    "voff worker provision",
                    "voff worker status",
                    "voff worker uninstall --help",
                    "sudo voff worker authorize submitter",
                    "sudo voff worker revoke submitter",
                ]
                .as_slice(),
            ),
            (
                ["submitter", flag].as_slice(),
                [
                    "voff submitter provision",
                    "voff submitter pair worker",
                    "voff submitter share-key",
                ]
                .as_slice(),
            ),
            (
                ["submitter", "pair", flag].as_slice(),
                ["voff submitter pair worker", "--worker NAME"].as_slice(),
            ),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_voff"))
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
            assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
            let help = String::from_utf8(output.stdout).unwrap();
            for command in commands {
                assert!(help.contains(command), "{args:?}: {help}");
            }
        }
    }
}

#[test]
fn enrollment_help_describes_worker_approval_and_authenticated_pairing() {
    for (args, phrases) in [
        (
            ["worker", "authorize", "submitter", "--help"].as_slice(),
            [
                "--name NAME",
                "--fingerprint SHA256:FINGERPRINT",
                "pending enrollment request",
            ]
            .as_slice(),
        ),
        (
            ["submitter", "share-key", "--help"].as_slice(),
            [
                "voff submitter share-key [--address HOST]",
                "provisioned name and public key",
                "pending enrollment",
                "authenticate and",
                "over Tailscale or loopback",
            ]
            .as_slice(),
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        for phrase in phrases {
            assert!(help.contains(phrase), "{help}");
        }
        assert!(!help.contains("--admin-host"), "{help}");
    }
}

#[test]
fn share_key_requires_an_address_without_a_terminal() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["submitter", "share-key"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("missing --address HOST"), "{error}");
}

#[test]
fn share_key_prompts_for_an_omitted_address_in_a_terminal() {
    let output = run_in_terminal(
        Command::new(env!("CARGO_BIN_EXE_voff")).args(["submitter", "share-key"]),
        b"fixture user\n",
    );
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"Worker address: ");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("use a DNS name, IPv4 address or unbracketed IPv6 address for --address"),
        "{error}"
    );
}

#[test]
fn share_key_requires_a_provisioned_identity_without_writing_config() {
    let fixture = Fixture::new();
    let config = fixture.0.join("config");

    for address in ["127.0.0.1", "worker.example.test"] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["submitter", "share-key", "--address", address])
            .env("XDG_CONFIG_HOME", &config)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{address}: {output:?}");
        assert!(output.stdout.is_empty(), "{address}: {output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("cannot read the provisioned submitter name and public key. Run voff submitter provision."), "{address}: {error}");
        assert!(!config.exists());
    }
}

#[test]
fn submitter_commands_reject_the_old_remote_access_flow() {
    for action in ["share-key", "revoke-key"] {
        for opts in [
            ["--admin-host", "fixture-admin"].as_slice(),
            ["--admin-host", "fixture-admin", "--help"].as_slice(),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_voff"))
                .args(["submitter", action])
                .args(opts)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{action}: {output:?}");
            assert!(output.stdout.is_empty(), "{action}: {output:?}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("voff submitter share-key [--address HOST]"),
                "{action}: {error}"
            );
            assert!(!error.contains("--admin-host"), "{action}: {error}");
        }
    }
}

#[test]
fn worker_access_commands_reject_the_old_remote_spelling_even_with_help() {
    for action in ["authorize", "revoke"] {
        for opts in [
            ["--admin-host", "fixture-admin"].as_slice(),
            ["--admin-host", "fixture-admin", "--help"].as_slice(),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_voff"))
                .args(["worker", action, "submitter"])
                .args(opts)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{action}: {output:?}");
            assert!(output.stdout.is_empty(), "{action}: {output:?}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("unknown option --admin-host"),
                "{action}: {error}"
            );
            assert!(
                error.contains(&format!(
                    "Run sudo voff worker {action} submitter on the worker host."
                )),
                "{action}: {error}"
            );
        }
    }
}

#[test]
fn worker_status_help_runs_without_worker_state_or_credentials() {
    for flag in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["worker", "status", flag])
            .env_clear()
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let help = String::from_utf8_lossy(&output.stdout);
        for expected in [
            "sudo voff worker status",
            "active, inactive, and uncertain jobs",
            "for all submitters on this worker",
            "disk usage by job and path",
        ] {
            assert!(help.contains(expected), "{help}");
        }
    }
}

#[test]
fn worker_status_rejects_config_and_remote_host_arguments() {
    for args in [
        ["--config", "fixture.json"].as_slice(),
        ["--admin-host", "lab"].as_slice(),
        ["fixture.json"].as_slice(),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["worker", "status"])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("voff worker status takes no arguments"),
            "{error}"
        );
    }
}

#[test]
fn worker_status_requires_sudo_for_an_ordinary_user() {
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(account.status.success(), "{account:?}");
    if unsafe { libc::geteuid() } == 0 || account.stdout == b"voffworker\n" {
        return;
    }
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["worker", "status"])
        .env_clear()
        .env("USER", "voffworker")
        .env("LOGNAME", "voffworker")
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("run sudo voff worker status"));
}

#[test]
fn voff_offers_worker_provisioning_help_without_shell_startup_files() {
    let fixture = Fixture::new();
    let startup = fixture.0.join("startup");
    fs::write(&startup, "exit 97\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["worker", "provision", "--help"])
        .env("BASH_ENV", &startup)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--name NAME"), "{help}");
    assert!(
        help.contains("sudo voff worker provision --claude"),
        "{help}"
    );
    assert!(help.contains("--claude-token-file FILE"), "{help}");
    assert!(help.contains("sudo voff worker provision --glm"), "{help}");
    assert!(help.contains("--glm-key-file FILE"), "{help}");
    assert!(!help.contains("--submitter"), "{help}");
    assert!(!help.contains("--worker"), "{help}");
    assert!(!help.contains("--public-key"), "{help}");
    assert!(!help.contains("--profile"), "{help}");
    assert!(help.contains("voff worker authorize submitter"), "{help}");
    assert!(help.contains("--preview"), "{help}");
    assert!(help.contains("standard macOS Homebrew locations"), "{help}");
    assert!(help.contains("brew install nono"), "{help}");
    assert!(
        help.contains("https://nono.sh/docs/cli/getting_started/installation"),
        "{help}"
    );
    assert!(help.contains("sudo voff worker provision"), "{help}");
}

#[test]
fn voff_offers_worker_uninstall_help_without_shell_startup_files() {
    let fixture = Fixture::new();
    let startup = fixture.0.join("startup");
    fs::write(&startup, "exit 97\n").unwrap();

    for flag in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(["worker", "uninstall", flag])
            .env("BASH_ENV", &startup)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let help = String::from_utf8_lossy(&output.stdout);
        assert!(
            help.contains(
                "Usage: voff worker uninstall [--preview] [--archive-dir PATH | --delete-data]"
            ),
            "{help}"
        );
        for expected in [
            "Archive, Delete, or Cancel",
            "~/voff-archive",
            "typing DELETE",
        ] {
            assert!(help.contains(expected), "{help}");
        }
    }
}

#[test]
fn provisioning_and_uninstall_start_from_a_deleted_working_directory() {
    let fixture = Fixture::new();
    let directory = fixture.0.join("working-directory");

    for (role, action) in [
        ("worker", "provision"),
        ("worker", "uninstall"),
        ("submitter", "provision"),
    ] {
        fs::create_dir(&directory).unwrap();
        // Remove the child shell's working directory before it execs the CLI.
        let output = Command::new("/bin/bash")
            .current_dir(&directory)
            .env_clear()
            .args([
                "-c",
                "/bin/rmdir \"$1\" && shift && exec \"$@\"",
                "voff-test",
            ])
            .arg(&directory)
            .args([env!("CARGO_BIN_EXE_voff"), role, action, "--help"])
            .output()
            .unwrap();
        assert!(!directory.exists());
        assert!(output.status.success(), "{role} {action}: {output:?}");
        assert!(output.stderr.is_empty(), "{role} {action}: {output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.starts_with(&format!("Usage: voff {role} {action}")),
            "{help}"
        );
    }
}

#[test]
fn rejects_an_unknown_worker_option() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["worker", "provision", "--unsupported-option"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--unsupported-option"), "{error}");
}

#[test]
fn worker_provision_rejects_a_custom_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args([
            "worker",
            "provision",
            "--profile",
            "custom.json",
            "--preview",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown option --profile"));
}

#[test]
fn submitter_and_pairing_help_describe_their_own_inputs() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["submitter", "provision", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--name NAME"), "{help}");
    assert!(help.contains("local hostname"), "{help}");
    assert!(!help.contains("--worker"), "{help}");

    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["submitter", "pair", "worker", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--worker NAME"), "{help}");
    assert!(help.contains("--address HOST"), "{help}");
    assert!(help.contains("--host-key FILE"), "{help}");
    assert!(
        help.contains("addresses confirmed to belong to this machine"),
        "{help}"
    );
    assert!(
        help.contains("over pinned SSH and verifies the worker's reported name"),
        "{help}"
    );
    assert!(
        help.contains("to require a particular name from that connection"),
        "{help}"
    );
    assert!(help.contains("Run on the submitter"), "{help}");
    assert!(help.contains("voff status --host NAME"), "{help}");
    assert!(!help.contains("--name"), "{help}");
}

#[test]
fn submitter_commands_ignore_shell_startup_files() {
    let fixture = Fixture::new();
    let startup = fixture.0.join("startup");
    fs::write(&startup, "exit 97\n").unwrap();

    for (args, usage) in [
        (
            ["submitter", "provision", "--help"].as_slice(),
            "voff submitter provision",
        ),
        (
            ["submitter", "pair", "worker", "--help"].as_slice(),
            "voff submitter pair worker",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(args)
            .env("BASH_ENV", &startup)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.starts_with(&format!("Usage: {usage}")), "{help}");
    }
}

#[test]
fn worker_provision_rejects_an_explicit_nono_flag_without_a_path() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args(["worker", "provision", "--preview", "--nono"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("missing or repeated --nono"), "{error}");
}

#[test]
fn worker_apply_requires_sudo_before_prompting() {
    // Exercise the actual CLI without applying worker changes.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_voff"));
        command.args(["worker", "provision"]);
        command
    };
    for output in [
        run_in_terminal(&mut command(), b""),
        command().stdin(Stdio::null()).output().unwrap(),
    ] {
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("requires administrator privileges"),
            "{error}"
        );
        assert!(
            error.contains("sudo voff worker provision with the same options"),
            "{error}"
        );
        assert!(
            error.contains("You will review the plan and confirm before any changes are made."),
            "{error}"
        );
        assert!(!error.contains("Worker name:"), "{error}");
    }
}

#[test]
fn provisioning_a_submitter_rejects_pairing_flags() {
    let output = Command::new(env!("CARGO_BIN_EXE_voff"))
        .args([
            "submitter",
            "provision",
            "--worker",
            "synthetic",
            "--preview",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("voff submitter pair worker --worker NAME"));
}

#[test]
fn rejects_previous_provisioning_and_pairing_spellings() {
    for (old, current) in [
        (["provision", "worker", "--help"], "voff worker provision"),
        (
            ["provision", "submitter", "--help"],
            "voff submitter provision",
        ),
        (["pair", "worker", "--help"], "voff submitter pair worker"),
        (["route", "add", "--help"], "voff submitter pair worker"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args(old)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{old:?}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(current));
    }
}

#[test]
fn provision_rejects_role_specific_spellings_and_repeated_names() {
    for (role, flag) in [("submitter", "--submitter"), ("worker", "--worker")] {
        let old = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args([role, "provision", flag, "synthetic", "--preview"])
            .output()
            .unwrap();
        assert!(!old.status.success(), "{old:?}");
        assert!(String::from_utf8_lossy(&old.stderr).contains("use --name NAME"));

        let repeated = Command::new(env!("CARGO_BIN_EXE_voff"))
            .args([role, "provision", "--name", "first", "--name", "second"])
            .output()
            .unwrap();
        assert!(!repeated.status.success(), "{repeated:?}");
        assert!(String::from_utf8_lossy(&repeated.stderr).contains("repeated --name"));
    }
}

#[test]
fn submitter_commands_reject_repeated_preview_and_missing_name_values() {
    for (command, name_flag) in [
        (["submitter", "provision"].as_slice(), "--name"),
        (["submitter", "pair", "worker"].as_slice(), "--worker"),
    ] {
        let run = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_voff"))
                .args(command)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .unwrap()
        };
        let repeated = run(&["--preview", "--preview"]);
        assert!(!repeated.status.success(), "{command:?}: {repeated:?}");
        assert!(String::from_utf8_lossy(&repeated.stderr).contains("repeated --preview"));

        for args in [
            [name_flag].as_slice(),
            [name_flag, ""].as_slice(),
            [name_flag, "--preview"].as_slice(),
        ] {
            let missing = run(args);
            assert!(
                !missing.status.success(),
                "{command:?} {args:?}: {missing:?}"
            );
            let error = String::from_utf8_lossy(&missing.stderr);
            assert!(
                error.contains(&format!("{name_flag} needs a value")),
                "{error}"
            );
        }
    }
}
