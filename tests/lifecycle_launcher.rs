use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const RECIPE: &str = include_str!("../scripts/lifecycle-nono");
const PROFILE: &str = include_str!("../scripts/lifecycle-profile.json");

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let pattern = std::env::temp_dir().join("voff-launcher.XXXXXX");
        let output = Command::new("/usr/bin/mktemp")
            .arg("-d")
            .arg(pattern)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
        Self(path.canonicalize().unwrap())
    }

    fn executable(&self, path: &Path, script: &str) {
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn launcher_builds_artifacts_with_the_network_block_flag() {
    let fixture = Fixture::new();
    let root = fixture.0.join("Application Support/org.voglang.voff");
    fs::create_dir_all(&root).unwrap();
    let profile = root.join("profile.json");
    let recipe = root.join("lifecycle-nono");
    let nono = root.join("nono");
    fs::write(&profile, PROFILE).unwrap();
    fixture.executable(&recipe, RECIPE);
    fixture.executable(
        &nono,
        r#"#!/bin/bash
set -eu
[[ "$#" == 15 && "$1" == wrap && "$2" == --silent && "$3" == --no-diagnostics ]]
[[ "$4" == --profile && "$5" == "$VOFF_PROFILE" ]]
[[ "$6" == --workdir && "$7" == "$PWD" && "$8" == --allow && "$9" == "$PWD" ]]
[[ "${10}" == --block-net && "${11}" == -- && "${12}" == /bin/bash && "${13}" == -ec ]]
[[ ! -e artifact.txt ]]
: > sandbox-checked
shift 11
exec "$@"
"#,
    );

    for (name, input, expected) in [
        ("alpha", b"alpha\n".as_slice(), b"ALPHA\n".as_slice()),
        ("beta", b"beta\n".as_slice(), b"BETA\n".as_slice()),
    ] {
        let workspace = root.join(format!("job {name}"));
        fs::create_dir(&workspace).unwrap();
        fs::write(workspace.join("input.txt"), input).unwrap();
        if name == "beta" {
            fs::write(workspace.join("release-beta"), b"").unwrap();
        }
        let output = Command::new(&recipe)
            .args([&nono, &profile, &workspace])
            .env_clear()
            .env("PATH", root.join("empty-path"))
            .env("DEVELOPER_DIR", root.join("missing-developer-tools"))
            .env("VOFF_PROFILE", &profile)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(workspace.join("sandbox-checked").is_file());
        assert_eq!(fs::read(workspace.join("artifact.txt")).unwrap(), expected);
        assert!(!workspace.join("lifecycle.mk").exists());
    }
}
