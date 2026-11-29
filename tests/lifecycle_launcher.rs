use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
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
fn launcher_resolves_make_before_nono_and_builds_with_bash_and_network_blocked() {
    let fixture = Fixture::new();
    let root = &fixture.0;
    let clt = root.join("Command Line Tools");
    let xcode = root.join("Xcode Developer");
    let workspace = root.join("job workspace");
    let profile = root.join("profile.json");
    let recipe = root.join("lifecycle-nono");
    let nono = root.join("nono");
    let clt_make = clt.join("usr/bin/make");
    let xcode_make = xcode.join("usr/bin/make");
    let boundary = root.join("sandbox-started");
    let selections = root.join("selections");
    fs::create_dir_all(clt_make.parent().unwrap()).unwrap();
    fs::create_dir_all(xcode_make.parent().unwrap()).unwrap();
    fs::create_dir(&workspace).unwrap();
    fs::write(&profile, PROFILE).unwrap();
    fs::write(workspace.join("input.txt"), b"alpha\n").unwrap();

    fixture.executable(
        &recipe,
        &RECIPE
            .replace("/usr/bin/xcode-select", "/usr/bin/false")
            .replace("/usr/bin/xcrun", "/usr/bin/false")
            .replace("/Library/Developer/CommandLineTools", clt.to_str().unwrap())
            .replace(
                "/Applications/Xcode.app/Contents/Developer",
                xcode.to_str().unwrap(),
            ),
    );
    fixture.executable(
        &nono,
        r#"#!/bin/bash
set -eu
[[ "$#" == 17 && "$1" == wrap && "$2" == --silent && "$3" == --no-diagnostics ]]
[[ "$4" == --profile && "$5" == "$VOFF_PROFILE" ]]
[[ "$6" == --workdir && "$7" == "$PWD" && "$8" == --allow && "$9" == "$PWD" ]]
[[ "${10}" == --block-net && "${11}" == -- && "${12}" == /bin/bash && "${13}" == -ec ]]
[[ "${16}" == "$VOFF_MAKE" && "${17}" == "$VOFF_DEVELOPER" ]]
printf '%s\n' nono >> "$VOFF_SELECTIONS"
: > "$VOFF_BOUNDARY"
shift 11
exec "$@"
"#,
    );
    let run = |developer: &Path, make: &Path| {
        Command::new(&recipe)
            .args([&nono, &profile, &workspace])
            .env_clear()
            .env("DEVELOPER_DIR", root.join("Unsupported installation"))
            .env("VOFF_PROFILE", &profile)
            .env("VOFF_DEVELOPER", developer)
            .env("VOFF_BOUNDARY", &boundary)
            .env("VOFF_SELECTIONS", &selections)
            .env("VOFF_MAKE", make)
            .output()
            .unwrap()
    };

    symlink("/usr/bin/make", &clt_make).unwrap();
    let shim = run(&clt, &clt_make);
    assert!(!shim.status.success(), "{shim:?}");
    assert!(
        String::from_utf8_lossy(&shim.stderr)
            .contains("lifecycle smoke requires a concrete make from Command Line Tools"),
        "{shim:?}"
    );
    assert!(!boundary.exists());
    assert!(!selections.exists());

    fixture.executable(
        &xcode_make,
        r#"#!/bin/bash
set -eu
[[ -f "$VOFF_BOUNDARY" && "$DEVELOPER_DIR" == "$VOFF_DEVELOPER" && "$TMPDIR" == "$PWD" ]]
[[ "$*" == '-rR MAKEFILEPATH= -f lifecycle.mk artifact.txt' ]]
[[ "$(/usr/bin/head -n 1 lifecycle.mk)" == 'SHELL := /bin/bash' ]]
printf '%s\n' make >> "$VOFF_SELECTIONS"
unset DEVELOPER_DIR
exec /usr/bin/make "$@"
"#,
    );
    let fallback = run(&xcode, &xcode_make);
    assert!(fallback.status.success(), "{fallback:?}");
    assert_eq!(fs::read_to_string(&selections).unwrap(), "nono\nmake\n");
    let artifact = workspace.join("artifact.txt");
    assert_eq!(fs::read(&artifact).unwrap(), b"ALPHA\n");

    fs::remove_file(&artifact).unwrap();
    fs::remove_file(&clt_make).unwrap();
    symlink(&xcode_make, &clt_make).unwrap();
    let preferred = run(&clt, &clt_make);
    assert!(preferred.status.success(), "{preferred:?}");
    assert_eq!(
        fs::read_to_string(&selections).unwrap(),
        "nono\nmake\nnono\nmake\n"
    );
    assert_eq!(fs::read(&artifact).unwrap(), b"ALPHA\n");
}
