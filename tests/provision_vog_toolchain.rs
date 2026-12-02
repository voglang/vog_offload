#![cfg(target_os = "macos")]

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SCRIPT: &str = include_str!("../scripts/provision-vog-toolchain");

struct Fixture {
    path: PathBuf,
    uid: String,
}

impl Fixture {
    fn new() -> Option<Self> {
        let id = |flag| {
            let output = Command::new("/usr/bin/id").arg(flag).output().unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        };
        let uid = id("-u");
        if uid == "0" {
            return None;
        }
        let output = Command::new("/usr/bin/mktemp")
            .args(["-d", "/private/tmp/voff-toolchain-fixture.XXXXXXXX"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let path = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
        let gid = path.metadata().unwrap().gid();
        let fixture = Self { path, uid };
        let root = fixture.path.display();
        fs::create_dir(fixture.path.join("opt")).unwrap();
        fs::create_dir(fixture.path.join("commands")).unwrap();
        let clt = fixture.path.join("clt");
        fs::create_dir_all(clt.join("SDKs/MacOSX.sdk")).unwrap();
        fs::create_dir_all(clt.join("usr/bin")).unwrap();
        for tool in ["clang", "make"] {
            let path = clt.join("usr/bin").join(tool);
            fs::write(&path, "").unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
        }
        // Redirect the test copy to disposable paths. Production has no
        // environment overrides for system paths or privilege checks.
        let script = SCRIPT
            .replace("opt=/opt", &format!("opt={root}/opt"))
            .replace(
                "clt=/Library/Developer/CommandLineTools",
                &format!("clt={root}/clt"),
            )
            .replace(
                "export PATH=/usr/bin:",
                &format!("export PATH={root}/commands:/usr/bin:"),
            )
            .replace("/usr/bin/sudo", &format!("{root}/commands/sudo"))
            .replace("\"$EUID\" -eq 0", &format!("\"$EUID\" -eq {}", fixture.uid))
            .replace("\"$2 0 $3\"", &format!("\"$2 {gid} $3\""))
            .replace("'0 0 600 1'", &format!("'{} {gid} 600 1'", fixture.uid))
            .replace(" 0 755", &format!(" {} 755", fixture.uid))
            .replace("-user root", &format!("-user {}", fixture.uid))
            .replace("-group wheel", &format!("-group {gid}"));
        fs::write(fixture.path.join("installer"), script).unwrap();
        fixture.command(
            "sudo",
            r##"
[ "$1" = -n ] && [ "$2" = -u ] && [ "$3" = "#$(/usr/bin/id -u)" ] && [ "$4" = -- ]
shift 4
if [ "$1" = /usr/bin/env ] && [ "${3-}" = /usr/bin/xcrun ]; then exit 0; fi
exec "$@"
"##,
        );
        fixture.command(
            "id",
            r#"
if [ "$1" = -Gn ]; then printf '%s\n' admin; else exec /usr/bin/id "$@"; fi
"#,
        );
        fixture.command("chown", "");
        fixture.command(
            "opam",
            r#"
command=$1
shift
if [ "$command" = switch ]; then command=$1; shift; fi
[ "$1" = --root ]
root=$2
shift 2
case "$command" in
    init)
        [ "$*" = '--bare --no-setup --no-opamrc --no default https://opam.ocaml.org' ]
        mkdir "$root"
        touch "$root/config"
        ;;
    list)
        if [ "$1" = --short ]; then
            if [ -f "$root/switch" ]; then cat "$root/switch"; fi
        else
            cat "$root/installed"
        fi
        ;;
    create)
        [ "$*" = "$1 --empty --no-install --no-switch --yes" ]
        mkdir "$1/_opam"
        printf '%s\n' "$1" >"$root/switch"
        ;;
    set-invariant)
        [ "$*" = "--switch $(cat "$root/switch") --no-action --yes ocaml-base-compiler.5.3.0" ]
        ;;
    install)
        switch=$(cat "$root/switch")
        [ "$*" = "--switch $switch --assume-depexts --yes ocaml-base-compiler.5.3.0 dune.3.23.1 bisect_ppx.2.8.3 ppxlib.0.35.0" ]
        shift 4
        printf '%s\n' install >>"$root/attempts"
        if [ -f "$(dirname "$0")/interrupt" ]; then exit 1; fi
        prefix=$switch/_opam
        mkdir -p "$prefix/bin" "$prefix/lib/bisect_ppx" "$prefix/lib/ppxlib"
        for package do
            mkdir -p "$prefix/.opam-switch/packages/$package"
            touch "$prefix/.opam-switch/packages/$package/opam"
        done
        printf '%s\n' "$@" >"$root/installed"
        touch "$prefix/lib/bisect_ppx/dune-package" "$prefix/lib/ppxlib/dune-package"
        cat >"$prefix/bin/ocamlopt" <<'TOOL'
#!/bin/sh
case "$1" in
    -version) printf '%s\n' 5.3.0 ;;
    -where) printf '%s/lib/ocaml\n' "$(dirname "$(dirname "$0")")" ;;
    *) exit 1 ;;
esac
TOOL
        ln -s ocamlopt "$prefix/bin/ocamlc"
        printf '#!/bin/sh\nprintf "3.23.1\\n"\n' >"$prefix/bin/dune"
        chmod 700 "$prefix/bin/ocamlopt" "$prefix/bin/dune"
        ;;
    *) exit 90 ;;
esac
"#,
        );
        Some(fixture)
    }

    fn command(&self, name: &str, body: &str) {
        let path = self.path.join("commands").join(name);
        fs::write(&path, format!("#!/bin/bash\nset -eu\n{body}")).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    fn run(&self) -> Output {
        self.invoke(&[], "y\n")
    }

    fn invoke(&self, arguments: &[&str], answer: &str) -> Output {
        let input = self.path.join("answer");
        fs::File::create(&input)
            .unwrap()
            .write_all(answer.as_bytes())
            .unwrap();
        Command::new("/bin/bash")
            .args(["-p", "installer"])
            .args(arguments)
            .current_dir(&self.path)
            .env_clear()
            .env("SUDO_UID", &self.uid)
            .stdin(Stdio::from(fs::File::open(input).unwrap()))
            .output()
            .unwrap()
    }

    fn switch(&self) -> PathBuf {
        self.path.join("opt/voff/toolchains/vog-ocaml-5.3.0")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).unwrap();
    }
}

fn mode(path: &Path) -> u32 {
    path.metadata().unwrap().permissions().mode() & 0o7777
}

#[test]
fn previews_and_declines_before_creating_the_installation() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let preview = fixture.invoke(&["--preview"], "");
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("dune.3.23.1"));
    assert!(plan.contains("https://opam.ocaml.org"));
    assert!(plan.contains("root:wheel"));
    assert!(plan.contains("Preview only"));
    assert!(!fixture.path.join("opt/voff").exists());

    let declined = fixture.invoke(&[], "n\n");
    assert!(declined.status.success(), "{declined:?}");
    let stdout = String::from_utf8_lossy(&declined.stdout);
    assert!(stdout.contains("Apply this plan? [y/N]"));
    assert!(stdout.contains("No changes applied."));
    assert!(!fixture.path.join("opt/voff").exists());
}

#[test]
fn resumes_an_interrupted_build_and_verifies_without_reinstalling() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let interrupt = fixture.path.join("commands/interrupt");
    fs::write(&interrupt, "").unwrap();
    let first = fixture.run();
    assert!(!first.status.success(), "{first:?}");
    assert!(
        String::from_utf8_lossy(&first.stderr).contains("opam installation failed"),
        "{first:?}"
    );
    assert_eq!(mode(&fixture.switch()), 0o700);

    fs::remove_file(interrupt).unwrap();
    let retry = fixture.invoke(&[], "");
    assert!(retry.status.success(), "{retry:?}");
    assert!(String::from_utf8_lossy(&retry.stdout).contains("Vog toolchain ready"));
    assert_eq!(mode(&fixture.switch()), 0o755);
    assert_eq!(mode(&fixture.switch().join("_opam/bin/dune")), 0o755);

    let ready = fixture.invoke(&[], "");
    assert!(ready.status.success(), "{ready:?}");
    assert!(String::from_utf8_lossy(&ready.stdout).contains("No changes applied"));
    let log = fixture
        .path
        .join("opt/voff/.vog-ocaml-5.3.0-build/opam/attempts");
    assert_eq!(fs::read_to_string(log).unwrap(), "install\ninstall\n");

    let dune = fixture.switch().join("_opam/bin/dune");
    fs::set_permissions(&dune, Permissions::from_mode(0o775)).unwrap();
    let unsafe_mode = fixture.run();
    assert!(!unsafe_mode.status.success(), "{unsafe_mode:?}");
    assert!(String::from_utf8_lossy(&unsafe_mode.stderr).contains("unsafe permissions"));
    assert_eq!(mode(&dune), 0o775);
}

#[test]
fn preserves_an_unmanaged_switch_path() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let switch = fixture.switch();
    fs::create_dir_all(switch.parent().unwrap()).unwrap();
    let target = fixture.path.join("occupied");
    fs::create_dir(&target).unwrap();
    symlink(&target, &switch).unwrap();
    let output = fixture.run();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unmanaged path exists"),
        "{output:?}"
    );
    assert_eq!(fs::read_link(switch).unwrap(), target);
    assert!(!fixture
        .path
        .join("opt/voff/.vog-ocaml-5.3.0-build")
        .exists());
}
