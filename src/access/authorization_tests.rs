use super::*;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const NAME: &str = "fixture-laptop";
const OTHER_NAME: &str = "other-laptop";
const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    config: PathBuf,
    binding: PathBuf,
    key: PathBuf,
}

impl Fixture {
    fn new(use_xdg: bool) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "voff-authorization-{}-{timestamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let home = root.join("fixture home");
        let config = if use_xdg {
            root.join("xdg config")
        } else {
            home.join(".config")
        };
        let binding = config.join("vog-offload/.submitter/submitter");
        let key = home.join(".ssh/vog-offload/id_ed25519.pub");
        for path in [&binding, &key] {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(path.parent().unwrap())
                .unwrap();
        }
        write_private(&binding, &format!("{NAME}\n"));
        write_private(&key, &format!("ssh-ed25519 {BLOB} fixture comment\n"));
        Self {
            root,
            home,
            config,
            binding,
            key,
        }
    }

    fn local(&self) -> LocalSubmitter {
        LocalSubmitter {
            uid: fs::metadata(&self.home).unwrap().uid(),
            home: self.home.clone(),
            config_home: Some(self.config.clone()),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn write_private(path: &Path, contents: &str) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
}

fn normalized(blob: &str) -> String {
    format!("ssh-ed25519 {blob}\n")
}

fn unexpected_prompt(prompt: &str) -> Result<String, String> {
    panic!("unexpected prompt: {prompt}")
}

fn unexpected_key_read(path: &str) -> Result<String, String> {
    panic!("unexpected explicit key read: {path}")
}

fn resolve_unattended(
    name: Option<&str>,
    path: Option<&str>,
    local: &LocalSubmitter,
) -> Result<(String, String), String> {
    resolve(
        name,
        path,
        false,
        Some(local),
        unexpected_prompt,
        unexpected_key_read,
    )
}

#[test]
fn matching_name_uses_the_provisioned_key_without_a_key_prompt() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    for (name, interactive) in [(Some(NAME), false), (Some(NAME), true), (None, false)] {
        assert_eq!(
            resolve(
                name,
                None,
                interactive,
                Some(&local),
                unexpected_prompt,
                unexpected_key_read,
            )
            .unwrap(),
            (NAME.into(), normalized(BLOB))
        );
    }
    let mut prompts = Vec::new();
    assert_eq!(
        resolve(
            None,
            None,
            true,
            Some(&local),
            |prompt| {
                prompts.push(prompt.to_owned());
                Ok(String::new())
            },
            unexpected_key_read,
        )
        .unwrap(),
        (NAME.into(), normalized(BLOB))
    );
    assert_eq!(prompts, [format!("Submitter name [{NAME}]: ")]);
}

#[test]
fn choosing_a_different_submitter_requires_its_key() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    let mut answers = [OTHER_NAME, "other.pub"].into_iter();
    let mut prompts = Vec::new();
    assert_eq!(
        resolve(
            None,
            None,
            true,
            Some(&local),
            |prompt| {
                prompts.push(prompt.to_owned());
                Ok(answers.next().expect("unexpected prompt").into())
            },
            |path| {
                assert_eq!(path, "other.pub");
                Ok(normalized(OTHER_BLOB))
            },
        )
        .unwrap(),
        (OTHER_NAME.into(), normalized(OTHER_BLOB))
    );
    assert_eq!(
        prompts,
        [
            format!("Submitter name [{NAME}]: "),
            "Submitter Ed25519 public key file: ".into(),
        ]
    );
    let error = resolve_unattended(Some(OTHER_NAME), None, &local).unwrap_err();
    assert!(error.contains("--public-key FILE"), "{error}");
}

#[test]
fn explicit_keys_take_priority_and_require_a_name() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    for supplied in [NAME, OTHER_NAME] {
        for path in ["override.pub", "-"] {
            assert_eq!(
                resolve(
                    Some(supplied),
                    Some(path),
                    false,
                    Some(&local),
                    unexpected_prompt,
                    |read_path| {
                        assert_eq!(read_path, path);
                        Ok(normalized(OTHER_BLOB))
                    },
                )
                .unwrap(),
                (supplied.into(), normalized(OTHER_BLOB))
            );
        }
    }
    let error = resolve_unattended(None, Some("override.pub"), &local).unwrap_err();
    assert!(error.contains("--name NAME"), "{error}");
    assert_eq!(
        resolve(
            None,
            Some("override.pub"),
            true,
            Some(&local),
            |prompt| {
                assert_eq!(prompt, "Submitter name: ");
                Ok(OTHER_NAME.into())
            },
            |path| {
                assert_eq!(path, "override.pub");
                Ok(normalized(OTHER_BLOB))
            },
        )
        .unwrap(),
        (OTHER_NAME.into(), normalized(OTHER_BLOB))
    );
    let error = resolve(
        Some(NAME),
        Some("missing.pub"),
        false,
        Some(&local),
        unexpected_prompt,
        |_| Err("explicit key unavailable".into()),
    )
    .unwrap_err();
    assert!(error.contains("explicit key unavailable"), "{error}");
}

#[test]
fn xdg_changes_the_binding_location_and_keeps_the_dedicated_key_in_the_home() {
    let fixture = Fixture::new(true);
    let mut local = fixture.local();
    let fallback = fixture
        .home
        .join(".config/vog-offload/.submitter/submitter");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(fallback.parent().unwrap())
        .unwrap();
    write_private(&fallback, &format!("{OTHER_NAME}\n"));
    let misplaced_key = fixture.config.join("id_ed25519.pub");
    write_private(&misplaced_key, &normalized(OTHER_BLOB));

    assert_eq!(local.saved_name().as_deref(), Some(NAME));
    assert_eq!(local.public_key(), Some(normalized(BLOB)));
    for config_home in [None, Some(PathBuf::new()), Some(PathBuf::from("relative"))] {
        local.config_home = config_home;
        assert_eq!(local.saved_name().as_deref(), Some(OTHER_NAME));
        assert_eq!(local.public_key(), Some(normalized(BLOB)));
    }
}

#[test]
fn missing_identity_files_require_explicit_values() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    fs::remove_file(&fixture.key).unwrap();
    let error = resolve_unattended(Some(NAME), None, &local).unwrap_err();
    assert!(error.contains("--public-key FILE"), "{error}");
    assert_eq!(
        resolve(
            Some(NAME),
            None,
            true,
            Some(&local),
            |prompt| {
                assert_eq!(prompt, "Submitter Ed25519 public key file: ");
                Ok("replacement.pub".into())
            },
            |path| {
                assert_eq!(path, "replacement.pub");
                Ok(normalized(OTHER_BLOB))
            },
        )
        .unwrap(),
        (NAME.into(), normalized(OTHER_BLOB))
    );

    write_private(&fixture.key, &normalized(BLOB));
    fs::remove_file(&fixture.binding).unwrap();
    let error = resolve_unattended(None, None, &local).unwrap_err();
    assert!(error.contains("--name NAME"), "{error}");
    let error = resolve_unattended(Some(NAME), None, &local).unwrap_err();
    assert!(error.contains("--public-key FILE"), "{error}");
}

#[test]
fn discovery_rejects_symlinks_and_unsafe_modes_in_both_identity_paths() {
    let fixture = Fixture::new(true);
    let local = fixture.local();
    for path in [
        &fixture.binding,
        fixture.binding.parent().unwrap(),
        &fixture.config,
    ] {
        reject_untrusted_path(path, || local.saved_name());
    }
    for path in [&fixture.key, fixture.key.parent().unwrap()] {
        reject_untrusted_path(path, || local.public_key());
    }
}

fn reject_untrusted_path(path: &Path, read: impl Fn() -> Option<String>) {
    assert!(read().is_some());
    let baseline = fs::metadata(path).unwrap();
    let unsafe_mode = if baseline.is_dir() { 0o770 } else { 0o640 };
    fs::set_permissions(path, fs::Permissions::from_mode(unsafe_mode)).unwrap();
    assert!(read().is_none(), "accepted unsafe mode on {path:?}");
    fs::set_permissions(path, baseline.permissions()).unwrap();

    let original = path.with_extension("original");
    fs::rename(path, &original).unwrap();
    symlink(&original, path).unwrap();
    assert!(read().is_none(), "followed symlink at {path:?}");
    fs::remove_file(path).unwrap();
    if baseline.is_file() {
        fs::hard_link(&original, path).unwrap();
        assert!(read().is_none(), "accepted hard link at {path:?}");
        fs::remove_file(path).unwrap();
    }
    fs::rename(&original, path).unwrap();
}

#[test]
fn discovery_rejects_malformed_identity_files() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    for content in [format!("{NAME}\n{OTHER_NAME}\n"), "invalid name\n".into()] {
        fs::write(&fixture.binding, content).unwrap();
        assert!(local.saved_name().is_none());
    }
    for content in [
        "ssh-ed25519 broken\n",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n",
    ] {
        fs::write(&fixture.key, content).unwrap();
        assert!(local.public_key().is_none());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn discovery_rejects_a_public_key_file_with_an_acl() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    assert_eq!(local.public_key(), Some(normalized(BLOB)));
    chmod_acl(&fixture.key, &["+a", "everyone allow write"]);
    assert_eq!(fs::metadata(&fixture.key).unwrap().mode() & 0o777, 0o600);
    assert!(local.public_key().is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn discovery_accepts_the_macos_home_acl_that_denies_deletion() {
    let fixture = Fixture::new(false);
    let local = fixture.local();
    chmod_acl(&fixture.home, &["+a", "everyone deny delete"]);
    let saved_name = local.saved_name();
    let public_key = local.public_key();
    chmod_acl(&fixture.home, &["-a#", "0"]);
    assert_eq!(saved_name.as_deref(), Some(NAME));
    assert_eq!(public_key, Some(normalized(BLOB)));
}

#[cfg(target_os = "macos")]
fn chmod_acl(path: &Path, args: &[&str]) {
    let output = std::process::Command::new("/bin/chmod")
        .args(args)
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}
