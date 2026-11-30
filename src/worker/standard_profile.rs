use super::{controlled_file, err, private_dir, sync_dir};
use serde::{de, Deserialize, Deserializer};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) const PINNED: &str = "standard_profile_pinned";
const SIZE_LIMIT: usize = 4096;
const FILE_NAME: &str = "standard-profile.json";
const HOMEBREW_MACOS: &str = "homebrew_macos";
const EXCLUDED_GROUPS: &[&str] = &[
    "system_read_macos",
    "system_read_linux_core",
    "system_write_macos",
    "system_write_linux",
    "user_tools",
    HOMEBREW_MACOS,
    "homebrew_linux",
];
const READ_DIRS: &[&str] = &[
    "/bin",
    "/usr/bin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/share",
    "/System/Library",
];
const READ_FILES: &[&str] = &[
    "/Library/Developer/CommandLineTools/usr/bin/make",
    "/Applications/Xcode.app/Contents/Developer/usr/bin/make",
    // Older submitters granted these files with homebrew_macos excluded.
    "/opt/homebrew/bin/uv",
    "/opt/homebrew/bin/rustup",
    "/opt/homebrew/opt/rustup/libexec/bin/rustup",
];
const PATH_DIRS: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
    "/opt/homebrew/bin",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    #[serde(deserialize_with = "object")]
    meta: Meta,
    #[serde(deserialize_with = "object")]
    groups: Groups,
    #[serde(deserialize_with = "object")]
    filesystem: Filesystem,
    #[serde(deserialize_with = "object")]
    network: Network,
    #[serde(deserialize_with = "object")]
    environment: Environment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    name: String,
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Groups {
    #[serde(default)]
    include: Vec<String>,
    exclude: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filesystem {
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    read_file: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    block: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Environment {
    #[serde(deserialize_with = "object")]
    set_vars: Variables,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Variables {
    #[serde(rename = "VOFF_JOB_PATH")]
    path: String,
}

// Serde's derived struct visitor also accepts positional arrays. Require
// objects at every level before the derived visitor validates fields.
fn object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

fn validate_meta(field: &str, value: &str, limit: usize) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > limit || value.chars().any(char::is_control) {
        return Err(format!(
            "standard profile {field} must be nonempty text, at most {limit} bytes, without control characters"
        ));
    }
    Ok(())
}

fn validate_subset<'a>(
    field: &str,
    values: impl IntoIterator<Item = &'a str>,
    allowed: &[&str],
) -> Result<(), String> {
    let mut seen = Vec::new();
    for value in values {
        if !allowed.contains(&value) {
            return Err(format!("standard profile {field} disallows {value:?}"));
        }
        if seen.contains(&value) {
            return Err(format!("standard profile {field} repeats {value:?}"));
        }
        seen.push(value);
    }
    Ok(())
}

fn validate_groups(groups: &Groups) -> Result<(), String> {
    validate_subset(
        "groups.include",
        groups.include.iter().map(String::as_str),
        &[HOMEBREW_MACOS],
    )?;
    validate_subset(
        "groups.exclude",
        groups.exclude.iter().map(String::as_str),
        EXCLUDED_GROUPS,
    )?;
    let excludes = |group: &str| groups.exclude.iter().any(|name| name == group);
    for required in EXCLUDED_GROUPS
        .iter()
        .filter(|&&group| group != HOMEBREW_MACOS)
    {
        if !excludes(required) {
            return Err(format!(
                "standard profile groups.exclude requires {required:?}"
            ));
        }
    }
    let includes_homebrew = !groups.include.is_empty();
    let excludes_homebrew = excludes(HOMEBREW_MACOS);
    if includes_homebrew == excludes_homebrew {
        return Err(format!(
            "standard profile groups must explicitly include or exclude {HOMEBREW_MACOS:?} exactly once"
        ));
    }
    Ok(())
}

pub(super) fn admit(text: &str) -> Result<String, String> {
    if text.len() > SIZE_LIMIT {
        return Err(format!("standard profile exceeds {SIZE_LIMIT} bytes"));
    }
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let profile: Profile =
        object(&mut deserializer).map_err(|error| format!("invalid standard profile: {error}"))?;
    deserializer
        .end()
        .map_err(|error| format!("invalid standard profile: {error}"))?;
    validate_meta("meta.name", &profile.meta.name, 120)?;
    validate_meta("meta.description", &profile.meta.description, 480)?;
    validate_groups(&profile.groups)?;
    validate_subset(
        "filesystem.read",
        profile.filesystem.read.iter().map(String::as_str),
        READ_DIRS,
    )?;
    validate_subset(
        "filesystem.read_file",
        profile.filesystem.read_file.iter().map(String::as_str),
        READ_FILES,
    )?;
    if !profile.network.block {
        return Err("standard profile requires network.block to be true".into());
    }
    validate_subset(
        "environment.set_vars.VOFF_JOB_PATH",
        profile.environment.set_vars.path.split(':'),
        PATH_DIRS,
    )?;
    crate::digest(text.as_bytes())
}

pub(super) fn persist(control: &Path, text: &str) -> Result<(), String> {
    // The stage and registry locks serialize publication with receipt acceptance.
    let temporary = control.join("standard-profile.new");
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
    fs::rename(temporary, control.join(FILE_NAME)).map_err(err)?;
    sync_dir(control)
}

pub(super) fn verify(control: &Path, digest: &str) -> Result<PathBuf, String> {
    private_dir(control, false)?;
    let path = control.join(FILE_NAME);
    let file = controlled_file(&path, false)
        .map_err(|error| format!("cannot open pinned standard profile: {error}"))?;
    let metadata = file.metadata().map_err(err)?;
    if metadata.nlink() != 1 || metadata.mode() & 0o7777 != 0o600 {
        return Err("unsafe pinned standard profile file".into());
    }
    let mut bytes = Vec::new();
    file.take(SIZE_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() > SIZE_LIMIT || crate::digest(&bytes)? != digest {
        return Err("pinned standard profile failed its integrity check".into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const DEFAULT: &str = include_str!("../../scripts/standard-profile.json");

    #[test]
    fn admits_default_and_narrower_permissions_with_exact_byte_digests() {
        assert_eq!(admit(DEFAULT), crate::digest(DEFAULT.as_bytes()));
        let mut narrow: Value = serde_json::from_str(DEFAULT).unwrap();
        assert_eq!(narrow["groups"]["include"], json!(["homebrew_macos"]));
        assert_eq!(
            narrow["filesystem"]["read_file"],
            json!([
                "/Library/Developer/CommandLineTools/usr/bin/make",
                "/Applications/Xcode.app/Contents/Developer/usr/bin/make",
            ])
        );
        narrow["groups"].as_object_mut().unwrap().remove("include");
        narrow["groups"]["exclude"]
            .as_array_mut()
            .unwrap()
            .push(json!("homebrew_macos"));
        narrow["filesystem"]["read_file"] = json!([
            "/Library/Developer/CommandLineTools/usr/bin/make",
            "/Applications/Xcode.app/Contents/Developer/usr/bin/make",
            "/opt/homebrew/bin/uv",
            "/opt/homebrew/bin/rustup",
            "/opt/homebrew/opt/rustup/libexec/bin/rustup",
        ]);
        let previous_default = narrow.to_string();
        assert_eq!(
            admit(&previous_default),
            crate::digest(previous_default.as_bytes())
        );
        narrow["filesystem"] = json!({"read": ["/bin"]});
        narrow["environment"]["set_vars"]["VOFF_JOB_PATH"] = json!("/bin:/opt/homebrew/bin");
        let compact = narrow.to_string();
        let pretty = serde_json::to_string_pretty(&narrow).unwrap();
        assert_eq!(admit(&compact), crate::digest(compact.as_bytes()));
        assert_eq!(admit(&pretty), crate::digest(pretty.as_bytes()));
        assert_ne!(admit(&compact), admit(&pretty));
    }

    #[test]
    fn rejects_unknown_duplicate_and_nonobject_settings() {
        for (key, value, expected) in [
            (
                "meta",
                r#"{"name":"ok","name":"again","description":"ok"}"#,
                "duplicate field `name`",
            ),
            (
                "groups",
                r#"{"include":[],"include":["homebrew_macos"],"exclude":[]}"#,
                "duplicate field `include`",
            ),
            ("groups", r#"{"include":null,"exclude":[]}"#, "sequence"),
            ("groups", r#"{"include":[]}"#, "missing field `exclude`"),
            (
                "filesystem",
                r#"{"read":[],"read":[]}"#,
                "duplicate field `read`",
            ),
            (
                "filesystem",
                r#"{"write":["/tmp"]}"#,
                "unknown field `write`",
            ),
            (
                "network",
                r#"{"block":true,"block":false}"#,
                "duplicate field `block`",
            ),
            (
                "network",
                r#"{"block":true,"allow":["example.invalid"]}"#,
                "unknown field `allow`",
            ),
            (
                "environment",
                r#"{"set_vars":{"VOFF_JOB_PATH":"/bin","VOFF_JOB_PATH":"/usr/bin"}}"#,
                "duplicate field `VOFF_JOB_PATH`",
            ),
            (
                "environment",
                r#"{"set_vars":{"VOFF_JOB_PATH":"/bin","DYLD_INSERT_LIBRARIES":"/tmp/lib"}}"#,
                "unknown field `DYLD_INSERT_LIBRARIES`",
            ),
            ("environment", r#"{"set_vars":["/bin"]}"#, "a JSON object"),
            ("meta", r#"["name","description"]"#, "a JSON object"),
            ("network", r#"[true]"#, "a JSON object"),
            ("filesystem", "null", "a JSON object"),
        ] {
            let mut profile: Value = serde_json::from_str(DEFAULT).unwrap();
            profile.as_object_mut().unwrap().remove(key);
            let previous = profile.to_string();
            let text = format!(
                "{}, {key:?}: {value}}}",
                previous.strip_suffix('}').unwrap()
            );
            assert!(
                admit(&text).unwrap_err().contains(expected),
                "{key}: {value}"
            );
        }
        for (text, expected) in [
            (
                format!("{{\"network\":{{\"block\":true}},{}", &DEFAULT[1..]),
                "duplicate field `network`",
            ),
            (
                format!("{{\"extends\":\"other\",{}", &DEFAULT[1..]),
                "unknown field `extends`",
            ),
            (format!("{DEFAULT} true"), "trailing characters"),
            ("[]".into(), "a JSON object"),
        ] {
            assert!(admit(&text).unwrap_err().contains(expected), "{expected}");
        }
    }

    #[test]
    fn requires_an_explicit_homebrew_choice_and_rejects_other_includes() {
        let mut omitted: Value = serde_json::from_str(DEFAULT).unwrap();
        omitted["groups"].as_object_mut().unwrap().remove("include");
        assert!(admit(&omitted.to_string())
            .unwrap_err()
            .contains("explicitly include or exclude"));
        for (includes, exclude_homebrew, expected) in [
            (json!([]), false, "explicitly include or exclude"),
            (
                json!(["homebrew_macos"]),
                true,
                "explicitly include or exclude",
            ),
            (
                json!(["homebrew_macos", "homebrew_macos"]),
                false,
                "groups.include repeats \"homebrew_macos\"",
            ),
            (
                json!(["homebrew_macos", "user_tools"]),
                false,
                "groups.include disallows \"user_tools\"",
            ),
            (
                json!(["homebrew_linux"]),
                true,
                "groups.include disallows \"homebrew_linux\"",
            ),
        ] {
            let mut profile: Value = serde_json::from_str(DEFAULT).unwrap();
            profile["groups"]["include"] = includes;
            if exclude_homebrew {
                profile["groups"]["exclude"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("homebrew_macos"));
            }
            let error = admit(&profile.to_string()).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn rejects_wider_permissions_and_malformed_metadata() {
        for (section, key, value, expected) in [
            ("network", "block", json!(false), "network.block"),
            (
                "groups",
                "exclude",
                json!([]),
                "requires \"system_read_macos\"",
            ),
            (
                "filesystem",
                "read",
                json!(["/opt/homebrew"]),
                "disallows \"/opt/homebrew\"",
            ),
            (
                "filesystem",
                "read",
                json!(["/usr/bin/.."]),
                "disallows \"/usr/bin/..\"",
            ),
            (
                "filesystem",
                "read",
                json!(["/bin", "/bin"]),
                "repeats \"/bin\"",
            ),
            (
                "filesystem",
                "read_file",
                json!(["/usr/bin"]),
                "filesystem.read_file",
            ),
            (
                "filesystem",
                "read_file",
                json!(["/opt/homebrew/bin/brew"]),
                "disallows \"/opt/homebrew/bin/brew\"",
            ),
            (
                "filesystem",
                "read_file",
                json!(["/opt/homebrew/bin"]),
                "disallows \"/opt/homebrew/bin\"",
            ),
            ("meta", "name", json!("blank\nname"), "meta.name"),
            (
                "meta",
                "description",
                json!("x".repeat(481)),
                "meta.description",
            ),
        ] {
            let mut profile: Value = serde_json::from_str(DEFAULT).unwrap();
            profile[section][key] = value;
            assert!(
                admit(&profile.to_string()).unwrap_err().contains(expected),
                "{section}.{key}"
            );
        }
        for path in [
            "",
            ":/bin",
            "/bin:",
            "/bin:.",
            "/bin:/bin",
            "/usr/local/bin",
            "$HOME/bin",
        ] {
            let mut profile: Value = serde_json::from_str(DEFAULT).unwrap();
            profile["environment"]["set_vars"]["VOFF_JOB_PATH"] = json!(path);
            assert!(
                admit(&profile.to_string())
                    .unwrap_err()
                    .contains("environment.set_vars.VOFF_JOB_PATH"),
                "{path}"
            );
        }
        assert!(admit(&" ".repeat(SIZE_LIMIT + 1))
            .unwrap_err()
            .contains("4096 bytes"));
    }
}
