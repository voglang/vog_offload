use super::pinned_profile::PinnedProfile;
use serde::{de, Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

pub(super) const PINNED: PinnedProfile = PinnedProfile {
    receipt_field: "claude_profile_pinned",
    label: "claude",
    size_limit: 4096,
};

// The submitter can change its default independently of the worker's limits.
const LIMITS: &str = include_str!("claude-profile-limits.json");

// serde_json::Value alone silently replaces earlier members of an object.
// Refuse duplicate keys throughout the submitted policy before comparing it.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor).map(Self)
    }
}

struct JsonVisitor;

impl<'de> de::Visitor<'de> for JsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON without duplicate object keys")
    }

    fn visit_map<M: de::MapAccess<'de>>(self, mut input: M) -> Result<Value, M::Error> {
        let mut object = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate object key {key:?}")));
            }
            let UniqueJson(value) = input.next_value()?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, mut input: S) -> Result<Value, S::Error> {
        let mut array = Vec::new();
        while let Some(UniqueJson(value)) = input.next_element()? {
            array.push(value);
        }
        Ok(Value::Array(array))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

fn read_access(submitted: &Value, trusted: &Value, field: &str) -> Result<(), String> {
    let paths = submitted
        .as_array()
        .ok_or_else(|| format!("Claude profile {field} must be an array of absolute paths"))?;
    let allowed = trusted
        .as_array()
        .ok_or_else(|| format!("invalid built-in Claude profile {field}"))?;
    let mut seen = HashSet::new();
    for value in paths {
        let path = value
            .as_str()
            .filter(|path| Path::new(path).is_absolute())
            .ok_or_else(|| format!("Claude profile {field} must contain absolute paths"))?;
        if !allowed.contains(value) {
            return Err(format!("Claude profile {field} disallows {path:?}"));
        }
        if !seen.insert(path) {
            return Err(format!("Claude profile {field} repeats {path:?}"));
        }
    }
    Ok(())
}

fn compare(submitted: &Value, trusted: &Value, field: &str) -> Result<(), String> {
    match (submitted, trusted) {
        (Value::Object(submitted), Value::Object(trusted)) => {
            for (key, value) in submitted {
                let name = if field.is_empty() {
                    key.clone()
                } else {
                    format!("{field}.{key}")
                };
                let expected = trusted
                    .get(key)
                    .ok_or_else(|| format!("Claude profile {name} is unsupported"))?;
                match (field, key.as_str()) {
                    ("filesystem", "read" | "read_file") => read_access(value, expected, &name)?,
                    _ => compare(value, expected, &name)?,
                }
            }
            for key in trusted.keys() {
                if !submitted.contains_key(key) {
                    let name = if field.is_empty() {
                        key.clone()
                    } else {
                        format!("{field}.{key}")
                    };
                    return Err(format!("Claude profile requires {name}"));
                }
            }
            Ok(())
        }
        _ if submitted == trusted => Ok(()),
        _ if field.is_empty() => Err("Claude profile must be a JSON object".into()),
        _ => Err(format!(
            "Claude profile {field} must match the worker policy"
        )),
    }
}

pub(super) fn admit(text: &str) -> Result<String, String> {
    let limit = PINNED.size_limit;
    if text.len() > limit {
        return Err(format!("Claude profile exceeds {limit} bytes"));
    }
    let UniqueJson(submitted) =
        serde_json::from_str(text).map_err(|error| format!("invalid Claude profile: {error}"))?;
    let UniqueJson(trusted) = serde_json::from_str(LIMITS)
        .map_err(|error| format!("invalid built-in Claude profile: {error}"))?;
    compare(&submitted, &trusted, "")?;
    crate::digest(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SUBMITTER_DEFAULT: &str = include_str!("../../scripts/claude-profile.json");

    #[test]
    fn admits_the_bundled_submitter_default_with_its_exact_digest() {
        assert_eq!(
            admit(SUBMITTER_DEFAULT).unwrap(),
            crate::digest(SUBMITTER_DEFAULT.as_bytes()).unwrap()
        );
    }

    #[test]
    fn worker_limits_reject_broader_versions_of_the_submitter_default() {
        let default: Value = serde_json::from_str(SUBMITTER_DEFAULT).unwrap();
        let mut more_files = default.clone();
        more_files["filesystem"]["read"]
            .as_array_mut()
            .unwrap()
            .push(json!("/Users"));
        assert!(admit(&more_files.to_string())
            .unwrap_err()
            .contains("filesystem.read disallows \"/Users\""));

        let mut more_network = default;
        more_network["network"]["allow_domain"]
            .as_array_mut()
            .unwrap()
            .push(json!({"domain": "example.com"}));
        assert!(admit(&more_network.to_string())
            .unwrap_err()
            .contains("network.allow_domain must match the worker policy"));
    }

    #[test]
    fn rejects_duplicate_keys_even_in_objects_nested_in_arrays() {
        let duplicate = LIMITS.replace(
            r#"{"method": "POST", "path": "/v1/messages"}"#,
            r#"{"method": "GET", "m\u0065thod": "POST", "path": "/v1/messages"}"#,
        );
        assert_eq!(
            serde_json::from_str::<Value>(&duplicate).unwrap(),
            serde_json::from_str::<Value>(LIMITS).unwrap(),
        );
        assert!(admit(&duplicate)
            .unwrap_err()
            .contains("duplicate object key"));
    }

    #[test]
    fn admits_only_the_worker_read_paths_and_requires_fixed_controls() {
        for (section, key, value) in [
            ("filesystem", "read", json!(["/Users"])),
            ("filesystem", "read", json!(["usr/bin"])),
            (
                "filesystem",
                "read_file",
                json!(["/dev/urandom", "/dev/urandom"]),
            ),
            ("filesystem", "deny", json!([])),
            ("network", "custom_credentials", json!({})),
            ("security", "capability_elevation", json!(true)),
            ("workdir", "access", json!("read")),
        ] {
            let mut profile: Value = serde_json::from_str(LIMITS).unwrap();
            profile[section][key] = value;
            let error = admit(&profile.to_string()).unwrap_err();
            assert!(error.contains(&format!("{section}.{key}")), "{error}");
        }
        let mut profile: Value = serde_json::from_str(LIMITS).unwrap();
        profile["environment"] = json!({"set_vars": {"CLAUDE_CODE_OAUTH_TOKEN": "example"}});
        assert!(admit(&profile.to_string())
            .unwrap_err()
            .contains("environment is unsupported"));
    }
}
