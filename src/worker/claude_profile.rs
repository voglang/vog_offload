use super::{broker_profile, pinned_profile::PinnedProfile};

pub(super) const PINNED: PinnedProfile = PinnedProfile {
    receipt_field: "claude_profile_pinned",
    label: "claude",
    size_limit: 4096,
};

// The submitter can change its default independently of the worker's limits.
const LIMITS: &str = include_str!("claude-profile-limits.json");

pub(super) fn admit(text: &str) -> Result<String, String> {
    broker_profile::admit(text, LIMITS, PINNED.size_limit, "Claude")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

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
