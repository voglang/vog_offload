use super::{broker_profile, pinned_profile::PinnedProfile};

pub(super) const PINNED: PinnedProfile = PinnedProfile {
    receipt_field: "glm_profile_pinned",
    label: "glm",
    size_limit: 4096,
};

const LIMITS: &str = include_str!("glm-profile-limits.json");

pub(super) fn admit(text: &str) -> Result<String, String> {
    broker_profile::admit(text, LIMITS, PINNED.size_limit, "GLM")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const SUBMITTER_DEFAULT: &str = include_str!("../../scripts/glm-profile.json");

    #[test]
    fn admits_bundled_glm_profile_with_its_exact_digest() {
        assert_eq!(
            admit(SUBMITTER_DEFAULT).unwrap(),
            crate::digest(SUBMITTER_DEFAULT.as_bytes()).unwrap()
        );
    }

    #[test]
    fn refuses_changes_to_broker_and_isolation_policy() {
        let default: Value = serde_json::from_str(SUBMITTER_DEFAULT).unwrap();
        for (section, key, value) in [
            ("network", "credentials", json!(["voff_glm", "voff_claude"])),
            ("network", "allow_domain", json!([{"domain": "api.z.ai"}])),
            ("filesystem", "deny", json!([])),
            ("workdir", "access", json!("read")),
        ] {
            let mut profile = default.clone();
            profile[section][key] = value;
            let error = admit(&profile.to_string()).unwrap_err();
            assert!(error.contains(&format!("{section}.{key}")), "{error}");
        }
        for (key, value) in [
            ("credential_key", json!("file:///etc/passwd")),
            ("env_var", json!("CLAUDE_CODE_OAUTH_TOKEN")),
            ("phantom_format", json!("{}")),
            ("upstream", json!("https://example.com")),
            (
                "endpoint_rules",
                json!([{"method": "GET", "path": "/api/coding/paas/v4/models"}]),
            ),
        ] {
            let mut profile = default.clone();
            profile["network"]["custom_credentials"]["voff_glm"][key] = value;
            let error = admit(&profile.to_string()).unwrap_err();
            assert!(
                error.contains(&format!("network.custom_credentials.voff_glm.{key}")),
                "{error}"
            );
        }
    }
}
