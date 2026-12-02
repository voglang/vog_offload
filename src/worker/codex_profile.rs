use super::{broker_profile, pinned_profile::PinnedProfile};

pub(super) const PINNED: PinnedProfile = PinnedProfile {
    receipt_field: "codex_profile_pinned",
    label: "codex",
    size_limit: 4096,
};

const LIMITS: &str = include_str!("codex-profile-limits.json");

pub(super) fn admit(text: &str) -> Result<String, String> {
    broker_profile::admit(text, LIMITS, PINNED.size_limit, "Codex")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const DEFAULT: &str = include_str!("../../scripts/codex-profile.json");

    #[test]
    fn admits_bundled_codex_profile_with_its_exact_digest() {
        assert_eq!(
            admit(DEFAULT).unwrap(),
            crate::digest(DEFAULT.as_bytes()).unwrap()
        );
    }

    #[test]
    fn refuses_changes_to_the_responses_route_and_credential_isolation() {
        let default: Value = serde_json::from_str(DEFAULT).unwrap();
        for (section, key, value) in [
            (
                "network",
                "credentials",
                json!(["voff_codex", "voff_claude"]),
            ),
            (
                "network",
                "allow_domain",
                json!([{"domain": "chatgpt.com"}]),
            ),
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
            ("env_var", json!("OPENAI_API_KEY")),
            ("phantom_format", json!("{}")),
            ("upstream", json!("https://example.com")),
            (
                "endpoint_rules",
                json!([{"method": "GET", "path": "/backend-api/codex/responses"}]),
            ),
            (
                "endpoint_rules",
                json!([{"method": "POST", "path": "/backend-api/codex/*"}]),
            ),
        ] {
            let mut profile = default.clone();
            profile["network"]["custom_credentials"]["voff_codex"][key] = value;
            let error = admit(&profile.to_string()).unwrap_err();
            assert!(
                error.contains(&format!("network.custom_credentials.voff_codex.{key}")),
                "{error}"
            );
        }
    }
}
