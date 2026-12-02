use serde_json::Value;

const SWITCH: &str = "/opt/voff/toolchains/vog-ocaml-5.3.0/_opam";
const CLT_BIN: &str = "/Library/Developer/CommandLineTools/usr/bin";
const CLT_LIB: &str = "/Library/Developer/CommandLineTools/usr/lib";
const CLT_SDKS: &str = "/Library/Developer/CommandLineTools/SDKs";

#[test]
fn every_llm_route_can_read_the_pinned_vog_build_tools() {
    let profiles = [
        (
            "claude",
            include_str!("../scripts/claude-profile.json"),
            include_str!("../src/worker/claude-profile-limits.json"),
        ),
        (
            "glm",
            include_str!("../scripts/glm-profile.json"),
            include_str!("../src/worker/glm-profile-limits.json"),
        ),
        (
            "codex",
            include_str!("../scripts/codex-profile.json"),
            include_str!("../src/worker/codex-profile-limits.json"),
        ),
    ];
    for (provider, submitted, limits) in profiles {
        for (source, text) in [("submitter", submitted), ("worker", limits)] {
            let profile: Value = serde_json::from_str(text).unwrap();
            let reads = profile["filesystem"]["read"].as_array().unwrap();
            for path in [SWITCH, CLT_BIN, CLT_LIB, CLT_SDKS] {
                assert!(
                    reads.iter().any(|entry| entry == path),
                    "{provider} {source} lacks {path}"
                );
            }
            assert!(
                reads.iter().all(|entry| entry != "/opt/voff/toolchains"),
                "{provider} {source} grants the whole toolchain parent"
            );
        }
    }
}
