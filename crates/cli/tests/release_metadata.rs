use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn read(path: &str) -> String {
    std::fs::read_to_string(repo_root().join(path)).expect(path)
}

#[test]
fn version_metadata_is_consistent_for_v0_2_0_preview() {
    let cargo = read("Cargo.toml");
    assert!(
        cargo.contains("version = \"0.2.0\""),
        "workspace package version must be 0.2.0"
    );
    assert_eq!(read("VERSION").trim(), "0.2.0");
    let cli = read("crates/cli/Cargo.toml");
    assert!(
        cli.contains("version = \"0.2.0\""),
        "scopegatectl package version must be 0.2.0"
    );
    let changelog = read("CHANGELOG.md");
    assert!(
        changelog.contains("## [0.2.0]"),
        "CHANGELOG must have a 0.2.0 preview section"
    );
}

#[test]
fn release_docs_describe_v0_2_0_honest_preview() {
    let release = read("docs/RELEASE.md");
    assert!(release.contains("v0.2.0"));
    assert!(release.contains("Preview") || release.contains("preview"));
    assert!(
        release
            .to_ascii_lowercase()
            .contains("not production-ready"),
        "release doc must keep the preview warning"
    );
    assert!(
        !release.contains("scopegate-gateway-v0.1.0"),
        "release checklist must target v0.2.0, not v0.1.0"
    );
    for path in [
        "scripts/RELEASE_CHECKLIST.md",
        "scripts/release_checklist.sh",
    ] {
        let script = read(path);
        assert!(
            !script.contains("scopegate-gateway-v0.1.0"),
            "{path} still targets the old v0.1.0 preview"
        );
        assert!(
            script.contains("v0.2.0") || script.contains("0.2.0"),
            "{path} must target v0.2.0"
        );
    }
    let compose = read("docker/compose.yml");
    assert!(
        !compose.contains("production Compose"),
        "Compose is preview, not production"
    );
    assert!(compose.contains("v0.2.0"));
}

#[test]
fn workflows_declare_least_privilege_permissions_and_release_is_prerelease() {
    for path in [
        ".github/workflows/rust-ci.yml",
        ".github/workflows/scaffold-checks.yml",
        ".github/workflows/release.yml",
    ] {
        let workflow = read(path);
        assert!(
            workflow.contains("permissions:"),
            "{path} must declare explicit permissions"
        );
        assert!(
            workflow.contains("contents: read"),
            "{path} must default to contents: read"
        );
    }
    let release = read(".github/workflows/release.yml");
    assert!(
        release.contains("prerelease: true"),
        "preview v0.2.0 release must be marked prerelease"
    );
    assert!(
        release.contains("contents: write"),
        "release publish job needs explicit contents: write"
    );
}
