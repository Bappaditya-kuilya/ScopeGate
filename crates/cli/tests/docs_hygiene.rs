use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn quickstart_matches_split_listeners_and_denies_a_real_tool() {
    let quickstart =
        std::fs::read_to_string(repo_root().join("docs/QUICKSTART.md")).expect("quickstart");
    assert!(
        !quickstart.contains("cd Multi-tool_Orchestrator_Agent"),
        "quickstart must not reference the old local workspace directory name"
    );
    assert!(
        quickstart.contains("http://127.0.0.1:8081/metrics"),
        "quickstart metrics probe must target the admin listener"
    );
    assert!(
        !quickstart.contains("http://127.0.0.1:8080/metrics"),
        "agent listener does not serve metrics"
    );
    assert!(
        quickstart.contains("\"name\":\"demo.forbidden\""),
        "blocked-attack quickstart must call a tool denied by the demo policy"
    );
}

#[test]
fn docs_use_correct_release_cli_binary() {
    let root = repo_root();

    let docs = [
        ("README", "README.md"),
        ("QUICKSTART", "docs/QUICKSTART.md"),
        ("CONTRIBUTING", "CONTRIBUTING.md"),
    ];

    for (name, path) in docs {
        let content =
            std::fs::read_to_string(root.join(path))
                .expect("documentation file");

        assert!(
            content.contains("target/release/scopegatectl"),
            "{name} must reference the correct release CLI binary"
        );

        assert!(
            !content.contains("target/release/scopegate-ctl"),
            "{name} must not reference the incorrect release CLI binary"
        );
    }
}

#[test]
fn internal_execution_plans_stay_out_of_the_public_tree() {
    let ignore = std::fs::read_to_string(repo_root().join(".gitignore")).expect(".gitignore");
    assert!(
        ignore
            .lines()
            .any(|line| line.trim() == "docs/superpowers/"),
        "internal execution plans must be ignored by git"
    );
}
