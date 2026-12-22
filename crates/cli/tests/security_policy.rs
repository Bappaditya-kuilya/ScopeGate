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
fn security_policy_has_real_private_reporting_channel() {
    let security = read("SECURITY.md");
    assert!(
        security.contains(
            "https://github.com/Bappaditya-kuilya/ScopeGate/security/advisories/new"
        ),
        "SECURITY.md must link the repo's private vulnerability reporting form"
    );
    assert!(
        security.contains("bappadityakuilya@gmail.com"),
        "SECURITY.md must include a real maintainer contact"
    );
    assert!(
        !security.contains("TBD") && !security.contains("not yet finalized"),
        "SECURITY.md must not leave the reporting channel as TBD"
    );
}

#[test]
fn templates_and_codeowners_route_security_reports_privately() {
    let pr = read(".github/PULL_REQUEST_TEMPLATE.md").to_ascii_lowercase();
    assert!(
        pr.contains("security") && pr.contains("advisory"),
        "PR template must remind contributors not to disclose vulnerabilities publicly"
    );
    let issue = read(".github/ISSUE_TEMPLATE.md").to_ascii_lowercase();
    assert!(
        issue.contains("security.md") && issue.contains("private"),
        "issue template must redirect vulnerability reports to SECURITY.md"
    );
    let owners = read("CODEOWNERS");
    assert!(
        owners.lines().any(|line| {
            let line = line.trim();
            line.starts_with("SECURITY.md")
                && line.contains("@Bappaditya-kuilya")
        }),
        "CODEOWNERS must cover SECURITY.md"
    );
    assert!(
        owners.lines().any(|line| {
            let line = line.trim();
            line.starts_with(".github/") && line.contains("@Bappaditya-kuilya")
        }),
        "CODEOWNERS must cover .github/"
    );
}
