use std::path::PathBuf;

const REQUIRED_QUALITY_COMMANDS: [&str; 6] = [
    "cargo fmt --all --check",
    "cargo clippy --all-targets --all-features -- -D warnings",
    "cargo test --all",
    "cargo test --all --all-features",
    "cargo audit",
    "cargo deny check advisories licenses bans sources",
];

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

fn workflow_job_block(workflow: &str, job_name: &str) -> String {
    let header = format!("  {job_name}:");
    let mut found = false;
    let mut block = String::new();

    for line in workflow.lines() {
        if found && line.starts_with("  ") && !line.starts_with("    ") {
            break;
        }
        if line == header {
            found = true;
        }
        if found {
            block.push_str(line);
            block.push('\n');
        }
    }

    assert!(found, "workflow is missing job {job_name}");
    block
}

fn job_needs(workflow: &str, job_name: &str) -> Vec<String> {
    let block = workflow_job_block(workflow, job_name);
    let needs = block
        .lines()
        .find_map(|line| line.trim().strip_prefix("needs:"))
        .unwrap_or_else(|| panic!("job {job_name} has no needs declaration"))
        .trim();
    let dependencies = needs
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(needs);

    dependencies
        .split(',')
        .map(|dependency| dependency.trim().trim_matches(['\'', '"']).to_owned())
        .filter(|dependency| !dependency.is_empty())
        .collect()
}

fn quality_step_blocking_error(step: &[String]) -> Option<String> {
    let required = REQUIRED_QUALITY_COMMANDS.iter().find(|command| {
        step.iter().any(|line| {
            line.len() - line.trim_start().len() == 8 && line.trim() == format!("run: {command}")
        })
    })?;

    for line in step {
        if line.len() - line.trim_start().len() != 8 {
            continue;
        }
        match line.trim() {
            "if: false" => {
                return Some(format!("required quality step `{required}` is disabled"));
            }
            "continue-on-error: true" => {
                return Some(format!(
                    "required quality step `{required}` is allowed to fail"
                ));
            }
            _ => {}
        }
    }
    None
}

fn quality_job_blocking_error(workflow: &str) -> Option<String> {
    let quality = workflow_job_block(workflow, "quality");
    let mut in_steps = false;
    let mut current_step = Vec::new();

    for line in quality.lines().skip(1) {
        let indentation = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indentation == 4 {
            match trimmed {
                "if: false" => return Some("quality job is disabled".to_owned()),
                "continue-on-error: true" => {
                    return Some("quality job is allowed to fail".to_owned());
                }
                "steps:" => in_steps = true,
                _ => {}
            }
            continue;
        }

        if in_steps && indentation == 6 && trimmed.starts_with("- ") {
            if let Some(error) = quality_step_blocking_error(&current_step) {
                return Some(error);
            }
            current_step.clear();
        }
        if in_steps && (!current_step.is_empty() || indentation == 6 && trimmed.starts_with("- ")) {
            current_step.push(line.to_owned());
        }
    }

    quality_step_blocking_error(&current_step)
}

#[test]
fn version_metadata_is_consistent_for_0_5_0_beta_1_candidate() {
    let cargo = read("Cargo.toml");
    assert!(
        cargo.contains("version = \"0.5.0-beta.1\""),
        "workspace package version must be 0.5.0-beta.1"
    );
    assert_eq!(read("VERSION").trim(), "0.5.0-beta.1");
    let cli = read("crates/cli/Cargo.toml");
    assert!(
        cli.contains("version = \"0.5.0-beta.1\""),
        "scopegatectl package version must be 0.5.0-beta.1"
    );
    let changelog = read("CHANGELOG.md");
    assert!(
        changelog.contains("## [0.5.0-beta.1]"),
        "CHANGELOG must have a 0.5.0-beta.1 candidate section"
    );
}

#[test]
fn release_docs_describe_0_5_0_beta_1_candidate() {
    let release = read("docs/RELEASE.md");
    assert!(
        release.contains("v0.5.0-beta.1"),
        "release doc must reference the 0.5.0-beta.1 candidate tag"
    );
    assert!(release.contains("Preview") || release.contains("preview"));
    assert!(
        release
            .to_ascii_lowercase()
            .contains("not production-ready"),
        "release doc must keep the preview warning"
    );
    assert!(
        !release.contains("scopegate-gateway-v0.1.0"),
        "release checklist must target v0.5.0-beta.1, not v0.1.0"
    );
    // Stale current-status phrases must not return (historical v0.2.0 section may remain).
    for stale in [
        "next tag pending",
        "tag remains pending",
        "no hardened beta artifacts are published",
        "`v0.2.0` is the latest preview tag",
        "tools/call gateway.health`), no upstream tool is permitted",
    ] {
        assert!(
            !release.contains(stale),
            "RELEASE.md contains stale status/starter-pack claim: {stale}"
        );
    }
    let docker_config = read("docker/scopegate.toml");
    assert!(
        !docker_config.contains("tools/call gateway.health`)"),
        "docker config must not claim gateway.health is starter-pack permitted"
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
            script.contains("v0.5.0-beta.1") || script.contains("0.5.0-beta.1"),
            "{path} must target v0.5.0-beta.1"
        );
    }
    let compose = read("docker/compose.yml");
    assert!(
        !compose.contains("production Compose"),
        "Compose is preview, not production"
    );
    assert!(compose.contains("v0.5.0-beta.1"));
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
        "preview 0.5.0-beta.1 release must be marked prerelease"
    );
    assert!(
        release.contains("contents: write"),
        "release publish job needs explicit contents: write"
    );
}

#[test]
fn release_workflow_hardens_signing_sbom_provenance_and_multiarch() {
    let release = read(".github/workflows/release.yml");
    for required in [
        "workflow_dispatch:",
        "release_bundle.py assemble",
        "release_bundle.py verify",
        "syft dir:.",
        "cosign sign-blob",
        "cosign verify-blob",
        "cosign sign --yes",
        "cosign verify",
        "actions/attest@",
        "gh attestation verify",
        "linux/amd64",
        "linux/arm64",
        "if-no-files-found: error",
        "id-token: write",
        "attestations: write",
        "artifact-metadata: write",
    ] {
        assert!(
            release.contains(required),
            "release workflow missing: {required}"
        );
    }
    for forbidden in [
        "COSIGN_KEY",
        "COSIGN_EXPERIMENTAL",
        "placeholder",
        "unsigned SHA256SUMS",
        "|| true",
    ] {
        assert!(
            !release.contains(forbidden),
            "release workflow still contains forbidden fallback: {forbidden}"
        );
    }
    let bundle_script = read("scripts/release_bundle.py");
    assert!(bundle_script.contains("class BundleError"));
    assert!(bundle_script.contains("SHA256SUMS"));
    assert!(bundle_script.contains("CycloneDX"));
}

#[test]
fn release_workflow_attests_and_verifies_every_image_build() {
    let release = read(".github/workflows/release.yml");
    let builds = release.matches("uses: docker/build-push-action@").count();
    assert!(builds > 0, "release workflow builds no images");
    for setting in ["provenance: true", "sbom: true"] {
        assert_eq!(
            release.matches(setting).count(),
            builds,
            "every image build step must set {setting}"
        );
    }
    for mode in ["registry", "oci", "containers"] {
        let command = format!("scripts/verify_image_attestations.py {mode}");
        assert!(
            release.contains(&command),
            "release workflow missing: {command}"
        );
    }
}

#[test]
fn release_workflow_reads_pre_downloaded_image_metadata_recursively() {
    let release = read(".github/workflows/release.yml");
    assert!(
        release.contains("Path(\"image-meta\").rglob(\"*.json\")"),
        "downloaded per-arch image metadata lives in artifact subdirectories; merge must recurse"
    );
    assert!(
        !release.contains("Path(\"image-meta\").glob(\"*.json\")"),
        "non-recursive image-meta glob finds no files when downloading multiple named artifacts"
    );
}

#[test]
fn release_quality_job_runs_all_required_checks() {
    let workflow = read(".github/workflows/release.yml");
    let quality = workflow_job_block(&workflow, "quality");

    for required in REQUIRED_QUALITY_COMMANDS {
        assert!(
            quality
                .lines()
                .any(|line| line.trim() == format!("run: {required}")),
            "release quality job is missing required check: {required}"
        );
    }
    assert_eq!(
        quality_job_blocking_error(&workflow),
        None,
        "all required release quality checks must remain blocking"
    );
}

#[test]
fn release_quality_blocking_helper_rejects_bypass_configurations() {
    let fixtures = [
        (
            "disabled quality job",
            "jobs:\n  quality:\n    if: false\n    steps:\n      - name: Format\n        run: cargo fmt --all --check\n",
            "quality job is disabled",
        ),
        (
            "disabled required step",
            "jobs:\n  quality:\n    steps:\n      - name: Format\n        if: false\n        run: cargo fmt --all --check\n",
            "required quality step `cargo fmt --all --check` is disabled",
        ),
        (
            "continue-on-error at job scope",
            "jobs:\n  quality:\n    continue-on-error: true\n    steps:\n      - name: Format\n        run: cargo fmt --all --check\n",
            "quality job is allowed to fail",
        ),
        (
            "continue-on-error on a required step",
            "jobs:\n  quality:\n    steps:\n      - name: Format\n        continue-on-error: true\n        run: cargo fmt --all --check\n",
            "required quality step `cargo fmt --all --check` is allowed to fail",
        ),
    ];

    for (name, workflow, expected_error) in fixtures {
        assert_eq!(
            quality_job_blocking_error(workflow).as_deref(),
            Some(expected_error),
            "blocking helper should reject {name}"
        );
    }
}

#[test]
fn release_build_and_publish_jobs_require_quality_gate() {
    let workflow = read(".github/workflows/release.yml");

    for job in ["build-release", "images-build", "images-merge", "sign"] {
        let needs = job_needs(&workflow, job);
        assert!(
            needs.iter().any(|dependency| dependency == "quality"),
            "{job} must depend on quality; found {needs:?}"
        );
    }

    let release_needs = job_needs(&workflow, "release");
    for required in ["prepare", "sign", "pg-tests", "quality"] {
        assert!(
            release_needs
                .iter()
                .any(|dependency| dependency == required),
            "release must depend on {required}; found {release_needs:?}"
        );
    }

    let postgres = workflow_job_block(&workflow, "pg-tests");
    assert!(
        postgres.contains("image: postgres:16"),
        "the live PostgreSQL release test service must remain configured"
    );
    assert!(
        postgres.contains("cargo test -p store --test postgres_live --features postgres-sqlx -- --ignored --test-threads=1"),
        "the live PostgreSQL tests must remain in the release workflow"
    );
}
