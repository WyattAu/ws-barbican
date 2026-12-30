//! Drift gate for the generated attack-surface report: the committed
//! `docs/SECURITY-SURFACE.md` must equal what the generator renders from
//! the anchored source. Regenerate with
//! `cargo run --example security_surface -- --write`.

#![allow(clippy::expect_used)]

#[allow(dead_code)]
#[path = "../examples/security_surface.rs"]
mod security_surface;

/// Repo-root artifact, relative to this crate.
fn artifact_path() -> std::path::PathBuf {
    security_surface::artifact_path()
}

#[test]
fn committed_report_matches_the_anchors() {
    let rendered = security_surface::render().expect("generator runs");
    let committed = std::fs::read_to_string(artifact_path()).expect("artifact exists");
    assert_eq!(
        committed, rendered,
        "docs/SECURITY-SURFACE.md is stale; regenerate with `cargo run --example security_surface -- --write`"
    );
}
