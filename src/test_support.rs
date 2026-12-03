//! Paths for tests that read files a published copy of the tree leaves out
//! (the operator's production template and the golden texts built from it).
//!
//! Those tests skip only when the tree carries the `PUBLIC_SNAPSHOT` marker,
//! which only the snapshot generator writes. In any other tree a missing file
//! fails the test, so losing one of them cannot quietly stop its tests.
#![allow(dead_code)]

use std::path::PathBuf;

pub fn tree_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

pub fn is_public_snapshot() -> bool {
    tree_path("PUBLIC_SNAPSHOT").is_file()
}

/// Whether `relative` is in this tree. Absent in a public snapshot: false
/// (the caller skips). Absent anywhere else: the test fails.
pub fn present(relative: &str) -> bool {
    if tree_path(relative).exists() {
        return true;
    }
    assert!(
        is_public_snapshot(),
        "{relative} is missing from this tree, and the tree has no PUBLIC_SNAPSHOT \
         marker, so its tests must not be skipped; restore the file"
    );
    eprintln!("skipped: {relative} is not in this public snapshot");
    false
}

/// The production config, or in a public snapshot the synthetic one.
pub fn production_config() -> PathBuf {
    if present("packaging/systemd/config.production.toml") {
        tree_path("packaging/systemd/config.production.toml")
    } else {
        tree_path("tests/config.synthetic.toml")
    }
}

const PRIVATE_ONLY: [&str; 6] = [
    "packaging/systemd/config.production.toml",
    "tests/config.hosted-eval.toml",
    "tests/golden/production_prompt.txt",
    "tests/golden/production_notices.txt",
    "evalguard.sh",
    "tests/config.synthetic.toml",
];

/// The private tree has no marker and has every file the skips depend on;
/// a public snapshot has the marker and lacks the private ones. Anything
/// in between is a lost file or a stray marker.
#[test]
fn the_tree_is_either_fully_private_or_a_marked_snapshot() {
    let marked = is_public_snapshot();
    assert!(tree_path("tests/config.synthetic.toml").exists());
    for file in PRIVATE_ONLY
        .iter()
        .filter(|f| **f != "tests/config.synthetic.toml")
    {
        assert_eq!(
            tree_path(file).exists(),
            !marked,
            "{file}: marker present = {marked}, so the file must be {}",
            if marked { "absent" } else { "present" }
        );
    }
}
