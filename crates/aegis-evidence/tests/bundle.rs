use aegis_evidence::bundle::*;
use std::fs;
fn observation() -> Observation {
    Observation {
        engagement_id: uuid::Uuid::new_v4(),
        authorization_sha256: "a".repeat(64),
        fixture_port: 3456,
        started_unix_ms: 1,
        finished_unix_ms: 2,
        event: WebEvent {
            method: "GET".into(),
            request_target: TARGET.into(),
            status: 200,
            nosniff: false,
        },
        body_sha256: BODY_HASH.into(),
    }
}

#[test]
fn missing_corrupt_inconsistent_and_duplicate_publications_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    for name in ["report.json", "observation.json", "manifest.json"] {
        let dir = tmp.path().join(name);
        publish(&dir, &observation()).unwrap();
        assert!(publish(&dir, &observation()).is_err());
        fs::write(dir.join(name), b"{}").unwrap();
        assert!(verify(&dir).is_err());
        fs::remove_file(dir.join(name)).unwrap();
        assert!(verify(&dir).is_err());
    }
    let dir = tmp.path().join("inconsistent");
    publish(&dir, &observation()).unwrap();
    let read = |name: &str| {
        serde_json::from_slice::<serde_json::Value>(&fs::read(dir.join(name)).unwrap()).unwrap()
    };
    let mut report = read("report.json");
    report["outcome"] = "compliant".into();
    let bytes = serde_json::to_vec(&report).unwrap();
    let mut manifest = read("manifest.json");
    manifest["artifacts"]["report.json"] = sha256(&bytes).into();
    fs::write(dir.join("report.json"), bytes).unwrap();
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(verify(&dir).is_err());
}
#[cfg(unix)]
#[test]
fn symlinks_and_path_substitution_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("bundle");
    publish(&dir, &observation()).unwrap();
    fs::rename(dir.join("report.json"), tmp.path().join("other")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("other"), dir.join("report.json")).unwrap();
    assert!(verify(&dir).is_err());
}
