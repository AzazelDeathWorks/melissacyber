use std::process::{Command, Stdio};

#[test]
fn gate_publishes_one_complete_decision() {
    let dir = tempfile::tempdir().unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    std::fs::write(dir.path().join(format!("pending-{id}.json")), "{}").unwrap();

    let start = |deny: bool| {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_aegis-cli"));
        cli.arg("gate")
            .arg("--dir")
            .arg(dir.path())
            .arg("--id")
            .arg(&id);
        if deny {
            cli.arg("--deny");
        }
        cli.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let approve = start(false);
    let deny = start(true);
    let approved = approve.wait_with_output().unwrap().status.success();
    let denied = deny.wait_with_output().unwrap().status.success();
    assert_ne!(approved, denied);
    assert_eq!(
        std::fs::read_to_string(dir.path().join(format!("{id}.decision"))).unwrap(),
        if approved { "approve" } else { "deny" }
    );
}

#[cfg(unix)]
#[test]
fn gate_decision_mode_respects_umask_without_allowing_non_owner_writes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    for (umask, expected) in [
        ("022", 0o644),
        ("027", 0o640),
        ("002", 0o644),
        ("077", 0o600),
    ] {
        let id = uuid::Uuid::new_v4().to_string();
        std::fs::write(dir.path().join(format!("pending-{id}.json")), "{}").unwrap();
        let output = Command::new("sh")
            .args(["-c", r#"umask "$1" && shift && exec "$@""#, "sh", umask])
            .args([env!("CARGO_BIN_EXE_aegis-cli"), "gate", "--dir"])
            .arg(dir.path())
            .args(["--id", &id])
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        let decision = dir.path().join(format!("{id}.decision"));
        assert_eq!(std::fs::read_to_string(&decision).unwrap(), "approve");
        let mode = std::fs::metadata(decision).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, expected, "umask {umask}");
        assert_eq!(mode & 0o022, 0, "umask {umask}");
    }
}
