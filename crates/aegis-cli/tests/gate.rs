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
