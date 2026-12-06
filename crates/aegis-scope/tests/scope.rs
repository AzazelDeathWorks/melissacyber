use aegis_scope::*;

#[test]
fn scope_yaml_roundtrip() {
    let s = Scope {
        targets: vec![Target {
            kind: TargetKind::WebApp,
            value: "http://t".into(),
            workspace_path: None,
        }],
        egress_allow: vec!["t.com".into()],
        roe: Roe::default(),
    };
    let y = serde_yaml::to_string(&s).unwrap();
    let back: Scope = serde_yaml::from_str(&y).unwrap();
    assert_eq!(back.targets[0].value, "http://t");
}

#[test]
fn roe_is_deny_by_default() {
    let r = Roe::default();
    assert!(
        !r.allow_dos
            && !r.allow_exfil
            && !r.allow_persistence
            && !r.allow_bruteforce
            && !r.allow_social_engineering
    );
    assert!(r.hitl_required);
}

#[test]
fn authorization_window_end_is_absolute_and_inclusive() {
    let mut roe = Roe {
        authorization_statement: Some("fixture".into()),
        ..Roe::default()
    };
    assert_eq!(roe.authorization_window_end(0).unwrap(), None);
    roe.window_utc = Some(("03:00".into(), "03:15".into()));
    let daytime_end = 3 * 3600 + 15 * 60 + 59;
    assert_eq!(
        roe.authorization_window_end(3 * 3600).unwrap(),
        Some(daytime_end)
    );
    assert_eq!(
        roe.authorization_window_end(daytime_end).unwrap(),
        Some(daytime_end)
    );
    assert!(roe.authorization_window_end(daytime_end + 1).is_err());

    roe.window_utc = Some(("23:50".into(), "00:10".into()));
    let overnight_end = 24 * 3600 + 10 * 60 + 59;
    for now in [23 * 3600 + 50 * 60, 24 * 3600, overnight_end] {
        assert_eq!(
            roe.authorization_window_end(now).unwrap(),
            Some(overnight_end)
        );
    }
    assert!(roe.authorization_window_end(overnight_end + 1).is_err());
}
