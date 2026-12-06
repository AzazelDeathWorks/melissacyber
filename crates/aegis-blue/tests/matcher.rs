use aegis_blue::matcher::{CompiledRule, Sigma, Suricata, WebEvent};
fn event() -> WebEvent {
    WebEvent {
        method: "GET".into(),
        request_target: "/catalog?q=Tea".into(),
        status: 200,
        nosniff: true,
    }
}
const RULE:&str="logsource: {category: webserver}\ndetection:\n  route: {cs-uri-stem: /catalog}\n  query: {cs-uri-query|contains: tea}\n  protected: {nosniff: true}\n  condition: route and query or not protected\n";

#[test]
fn replay_requires_an_http_method_token() {
    let rule = CompiledRule::Sigma(Sigma::parse(RULE).unwrap());
    let mut e = event();
    for valid in ["VERSION-CONTROL", "Ext2", "!#$%&'*+-.^_`|~"] {
        e.method = valid.into();
        assert!(rule.evaluate(&e).unwrap().matched);
    }
    for invalid in ["", "BAD METHOD", "BAD/METHOD", "GET\n", "GÉT"] {
        e.method = invalid.into();
        assert!(rule.evaluate(&e).is_err());
    }
}
#[test]
fn boolean_truth_table_and_field_boundaries() {
    let r = Sigma::parse(RULE).unwrap();
    for path in ["/catalog", "/else-tea"] {
        for query in ["q=tea", "q=/catalog"] {
            for n in [true, false] {
                let e = WebEvent {
                    request_target: format!("{path}?{query}"),
                    nosniff: n,
                    ..event()
                };
                let m = r.evaluate(&e);
                assert_eq!(m.matched, (path == "/catalog" && query == "q=tea") || !n);
                assert_eq!(m.selections["protected"], n);
            }
        }
    }
}
#[test]
fn malformed_rules_do_not_degrade_into_partial_matches() {
    for (from, to) in [
        ("cs-uri-stem", "unknown"),
        ("cs-uri-stem", "cs-uri-stem|re"),
        ("tea", "'*'"),
        ("nosniff: true", "nosniff: 'true'"),
        ("route and query", "route and missing"),
        ("route and query", "1 of them"),
        ("route and query", "(route and query)"),
        ("route: {cs-uri-stem: /catalog}", "route: {}"),
        ("query: {", "route: {"),
        ("webserver", "linux"),
    ] {
        assert!(Sigma::parse(&RULE.replace(from, to)).is_err(), "{to}");
    }
    let source =
        "alert http any any -> any any (http.uri.raw; content:\"|54 65 61|\"; sid:1; rev:1;)";
    assert!(Suricata::parse(source).unwrap().evaluate(&event()).matched);
    assert!(
        !Suricata::parse(&source.replace("54", "74"))
            .unwrap()
            .evaluate(&event())
            .matched
    );
    for bad in [
        source.replace("http.uri.raw", "http.uri"),
        source.replace("54", "zz"),
        source.replace("sid:1", "nocase; sid:1"),
        source.replace("rev:1", "rev:0"),
        source.replace("content:", "other:"),
    ] {
        assert!(Suricata::parse(&bad).is_err());
    }
}
