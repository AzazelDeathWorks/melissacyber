"""Independent standard-library verification of a completed Wave C evaluation."""
import argparse
import hashlib
import difflib
import json
from pathlib import Path


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    check(path.is_file() and not path.is_symlink(), f"unsafe or missing file {path}")
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(root):
    required = {"candidate.diff","proposal.json","patch-verification.json","evaluation.json","events.jsonl"}
    for phase in ("before", "after"):
        required.update({f"{phase}-scope.json", f"{phase}-replay.json",
                         *(f"{phase}/{p}.json" for p in ("observation","manifest","report"))})
    manifest = json.loads((root / "evaluation-manifest.json").read_text())
    check(manifest["version"] == 1 and set(manifest["sha256"]) == required, "incomplete evaluation")
    check(all(digest(root / name) == manifest["sha256"][name] for name in required), "evaluation digest mismatch")
    engagements = []
    for phase in ("before", "after"):
        path = root / phase
        read = lambda name: json.loads((path / name).read_text())
        m = read("manifest.json")
        check(m["schema_version"] == 1 and m["tool_version"] and m["artifacts"] ==
              {n: digest(path/n) for n in ("observation.json", "report.json")}, "bundle integrity failure")
        obs, report = read("observation.json"), read("report.json")
        scope = json.loads((root / f"{phase}-scope.json").read_text())
        check(obs["authorization_sha256"] == digest(root/f"{phase}-scope.json") and
              scope["targets"][0]["value"] == report["origin"] == f"http://127.0.0.1:{obs['fixture_port']}",
              "fixture or authorization mismatch")
        check(0 < obs["started_unix_ms"] <= obs["finished_unix_ms"], "invalid observation timestamps")
        check(obs["engagement_id"] == report["engagement_id"], "unbound report")
        engagements.append(obs["engagement_id"])
        check(obs["body_sha256"] == hashlib.sha256(b"results for 1: row1 row2 row3").hexdigest(),
              "functional regression")
        check(obs["event"] == {"method":"GET", "request_target":"/search?q=catalog", "status":200,
                               "nosniff":phase=="after"}, "wrong exchange")
        check(report["case"]=="response-headers" and report["source"]=="observed_http"
              and report["execution"]=="completed" and report["functional_regression"]=="passed"
              and report["outcome"]==("compliant" if phase=="after" else "missing_or_invalid"),
              "case verdict mismatch")
        replay = json.loads((root/f"{phase}-replay.json").read_text())
        check(replay["missing-nosniff.yml"]["matched"] is (phase=="before") and
              replay["catalog.rule"]["matched"] is True, "recorded replay mismatch")
    check(len(set(engagements))==2,"duplicate engagement")
    metrics=json.loads((root/"evaluation.json").read_text())
    source=(Path(__file__).resolve().parents[1]/"lab/vulnerable_app.py").read_text()
    insertion='        self.send_header("X-Content-Type-Options", "nosniff")\n'
    expected=source.replace("        self.end_headers()",insertion+"        self.end_headers()",1)
    check(metrics["fixture_sha256"]==hashlib.sha256(source.encode()).hexdigest()
          and metrics["patched_fixture_sha256"]==hashlib.sha256(expected.encode()).hexdigest(),"source digest mismatch")
    diff="".join(difflib.unified_diff(source.splitlines(True),expected.splitlines(True),
                                      fromfile="a/lab/vulnerable_app.py",tofile="b/lab/vulnerable_app.py"))
    check((root/"candidate.diff").read_text()==diff and insertion in diff,"candidate source mismatch")
    proposal=json.loads((root/"proposal.json").read_text())
    verification=json.loads((root/"patch-verification.json").read_text())
    check(proposal["diff"]==diff and proposal["finding_id"]==verification["finding_id"],"unbound repair")
    check(verification["security_regression"]==verification["functional_regression"]=="passed"
          and all(verification[f"{phase}_manifest_sha256"]==digest(root/phase/"manifest.json") for phase in ("before","after")),
          "unbound patch verification")
    dataset=Path(__file__).resolve().parents[1]/"evaluation/held-out.jsonl"
    check(metrics["dataset_sha256"]==digest(dataset) and metrics["http_observations"]==2,
          "unexpected evaluation dataset or case count")
    labels=[json.loads(line) for line in dataset.read_text().splitlines()]
    expected_events=[row["event"] for row in labels]
    check([json.loads(line) for line in (root/"events.jsonl").read_text().splitlines()]==expected_events,
          "replay input disagrees with frozen evaluation dataset")
    for rule in ("catalog.rule","missing-nosniff.yml"):
        counts={"tp":0,"fp":0,"tn":0,"fn":0}
        reported=metrics["rules"][rule]
        for row, pred in zip(labels,reported["predictions"],strict=True):
            check(type(pred) is bool, "invalid prediction")
            correct=row[Path(rule).stem]==pred
            counts[("t" if correct else "f")+("p" if pred else "n")] += 1
        check(all(reported[k]==v for k,v in counts.items()),"confusion matrix mismatch")
        tp,tn,fp,fn=(counts[k] for k in ("tp","tn","fp","fn"))
        check(reported["precision"]==tp/(tp+fp) and reported["recall"]==tp/(tp+fn)
              and reported["false_positive_rate"]==fp/(fp+tn) and reported["accuracy"]==(tp+tn)/len(labels),
              "metric calculation mismatch")
    print("Verified two HTTP observations, candidate outcome, artifact digests and replay counts.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    verify(parser.parse_args().root)
