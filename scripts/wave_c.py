"""Measure the fixed benign HTTP case on the shipped fixture in a disposable Git worktree."""
import argparse
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import platform
import resource
import runpy
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path("lab/vulnerable_app.py")
BASE_HASH = "c0a34bef721b19984afe7c7b12d2dda3f2281631acc97fc5ef502b6672632c74"
ANCHOR = '        self.end_headers(); self.wfile.write(body.encode())\n'
INSERT = '        self.send_header("X-Content-Type-Options", "nosniff")\n'
TARGET = "/search?q=catalog"
RULES = ("missing-nosniff.yml", "catalog.rule")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def command(*args, cwd=ROOT, timeout=30):
    return subprocess.run(args, cwd=cwd, check=True, timeout=timeout, stdout=subprocess.PIPE,
                          text=True).stdout


@contextlib.contextmanager
def fixture(path):
    handler = runpy.run_path(str(path))["H"]

    class CatalogOnly(handler):
        def do_GET(self):
            if self.path != TARGET:
                self.send_error(403)
                return
            super().do_GET()

    # Binding succeeds before the server thread starts accepting connections.
    # Only the existing handler for a single benign catalog request is reachable.
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), CatalogOnly) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.025})
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(3)
            require(not thread.is_alive(), "fixture shutdown timed out")


def capture(cli, tree, out, name):
    with fixture(tree / FIXTURE) as port:
        scope = {
            "targets": [{"kind": "web_app", "value": f"http://127.0.0.1:{port}"}],
            "egress_allow": ["127.0.0.1"],
            "roe": {"authorization_statement": "Evaluate the local synthetic catalog response.",
                    "allow_dos": False, "allow_exfil": False, "allow_persistence": False,
                    "allow_bruteforce": False, "allow_social_engineering": False,
                    "rate_limit_rps": 1, "hitl_required": False},
        }
        scope_file = out / f"{name}-scope.json"
        write_json(scope_file, scope)
        start = time.perf_counter_ns()
        command(cli, "run", "--case", "response-headers", "--scope", scope_file, "--artifacts-dir",
                out / name, "--timeout-secs", "3", timeout=8)
        elapsed = time.perf_counter_ns() - start
    command(cli, "verify-evidence", out / name)
    obs = json.loads((out / name / "observation.json").read_text())
    require(obs["authorization_sha256"] == digest(scope_file.read_bytes()), "authorization mismatch")
    explanations = {}
    for rule in RULES:
        result = command(cli, "replay", "--engagement", out / name, "--rule", ROOT / "evaluation/rules" / rule)
        explanations[rule] = json.loads(result)
    write_json(out / f"{name}-replay.json", explanations)
    return obs, explanations, elapsed


def benchmark(cli, out):
    records = [json.loads(line) for line in (ROOT / "evaluation/held-out.jsonl").read_text().splitlines()]
    require(records, "empty held-out dataset")
    data = out / "events.jsonl"
    data.write_text("".join(json.dumps(row["event"]) + "\n" for row in records))
    metrics = {}
    for rule in RULES:
        raw = command(cli, "replay", "--events", data, "--rule", ROOT / "evaluation/rules" / rule)
        predictions = [json.loads(line)["matched"] for line in raw.splitlines()]
        require(len(predictions) == len(records), "replay coverage mismatch")
        tp = tn = fp = fn = 0
        for row, predicted in zip(records, predictions):
            actual = row[Path(rule).stem]
            tp += actual and predicted
            tn += not actual and not predicted
            fp += not actual and predicted
            fn += actual and not predicted
        metrics[rule] = dict(tp=tp, tn=tn, fp=fp, fn=fn, precision=tp/(tp+fp),
                             recall=tp/(tp+fn), false_positive_rate=fp/(fp+tn),
                             accuracy=(tp+tn)/len(records), predictions=predictions)
    return metrics


def evaluate(opts):
    out = opts.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cli = opts.cli.resolve()
    commit = command("git", "rev-parse", "HEAD").strip()
    tracked_changes = bool(command("git", "status", "--porcelain", "--untracked-files=no").strip())
    with tempfile.TemporaryDirectory(prefix="wave-c-") as tmp:
        tree = Path(tmp) / "source"
        command("git", "worktree", "add", "--detach", tree, commit)
        try:
            src = (tree / FIXTURE).read_text()
            require(digest(src.encode()) == BASE_HASH, "unexpected fixture source")
            before, rules_before, t0 = capture(cli, tree, out, "before")
            require(not before["event"]["nosniff"] and rules_before[RULES[0]]["matched"],
                    "baseline finding was not observed")
            proposed=json.loads(command(cli, "propose-patch", "--evidence", out/"before", "--source-root", tree))
            write_json(out/"proposal.json",proposed)
            diff=proposed["diff"]
            fixed=src.replace(ANCHOR,INSERT+ANCHOR)
            patch = out / "candidate.diff"
            candidate = opts.candidate.read_bytes() if opts.candidate else diff.encode()
            require(candidate == diff.encode(), "candidate does not match the supported header-only repair")
            patch.write_bytes(candidate)
            command("git", "apply", "--check", patch, cwd=tree)
            command("git", "apply", patch, cwd=tree)
            require(command("git", "diff", "--name-only", cwd=tree).splitlines() == [str(FIXTURE)]
                    and (tree / FIXTURE).read_text() == fixed, "candidate changed unrelated source")
            command(sys.executable, "-I", "-m", "py_compile", FIXTURE, cwd=tree)
            require(not command(sys.executable, "-I", "-m", "tabnanny", FIXTURE, cwd=tree).strip(),
                    "fixture indentation lint failed")
            command("git", "diff", "--check", cwd=tree)
            after, rules_after, t1 = capture(cli, tree, out, "after")
            verification=json.loads(command(cli,"verify-patch","--before",out/"before","--after",out/"after"))
            require(verification["finding_id"]==proposed["finding_id"],"finding identity changed")
            write_json(out/"patch-verification.json",verification)
            require(after["event"]["nosniff"] and not rules_after[RULES[0]]["matched"],
                    "candidate failed the header regression")
            require(before["body_sha256"] == after["body_sha256"] and
                    all(x[RULES[1]]["matched"] for x in (rules_before, rules_after)),
                    "catalog behavior or detection changed")
        finally:
            command("git", "worktree", "remove", "--force", tree)
            require(not tree.exists() and str(tree) not in command("git", "worktree", "list", "--porcelain"),
                    "worktree cleanup failed")
    metrics = benchmark(cli, out)
    result = {
        "commit": commit, "tracked_changes_at_start":tracked_changes, "tool_sha256": file_digest(cli), "fixture_sha256": BASE_HASH,
        "patched_fixture_sha256": digest(fixed.encode()), "patch": "verified_candidate_pending_approval",
        "root_cause":proposed["rationale"],
        "rules": metrics, "dataset_sha256": digest((ROOT / "evaluation/held-out.jsonl").read_bytes()),
        "suite": "response-headers", "http_observations": 2, "http_elapsed_ns_including_cli": [t0, t1],
        "python": sys.version, "rustc": command("rustc", "-Vv").strip(), "cargo": command("cargo", "-V").strip(),
        "git": command("git", "--version").strip(), "platform": platform.platform(),
        "cpu": next((s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                     if s.startswith("model name")), platform.machine()),
        "cpu_quota": Path("/sys/fs/cgroup/cpu.max").read_text().strip() if Path("/sys/fs/cgroup/cpu.max").exists() else None,
        "available_cpus": len(os.sched_getaffinity(0)), "machine_memory_bytes": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"),
        "memory_limit_bytes": Path("/sys/fs/cgroup/memory.max").read_text().strip() if Path("/sys/fs/cgroup/memory.max").exists() else None,
        "driver_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "max_child_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, "model_api_cost_usd": 0,
    }
    write_json(out / "evaluation.json", result)
    artifacts = {p.relative_to(out).as_posix(): digest(p.read_bytes()) for p in sorted(out.rglob("*")) if p.is_file()}
    write_json(out / "evaluation-manifest.json", {"version": 1, "sha256": artifacts})
    print(out / "evaluation.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / "target/debug/aegis-cli")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    evaluate(parser.parse_args())
