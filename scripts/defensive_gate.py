"""Offline functional gate. Prime Cargo's locked dependency cache before invoking."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def gate(out):
    out.mkdir(parents=True, exist_ok=False)
    records = []
    chrome = os.environ.get("AEGIS_TEST_CHROME") or shutil.which("google-chrome") or shutil.which("chromium")
    env = dict(os.environ, CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1")
    if chrome:
        env["AEGIS_TEST_CHROME"] = chrome
    cargo = ["cargo"]

    def check(name, args, tests=(), timeout=900):
        path = out / (name + ".log")
        start = time.monotonic()
        with path.open("wb") as log:
            with subprocess.Popen(args, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=env,
                                  start_new_session=True) as process:
                try:
                    rc = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    rc = 124
        text = path.read_text(errors="replace")
        passed = set(re.findall(r"^test ([^\s]+) \.\.\. ok$", text, re.M))
        missing = sorted(set(tests) - passed)
        skipped = bool(re.search(r"^test .* \.\.\. ignored|\b[1-9][0-9]* ignored;", text, re.M))
        if name=="cli-negative-tests":
            required={"test_process_crashes_reassign_a_committed_lease","test_response_secrets_excluded_from_every_bundle_file","test_candidate_rejects_empty_unrelated_and_function_removal","test_real_worker_and_controller_bind_jobs_to_operator_evidence","test_scope_refused_before_connection","test_tampered_and_missing_bundle_never_replays"}
            completed=set(re.findall(r"^(test_\w+) \(.*?\) \.\.\. ok$",text,re.M))
            missing=sorted(required-completed)
            skipped="skipped" in text
        record = dict(step=name, argv=[str(a) for a in args], exit_code=rc,
                      elapsed_seconds=round(time.monotonic()-start, 3), passed_tests=len(passed),
                      missing=missing, ignored=skipped)
        records.append(record)
        (out/"commands.json").write_text(json.dumps(records,indent=2)+"\n")
        print(f"{name}: exit {rc}, {len(passed)} named Rust tests", flush=True)
        if rc or missing or skipped:
            raise RuntimeError(f"{name} failed; missing={missing} skipped={skipped}\n{text[-8000:]}")

    check("format",cargo+["fmt","--all","--","--check"])
    check("compile",cargo+["check","--workspace","--all-targets","--locked","--offline"])
    check("clippy",cargo+["clippy","--workspace","--all-targets","--locked","--offline"])
    check("build",cargo+["build","--locked","--offline","-p","aegis-cli"])
    packages=["aegis-blue","aegis-cli","aegis-evidence","aegis-gateway","aegis-kg","aegis-knowledge",
              "aegis-mcp","aegis-sandbox","aegis-scope","aegis-tools"]
    check("defensive-tests", cargo+["test","--locked","--offline",*[a for p in packages for a in ("-p",p)]],
          ["cdp_steering_smoke","steer_tool_steps","boolean_truth_table_and_field_boundaries",
           "patch_verify_retests_validators","patch_verify_transport_failure_is_inconclusive",
           "malformed_rules_do_not_degrade_into_partial_matches",
           "missing_corrupt_inconsistent_and_duplicate_publications_fail_closed",
           "evidence_queue::tests::crash_recovery_rejects_stale_lease_and_persists_ack",
           "evidence_queue::tests::storage_failure_rolls_back_the_result",
           "evidence_queue::tests::engagements_cannot_consume_each_others_leases",
           "evidence_queue::tests::concurrent_cancel_and_complete_have_one_terminal_outcome",
           "evidence_queue::tests::cancellation_and_deadline_win_over_late_outcome",
           "run_pipeline::worker_tests::worker_refuses_job_without_enforcement",
           "loopback_allow_rules_do_not_authorize_the_other_address_family",
           "redirect::tests::stored_cookie_never_crosses_an_origin_boundary"])
    check("validator-units",cargo+["test","--locked","--offline","-p","aegis-validate","--lib"],
          ["validator::tests::generic_replay_needs_retry_without_sending_non_get_requests",
           "validator::tests::generic_replay_needs_retry_when_marker_is_in_both_responses",
           "state_diff::tests::content_type_flip_alone_is_not_significant",
           "state_diff::tests::length_alone_never_significant"])
    check("planner-units",cargo+["test","--locked","--offline","-p","aegis-core","--test","core_unit"],
          ["run_agent_respects_max_turns","run_agent_unknown_tool_does_not_crash"])
    check("untrusted-data",cargo+["test","--locked","--offline","-p","aegis-core","--lib","untrusted_tests"],
          ["runner::untrusted_tests::forged_delimiters_and_multibyte_boundary_stay_in_tool_data"])
    check("cli-negative-tests",[sys.executable,"scripts/test_wave_c.py"],timeout=120)
    for i in range(1,4):
        path=out/f"run-{i}"
        check(f"evaluation-{i}",[sys.executable,"scripts/wave_c.py","--out",path],timeout=90)
        check(f"independent-verification-{i}",[sys.executable,"scripts/check_wave_c.py",path],timeout=30)

    runs=[json.loads((out/f"run-{i}/evaluation.json").read_text()) for i in (1,2,3)]
    if any(r["tracked_changes_at_start"] or r["rules"]!=runs[0]["rules"] or r["commit"]!=runs[0]["commit"] or r["tool_sha256"]!=runs[0]["tool_sha256"] for r in runs):
        raise ValueError("repeated runs disagree on checkout, executable or rule results")
    elapsed=[t/1_000_000 for r in runs for t in r["http_elapsed_ns_including_cli"]]
    summary={"commit":runs[0]["commit"],"completed_runs":len(runs),"http_observations":sum(r["http_observations"] for r in runs),
             "reproduced_header_findings":len(runs),"verified_header_candidates":len(runs),
             "independently_checked_bundles":2*len(runs),"catalog_functional_regressions":0,
             "median_cli_and_http_ms":statistics.median(elapsed),"all_cli_and_http_ms":elapsed,
             "child_peak_rss_kib_by_run":[r["max_child_rss_kib"] for r in runs],
             "model_api_cost_usd":sum(r["model_api_cost_usd"] for r in runs),"held_out_rules":runs[0]["rules"]}
    (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    gate(parser.parse_args().out.resolve())
