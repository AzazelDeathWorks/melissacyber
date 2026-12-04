"""Black-box checks for the bounded CLI, storage, patch verifier and evidence worker."""
import contextlib
import http.client
import http.server
import runpy
import threading
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from wave_c import ROOT, FIXTURE, capture, proposal

CLI = Path(os.environ.get("AEGIS_TEST_CLI", ROOT / "target/debug/aegis-cli")).resolve()
TOKEN = "synthetic-controller-token"


@contextlib.contextmanager
def process(args, env=None):
    with subprocess.Popen([CLI, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
                raise


class DefensiveCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.out = Path(cls.temp.name)
        cls.obs, _, _ = capture(CLI, ROOT, cls.out, "live")
        cls.scope = cls.out / "live-scope.json"
        cls.bundle = cls.out / "live"

    def cli_fails(self, *args):
        result = subprocess.run([CLI, *args], capture_output=True, timeout=8)
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_scope_refused_before_connection(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            origin = "http://127.0.0.1:" + str(sock.getsockname()[1])
            for kind in ("scope", "statement", "hitl", "target", "window", "options"):
                data = json.loads(self.scope.read_text())
                data["targets"][0]["value"] = origin
                extra = []
                if kind == "scope":
                    data["egress_allow"] = ["::1"]
                elif kind == "statement":
                    data["roe"]["authorization_statement"] = "  "
                elif kind == "hitl":
                    data["roe"]["hitl_required"] = True
                elif kind == "target":
                    data["targets"][0]["value"] += "/else"
                elif kind == "window":
                    data["roe"]["window_utc"] = ["invalid", "99:00"]
                else:
                    extra = ["--deep"]
                path = self.out / f"denied-{kind}.json"
                path.write_text(json.dumps(data))
                dest = self.out / f"never-{kind}"
                self.cli_fails("run", "--case", "response-headers", "--scope", path,
                               "--artifacts-dir", dest, *extra)
                self.assertFalse(dest.exists())
                self.assertFalse(select.select([sock], [], [], 0)[0])

    def test_response_secrets_excluded_from_every_bundle_file(self):
        base = runpy.run_path(str(ROOT/FIXTURE))["H"]
        class WithCookie(base):
            def end_headers(self):
                self.send_header("Set-Cookie", "session=synthetic-secret-cookie")
                self.send_header("X-Private-Token", "synthetic-secret-token")
                super().end_headers()
        with http.server.ThreadingHTTPServer(("127.0.0.1",0),WithCookie) as server:
            t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.025})
            t.start()
            try:
                data=json.loads(self.scope.read_text())
                data["targets"][0]["value"]=f"http://127.0.0.1:{server.server_port}"
                scope_file=self.out/"cookie-scope.json"
                scope_file.write_text(json.dumps(data))
                dest=self.out/"cookie-observation"
                subprocess.run([CLI,"run","--scope",scope_file,"--case","response-headers","--artifacts-dir",dest],
                               check=True,capture_output=True,timeout=8)
            finally:
                server.shutdown()
                t.join(3)
                self.assertFalse(t.is_alive())
        for file in dest.iterdir():
            self.assertNotIn(b"synthetic-secret",file.read_bytes())

    def test_tampered_and_missing_bundle_never_replays(self):
        path = self.out / "corrupt"
        shutil.copytree(self.bundle, path)
        (path / "report.json").write_text("{}")
        self.cli_fails("verify-evidence", path)
        self.cli_fails("replay", "--engagement", path, "--rule", ROOT / "evaluation/rules/catalog.rule")
        (path / "observation.json").unlink()
        self.cli_fails("verify-evidence", path)

    def test_candidate_rejects_empty_unrelated_and_function_removal(self):
        source = (ROOT / FIXTURE).read_text()
        _, diff = proposal(source)
        for i, candidate in enumerate(["", diff.replace("nosniff", "off"),
                                      diff + "\n--- a/tests.py\n+++ b/tests.py\n",
                                      diff.replace('self.send_header("X-Content-Type-Options", "nosniff")', "return")]):
            patch = self.out / f"bad-{i}.diff"
            patch.write_text(candidate)
            result = subprocess.run([sys.executable, ROOT/"scripts/wave_c.py", "--cli", CLI,
                                     "--candidate", patch, "--out", self.out/f"reject-{i}"],
                                    timeout=20, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"candidate does not match", result.stderr)
            self.assertFalse((self.out/f"reject-{i}/evaluation-manifest.json").exists())
            self.assertEqual((ROOT/FIXTURE).read_text(), source)

    def test_real_worker_and_controller_bind_jobs_to_operator_evidence(self):
        path = self.out / "worker-copy"
        shutil.copytree(self.bundle, path)
        with process(["serve", "--evidence-queue", self.out / "worker.sqlite", "--port", "0",
                      "--token", TOKEN]) as ctl:
            self.assertTrue(select.select([ctl.stdout], [], [], 5)[0], "controller startup timed out")
            line = ctl.stdout.readline().decode().strip()
            self.assertTrue(line.startswith("evidence-controller 127.0.0.1:"), line)
            port = int(line.rsplit(":", 1)[1])

            def request(method, route, obj=None, token=TOKEN):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    conn.request(method, route, None if obj is None else json.dumps(obj),
                                 {"Authorization": "Bearer " + token})
                    r = conn.getresponse()
                    raw = r.read()
                    return r.status, json.loads(raw) if raw else None
                finally:
                    conn.close()

            job = dict(protocol_version=1, operation="verify_evidence", job_id=str(uuid.uuid4()),
                       engagement_id=self.obs["engagement_id"], authorization_sha256=self.obs["authorization_sha256"],
                       deadline_unix_ms=int(time.time()*1000)+25000)
            self.assertEqual(request("POST", "/jobs", job, token="wrong")[0], 401)
            self.assertEqual(request("GET", "/jobs")[0], 204)
            self.assertEqual(request("POST", "/jobs", dict(job, command="untrusted"))[0], 400)
            bad = dict(job, engagement_id=str(uuid.uuid4()), job_id=str(uuid.uuid4()))
            for j in (job, job, bad):
                self.assertEqual(request("POST", "/jobs", j)[0], 200)
            def result_count(n):
                end = time.monotonic() + 8
                while time.monotonic() < end:
                    status, results = request("GET", "/results")
                    self.assertEqual(status, 200)
                    if len(results) == n:
                        return results
                    time.sleep(.025)
                self.fail("worker outcomes did not arrive")
            env = dict(os.environ, AEGIS_CONTROLLER_TOKEN=TOKEN)
            args = ["worker", "--controller", f"http://127.0.0.1:{port}",
                    "--scope", self.scope, "--evidence-dir", path]
            with process(args, env):
                outcomes = {r["result_id"]:r["status"] for r in result_count(2)}
                self.assertEqual(outcomes,{job["job_id"]:"integrity_checked",bad["job_id"]:"rejected"})
                self.assertEqual(request("POST","/results/ack",list(outcomes))[1],{"acknowledged":2})
                (path/"report.json").write_text("{}")
                changed = dict(job, job_id=str(uuid.uuid4()))
                self.assertEqual(request("POST","/jobs",changed)[0],200)
                self.assertEqual(result_count(1)[0]["status"],"rejected")
            self.assertEqual(request("GET","/results")[1][0]["result_id"],changed["job_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
