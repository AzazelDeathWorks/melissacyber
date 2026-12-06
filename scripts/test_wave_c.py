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

from wave_c import ROOT, FIXTURE, capture, command

CLI = Path(os.environ.get("AEGIS_TEST_CLI", ROOT / "target/debug/aegis-cli")).resolve()
TOKEN = "synthetic-controller-token"
WORKER_TOKEN = "synthetic-evidence-worker-token"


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
        diff = json.loads(command(CLI,"propose-patch","--evidence",self.bundle,"--source-root",ROOT))["diff"]
        self.cli_fails("verify-patch","--before",self.bundle,"--after",self.bundle)
        self.cli_fails("propose-patch","--evidence",self.bundle,"--source-root",self.out)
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

    def test_process_crashes_reassign_a_committed_lease(self):
        db=self.out/"crash.sqlite"
        server_args=["serve","--evidence-queue",db,"--port","0","--token",TOKEN,
                     "--worker-engagement",self.obs["engagement_id"]]
        server_env=dict(os.environ,AEGIS_EVIDENCE_WORKER_TOKEN=WORKER_TOKEN)
        def port_of(proc):
            self.assertTrue(select.select([proc.stdout],[],[],5)[0],"controller startup timed out")
            return int(proc.stdout.readline().decode().strip().rsplit(":",1)[1])
        def call(port,method,path,obj=None,token=TOKEN):
            conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
            try:
                conn.request(method,path,None if obj is None else json.dumps(obj),{"Authorization":"Bearer "+token})
                response=conn.getresponse()
                self.assertEqual(response.status,200)
                return json.loads(response.read())
            finally:
                conn.close()
        def worker(port):
            return process(["worker","--controller",f"http://127.0.0.1:{port}","--scope",self.scope,
                            "--evidence-dir",self.bundle],env=dict(os.environ,AEGIS_CONTROLLER_TOKEN=WORKER_TOKEN))
        j=dict(protocol_version=1,operation="verify_evidence",job_id=str(uuid.uuid4()),
               engagement_id=self.obs["engagement_id"],authorization_sha256=self.obs["authorization_sha256"],
               deadline_unix_ms=int(time.time()*1000)+25000)
        with process(server_args, server_env) as first:
            port=port_of(first)
            self.assertEqual(call(port,"POST","/jobs",j),{"queued":True})
            leased=threading.Event()
            release=threading.Event()
            class PauseDelivery(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    # Forward to the real controller, then lose the connection after its lease commits.
                    original=call(port,"GET",self.path,token=WORKER_TOKEN)
                    if original["job_id"]==j["job_id"] and original.get("lease_id"):
                        leased.set()
                    release.wait(5)
            with http.server.HTTPServer(("127.0.0.1",0),PauseDelivery) as relay:
                thread=threading.Thread(target=relay.handle_request)
                relay.timeout=5
                thread.start()
                try:
                    with worker(relay.server_port) as lost:
                        self.assertTrue(leased.wait(5),"worker did not acquire the real lease")
                        lost.kill()
                        lost.wait(timeout=3)
                finally:
                    release.set()
                    thread.join(6)
                    self.assertFalse(thread.is_alive())
            first.kill()
            first.wait(timeout=3)
        with process(server_args, server_env) as recovered:
            port=port_of(recovered)
            with worker(port):
                until=time.monotonic()+9
                while time.monotonic()<until:
                    pending=call(port,"GET","/results")
                    if pending:
                        break
                    time.sleep(.05)
                else:
                    self.fail("committed lease was lost after restart")
                self.assertEqual([(r["job_id"],r["status"]) for r in pending],[(j["job_id"],"integrity_checked")])
                self.assertNotEqual(pending[0]["result_id"],j["job_id"])
                self.assertEqual(call(port,"POST","/results/ack",[pending[0]["result_id"]]),{"acknowledged":1})

    def test_real_worker_and_controller_bind_jobs_to_operator_evidence(self):
        path = self.out / "worker-copy"
        shutil.copytree(self.bundle, path)
        with process(["serve", "--evidence-queue", self.out / "worker.sqlite", "--port", "0",
                      "--token", TOKEN, "--worker-engagement", self.obs["engagement_id"]],
                     dict(os.environ, AEGIS_EVIDENCE_WORKER_TOKEN=WORKER_TOKEN)) as ctl:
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
            other = dict(job, job_id=str(uuid.uuid4()), engagement_id=str(uuid.uuid4()))
            self.assertEqual(request("POST", "/jobs", other)[0], 200)
            wrong_outcome = dict(job_id=other["job_id"], result_id=other["job_id"],
                                 lease_id=str(uuid.uuid4()), status="error")
            for method, route, data in (
                ("GET", f"/jobs/{other['engagement_id']}", None),
                ("GET", "/jobs", None),
                ("POST", "/jobs", other),
                ("POST", "/jobs/cancel", other["job_id"]),
                ("GET", "/results", None),
                ("GET", "/results/list", None),
                ("POST", "/results/ack", [other["job_id"]]),
                ("POST", "/results", wrong_outcome),
                ("POST", "/results", dict(wrong_outcome, engagement_id=other["engagement_id"])),
                ("POST", "/results", dict(wrong_outcome, engagement_id=job["engagement_id"])),
            ):
                self.assertEqual(request(method, route, data, token=WORKER_TOKEN)[0], 403)
            self.assertEqual(request("GET", f"/jobs/{job['engagement_id']}")[0], 403)
            self.assertEqual(request("POST", "/results", wrong_outcome)[0], 403)
            self.assertEqual(request("POST", "/jobs/cancel", other["job_id"])[1], {"cancelled": 1})
            bad = dict(job, authorization_sha256="0"*64, job_id=str(uuid.uuid4()))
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
            env = dict(os.environ, AEGIS_CONTROLLER_TOKEN=WORKER_TOKEN)
            args = ["worker", "--controller", f"http://127.0.0.1:{port}",
                    "--scope", self.scope, "--evidence-dir", path]
            with process(args, env):
                pending = result_count(2)
                outcomes = {r["job_id"]:r["status"] for r in pending}
                self.assertEqual(outcomes,{job["job_id"]:"integrity_checked",bad["job_id"]:"rejected"})
                self.assertEqual(request("POST","/results/ack",[r["result_id"] for r in pending])[1],{"acknowledged":2})
                (path/"report.json").write_text("{}")
                changed = dict(job, job_id=str(uuid.uuid4()))
                self.assertEqual(request("POST","/jobs",changed)[0],200)
                self.assertEqual(result_count(1)[0]["status"],"rejected")
            self.assertEqual(request("GET","/results")[1][0]["job_id"],changed["job_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
