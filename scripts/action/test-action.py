#!/usr/bin/env python3
"""Local integration test for scripts/action/diff.mjs (the MCPMap baseline-diff Action).

Usage: python3 scripts/action/test-action.py <path-to-mcpmap-binary>

Runs the action runner against a real mcpmap binary, a synthetic offline scope
file, and a mock GitHub REST API + mock webhook receiver on 127.0.0.1 (no
network beyond loopback). Scenarios:
  1. plan mode, explicit baseline file, new asset exceeds max-added -> exit 2,
     webhook delivered once, outputs and step summary populated
  2. same scan against the fresh inventory as baseline -> exit 0, no added
  3. max-added 5 tolerates the new asset -> exit 0, webhook still delivered
  4. baseline downloaded from the default-branch artifact (newest non-expired)
  5. no baseline available -> every asset counts as added -> exit 2
  6. dry-run -> exit 0 even above threshold, webhook NOT posted
  7. webhook 500 -> bounded retries, non-fatal warning, exit code unaffected
  8. mode active with a scope that has active_probing: false stays passive
     (zero target requests) and warns; invalid mode / unauthorized scope fail
  9. missing baseline file / missing scope / invalid thresholds -> exit 1
"""
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DIFF_JS = os.path.join(ROOT, "scripts", "action", "diff.mjs")

state = {
    "requests": [],
    "webhooks": [],
    "webhook_status": 200,
    "artifacts": [],
    "artifact_zips": {},
}

SCOPE_TEMPLATE = """schema: mcpmap.scope/v1
engagement: ACTION-TEST-2026
authorization:
  accepted: {accepted}
  authorized_by: "Synthetic Test Lead"
  valid_until: "2099-01-01"
  contacts: ["security@demo.test"]
allowed_domains: ["demo.test"]
allowed_cidrs: ["203.0.113.0/24"]
allow_private_addresses: false
active_probing: {active}
seeds: ["demo.test"]
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 20
  timeout_seconds: 2
  max_response_bytes: 4096
passive:
  ct: false
  dns: false
  ct_source: fixture
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, payload=None, raw=None, content_type="application/json"):
        body = raw if raw is not None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        state["requests"].append(("GET", self.path))
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/repos/acme/demo":
            self._send(200, {"default_branch": "main"})
            return
        if parsed.path == "/repos/acme/demo/actions/artifacts":
            query = urllib.parse.parse_qs(parsed.query)
            name = (query.get("name") or [""])[0]
            matched = [a for a in state["artifacts"] if not name or a.get("name") == name]
            self._send(200, {"total_count": len(matched), "artifacts": matched})
            return
        if parsed.path.startswith("/repos/acme/demo/actions/artifacts/") and parsed.path.endswith("/zip"):
            art_id = parsed.path.split("/")[-2]
            data = state["artifact_zips"].get(art_id) or state["artifact_zips"].get(int(art_id) if art_id.isdigit() else art_id)
            if data is not None:
                self._send(200, raw=data, content_type="application/zip")
                return
            self._send(404, {"message": "artifact not found"})
            return
        self._send(404, {"message": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) or b"{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {"_raw": raw.decode("utf-8", "replace")}
        state["requests"].append(("POST", self.path, payload))
        if self.path == "/webhook":
            state["webhooks"].append(payload)
            status = state["webhook_status"]
            self._send(status, {"ok": status == 200})
            return
        self._send(404, {"message": "not found"})


def fail(message):
    print("FAIL: " + message, file=sys.stderr)
    sys.exit(1)


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def main():
    if len(sys.argv) != 2:
        print("usage: python3 scripts/action/test-action.py <path-to-mcpmap-binary>", file=sys.stderr)
        sys.exit(2)
    binary = os.path.abspath(sys.argv[1])
    if not os.path.isfile(binary):
        fail("mcpmap binary not found: " + binary)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    api = base
    webhook = base + "/webhook"

    work = tempfile.mkdtemp(prefix="mcpmap-action-test-")
    try:
        # Workspace layout: scope.yaml, passive fixtures, local binary copy.
        # Windows requires the .exe suffix to spawn the copied binary.
        local_binary = "mcpmap.exe" if os.name == "nt" else "mcpmap"
        shutil.copy2(binary, os.path.join(work, local_binary))
        os.chmod(os.path.join(work, local_binary), 0o755)
        with open(os.path.join(work, "scope.yaml"), "w", encoding="utf-8") as fh:
            fh.write(SCOPE_TEMPLATE.format(accepted="true", active="false"))
        with open(os.path.join(work, "scope-unauth.yaml"), "w", encoding="utf-8") as fh:
            fh.write(SCOPE_TEMPLATE.format(accepted="false", active="false"))
        with open(os.path.join(work, "fixture-1.json"), "w", encoding="utf-8") as fh:
            json.dump({"resolved": {"mcp.demo.test": ["203.0.113.10"]}}, fh)
        with open(os.path.join(work, "fixture-2.json"), "w", encoding="utf-8") as fh:
            json.dump({"resolved": {"mcp.demo.test": ["203.0.113.10"], "agent.demo.test": ["203.0.113.11"]}}, fh)

        def run_action(name, extra):
            out_file = os.path.join(work, name + ".out")
            sum_file = os.path.join(work, name + ".summary.md")
            env = dict(os.environ)
            env.update({
                "GITHUB_WORKSPACE": work,
                "GITHUB_OUTPUT": out_file,
                "GITHUB_STEP_SUMMARY": sum_file,
                "GITHUB_API_URL": api,
                "GITHUB_REPOSITORY": "acme/demo",
                "GITHUB_EVENT_NAME": "schedule",
                "GITHUB_TOKEN": "test-token-not-real",
                "DEFAULT_BRANCH": "main",
                "INPUT_BINARY": local_binary,
                "INPUT_SCOPE_FILE": "scope.yaml",
                "INPUT_MODE": "plan",
                "INPUT_BASELINE_ARTIFACT": "mcpmap-baseline",
                "INPUT_INVENTORY_FILE": name + "-inventory.json",
                "INPUT_DIFF_FILE": name + "-diff.json",
                "INPUT_REPORT_FILE": name + "-report.json",
                "INPUT_PASSIVE_FIXTURE": "fixture-1.json",
                "INPUT_NOW": "2026-12-27T00:00:00Z",
                "INPUT_MAX_ADDED": "0",
                "INPUT_MAX_CHANGED": "0",
                "INPUT_DRY_RUN": "false",
            })
            env.pop("GITHUB_ACTIONS", None)
            env.update(extra)
            proc = subprocess.run(["node", DIFF_JS], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
            outputs = {}
            if os.path.exists(out_file):
                for line in open(out_file, encoding="utf-8").read().splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        outputs[k] = v
            summary = open(sum_file, encoding="utf-8").read() if os.path.exists(sum_file) else ""
            return proc, outputs, summary

        def reset():
            state["requests"].clear()
            state["webhooks"].clear()
            state["webhook_status"] = 200
            state["artifacts"].clear()
            state["artifact_zips"].clear()

        # 1) First run, no baseline anywhere: 5 assets all count as added -> exit 2, webhook delivered.
        reset()
        proc, outputs, summary = run_action("run1", {"INPUT_WEBHOOK_URL": webhook})
        if proc.returncode != 2:
            fail("run1 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-800:], proc.stderr[-600:]))
        if outputs.get("exit-code") != "2" or outputs.get("would-fail") != "true" or outputs.get("baseline-used") != "false":
            fail("run1 outputs = %s" % outputs)
        if outputs.get("added") != "5" or outputs.get("changed") != "0" or outputs.get("assets") != "5" or outputs.get("mode") != "plan":
            fail("run1 counts = %s" % outputs)
        if outputs.get("webhook-status") != "ok:200" or len(state["webhooks"]) != 1:
            fail("run1 webhook = %s / %d" % (outputs.get("webhook-status"), len(state["webhooks"])))
        wh = state["webhooks"][0]
        if wh.get("source") != "mcpmap" or wh.get("failed") is not True or wh.get("mode") != "plan" or (wh.get("summary") or {}).get("added") != 5:
            fail("run1 webhook payload = %s" % wh)
        if "### MCPMap baseline diff" not in summary or "FAIL" not in summary:
            fail("run1 step summary missing: %s" % summary[:300])
        if "::error::mcpmap: baseline diff exceeded thresholds" not in proc.stdout:
            fail("run1 missing threshold annotation: %s" % proc.stdout[-400:])
        inventory1 = json.load(open(os.path.join(work, "run1-inventory.json"), encoding="utf-8"))
        if inventory1.get("schema") != "mcpmap.inventory/v1" or len(inventory1.get("assets") or []) != 5:
            fail("run1 inventory unexpected")
        if any(a.get("state") != "candidate" for a in inventory1["assets"]):
            fail("run1 plan mode inventory has non-candidate assets (probes were sent?)")
        report1 = json.load(open(os.path.join(work, "run1-report.json"), encoding="utf-8"))
        if report1.get("mode") != "plan" or (report1.get("summary") or {}).get("requests") != 0:
            fail("run1 report mode/requests = %s" % report1.get("summary"))
        print("   ok: no baseline -> 5 added -> exit 2, webhook posted once, annotations + summary written (plan mode, 0 requests)")

        # 2) Explicit baseline = run1 inventory: identical -> exit 0, no added, webhook still posted.
        reset()
        proc, outputs, summary = run_action("run2", {"INPUT_BASELINE_FILE": "run1-inventory.json", "INPUT_WEBHOOK_URL": webhook})
        if proc.returncode != 0:
            fail("run2 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-600:], proc.stderr[-400:]))
        if outputs.get("exit-code") != "0" or outputs.get("added") != "0" or outputs.get("baseline-used") != "true" or outputs.get("would-fail") != "false":
            fail("run2 outputs = %s" % outputs)
        diff2 = json.load(open(os.path.join(work, "run2-diff.json"), encoding="utf-8"))
        if diff2.get("added") or diff2.get("removed") or diff2.get("changed"):
            fail("run2 diff not empty: %s" % diff2)
        if len(state["webhooks"]) != 1 or state["webhooks"][0].get("failed") is not False:
            fail("run2 webhook = %s" % state["webhooks"])
        if "PASS" not in summary:
            fail("run2 summary missing PASS")
        print("   ok: explicit baseline -> 0 added/changed -> exit 0, webhook posted with failed=false")

        # 3) One new asset (fixture-2 adds agent.demo.test): max-added 0 -> exit 2; max-added 5 -> exit 0.
        reset()
        proc, outputs, _ = run_action("run3a", {"INPUT_BASELINE_FILE": "run1-inventory.json", "INPUT_PASSIVE_FIXTURE": "fixture-2.json"})
        if proc.returncode != 2 or outputs.get("added") != "5" or outputs.get("changed") != "0":
            fail("run3a exit=%d outputs=%s stdout=%s" % (proc.returncode, outputs, proc.stdout[-500:]))
        diff3 = json.load(open(os.path.join(work, "run3a-diff.json"), encoding="utf-8"))
        if len(diff3.get("added") or []) != 5 or not all("agent.demo.test" in a["url"] for a in diff3["added"]):
            fail("run3a diff added = %s" % diff3.get("added"))
        reset()
        proc, outputs, _ = run_action("run3b", {"INPUT_BASELINE_FILE": "run1-inventory.json", "INPUT_PASSIVE_FIXTURE": "fixture-2.json", "INPUT_MAX_ADDED": "5"})
        if proc.returncode != 0 or outputs.get("added") != "5" or outputs.get("would-fail") != "false":
            fail("run3b exit=%d outputs=%s" % (proc.returncode, outputs))
        reset()
        proc, outputs, _ = run_action("run3c", {"INPUT_BASELINE_FILE": "run1-inventory.json", "INPUT_PASSIVE_FIXTURE": "fixture-2.json", "INPUT_MAX_ADDED": "4"})
        if proc.returncode != 2 or outputs.get("would-fail") != "true":
            fail("run3c exit=%d outputs=%s" % (proc.returncode, outputs))
        print("   ok: fixture-2 adds 5 assets -> max-added 0/4 fail (exit 2), max-added 5 passes (exit 0)")

        # 4) Baseline downloaded from the default-branch artifact (newest non-expired).
        reset()
        state["artifacts"].extend([
            {"id": 4242, "name": "mcpmap-baseline", "expired": False, "created_at": "2026-12-27T10:00:00Z",
             "workflow_run": {"head_branch": "main", "head_sha": "abcdef1234567890abcdef1234567890abcdef12"}},
            {"id": 1111, "name": "mcpmap-baseline", "expired": True, "created_at": "2026-12-01T10:00:00Z",
             "workflow_run": {"head_branch": "main", "head_sha": "1111111111111111111111111111111111111111"}},
            {"id": 2222, "name": "mcpmap-baseline", "expired": False, "created_at": "2026-12-26T10:00:00Z",
             "workflow_run": {"head_branch": "feature-x", "head_sha": "2222222222222222222222222222222222222222"}},
        ])
        state["artifact_zips"][4242] = zip_bytes({"mcpmap-inventory.json": open(os.path.join(work, "run1-inventory.json"), encoding="utf-8").read()})
        proc, outputs, summary = run_action("run4", {})
        if proc.returncode != 0:
            fail("run4 exit=%d stdout=%s stderr=%s" % (proc.returncode, proc.stdout[-800:], proc.stderr[-400:]))
        if outputs.get("baseline-used") != "true" or outputs.get("added") != "0":
            fail("run4 outputs = %s" % outputs)
        if "Using baseline artifact \"mcpmap-baseline\" (id 4242" not in proc.stdout:
            fail("run4 did not use newest default-branch artifact: %s" % proc.stdout[-600:])
        if not any(r[0] == "GET" and "/actions/artifacts" in r[1] for r in state["requests"]):
            fail("run4 made no artifact API calls: %s" % state["requests"])
        print("   ok: baseline artifact downloaded from default branch (newest non-expired) -> 0 added -> exit 0")

        # 5) Artifact listed but download fails -> warning, no baseline -> all added -> exit 2.
        reset()
        state["artifacts"].append({"id": 9999, "name": "mcpmap-baseline", "expired": False, "created_at": "2026-12-27T11:00:00Z",
                                   "workflow_run": {"head_branch": "main", "head_sha": "9999999999999999999999999999999999999999"}})
        proc, outputs, _ = run_action("run5", {})
        if proc.returncode != 2 or outputs.get("baseline-used") != "false" or outputs.get("added") != "5":
            fail("run5 exit=%d outputs=%s" % (proc.returncode, outputs))
        if "::warning::mcpmap: could not download baseline artifact" not in proc.stdout:
            fail("run5 missing warning: %s" % proc.stdout[-600:])
        print("   ok: artifact download failure -> non-fatal warning, no baseline, all 5 assets added -> exit 2")

        # 6) dry-run: above threshold but exit 0, would-fail true, webhook NOT sent.
        reset()
        proc, outputs, summary = run_action("run6", {"INPUT_DRY_RUN": "true", "INPUT_WEBHOOK_URL": webhook})
        if proc.returncode != 0 or outputs.get("exit-code") != "0" or outputs.get("would-fail") != "true":
            fail("run6 exit=%d outputs=%s stdout=%s" % (proc.returncode, outputs, proc.stdout[-500:]))
        if state["webhooks"] or outputs.get("webhook-status") != "dry-run":
            fail("run6 dry-run posted a webhook: %s / %s" % (state["webhooks"], outputs.get("webhook-status")))
        if "dry-run: webhook not sent" not in proc.stdout or "(dry-run: not enforced)" not in summary:
            fail("run6 dry-run not reported in stdout/summary")
        print("   ok: dry-run -> exit 0 despite 5 added, would-fail=true, webhook not sent (preview logged)")

        # 7) Webhook endpoint returns 500: bounded retries (3 attempts), non-fatal warning, exit unchanged.
        reset()
        state["webhook_status"] = 500
        proc, outputs, _ = run_action("run7", {"INPUT_WEBHOOK_URL": webhook})
        if proc.returncode != 2:
            fail("run7 exit=%d (webhook failure must not change exit code)" % proc.returncode)
        posts = [r for r in state["requests"] if r[0] == "POST" and r[1] == "/webhook"]
        if len(posts) != 3:
            fail("run7 webhook attempts = %d, want 3 (bounded retries)" % len(posts))
        if not outputs.get("webhook-status", "").startswith("failed:") or "::warning::mcpmap: webhook delivery failed" not in proc.stdout:
            fail("run7 webhook status/warning = %s / %s" % (outputs.get("webhook-status"), proc.stdout[-400:]))
        print("   ok: webhook 500 -> 3 bounded attempts, non-fatal warning, exit code still 2")

        # 8) mode active with scope active_probing=false: mcpmap ignores --active (passive), 0 requests, warning in report.
        reset()
        proc, outputs, _ = run_action("run8", {"INPUT_MODE": "active", "INPUT_BASELINE_FILE": "run1-inventory.json"})
        if proc.returncode != 0 or outputs.get("mode") != "passive":
            fail("run8 exit=%d outputs=%s stdout=%s stderr=%s" % (proc.returncode, outputs, proc.stdout[-600:], proc.stderr[-400:]))
        report8 = json.load(open(os.path.join(work, "run8-report.json"), encoding="utf-8"))
        if (report8.get("summary") or {}).get("requests") != 0 or report8.get("mode") != "passive":
            fail("run8 report = %s" % report8.get("summary"))
        if not any("active ignored" in w for w in (report8.get("warnings") or [])):
            fail("run8 missing active-ignored warning: %s" % report8.get("warnings"))
        print("   ok: mode active + scope active_probing=false -> mcpmap stays passive, 0 requests, warning recorded")

        # 9) Errors: unauthorized scope, invalid mode, missing scope, missing baseline, bad threshold, missing binary.
        reset()
        cases = [
            ("unauth", {"INPUT_SCOPE_FILE": "scope-unauth.yaml"}, "authorization"),
            ("badmode", {"INPUT_MODE": "yolo"}, "invalid mode"),
            ("noscope", {"INPUT_SCOPE_FILE": "missing-scope.yaml"}, "does not exist"),
            ("nobaseline", {"INPUT_BASELINE_FILE": "missing-inventory.json"}, "baseline-file"),
            ("badmax", {"INPUT_MAX_ADDED": "-1"}, "invalid max-added"),
            ("badnow", {"INPUT_NOW": "yesterday"}, "invalid now"),
            ("nobinary", {"INPUT_BINARY": "missing-mcpmap"}, "does not exist"),
        ]
        for name, extra, want in cases:
            proc, outputs, _ = run_action("err-" + name, extra)
            if proc.returncode != 1 or outputs.get("exit-code") != "1":
                fail("%s exit=%d outputs=%s stderr=%s" % (name, proc.returncode, outputs, proc.stderr[-300:]))
            if want not in proc.stderr:
                fail("%s stderr missing %r: %s" % (name, want, proc.stderr[-300:]))
        if state["webhooks"]:
            fail("error scenarios posted webhooks")
        print("   ok: 7 error scenarios (unauthorized scope, invalid mode/now/threshold, missing scope/baseline/binary) -> exit 1, no webhook")

        print("\naction-test: PASS (9 scenario groups)")
    finally:
        server.shutdown()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
