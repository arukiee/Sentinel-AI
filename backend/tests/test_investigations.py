import os
import io
import json
import re
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app.main import FRONTEND_DIST, app


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        database = patch.dict(os.environ, {"SENTINEL_DB_PATH": str(Path(temporary.name) / "test.sqlite3")})
        database.start()
        self.addCleanup(database.stop)
        configuration = patch.dict(os.environ, {
            "SENTINEL_GROQ_API_KEY": "",
            "SENTINEL_GROQ_MODEL": "",
            "SENTINEL_AUTOMATION_TOKEN": "",
        })
        configuration.start()
        self.addCleanup(configuration.stop)
        self.client = self.enterContext(TestClient(app))

    def submit(self, content, input_type="email"):
        response = self.client.post("/analyze", json={"input_type": input_type, "content": content})
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_evidence_and_review_persist(self):
        text = "Urgent: verify your account at http://user:secret@192.0.2.5/login?token=secret."
        report = self.submit(text)
        self.assertEqual(report["risk_level"], "high")
        self.assertIsNone(report["threat_detected"])
        self.assertNotIn("secret", str(report))
        self.assertEqual(len(report["evidence"]), 5)
        for evidence in report["evidence"]:
            self.assertEqual(evidence["quote"], text[evidence["start"]:evidence["end"]])

        path = "/investigations/" + report["investigation_id"]
        decision = {"decision": "approve", "note": "Verified with the help desk."}
        with ThreadPoolExecutor(max_workers=4) as workers:
            responses = list(workers.map(lambda _: self.client.post(path + "/review", json=decision), range(4)))
        for response in responses:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), responses[0].json())
        reviewed = responses[0].json()
        self.assertEqual(reviewed["status"], "approved")
        conflict = self.client.post(path + "/review", json={"decision": "reject", "note": "Changed"})
        self.assertEqual(conflict.status_code, 409)
        with TestClient(app) as reopened:
            self.assertEqual(reopened.get(path).json(), reviewed)
            self.assertEqual(reopened.get("/investigations?limit=1").json(), [reviewed])
            self.assertEqual(reopened.get("/investigations?offset=1").json(), [])

    def test_non_email_inputs_and_invalid_requests(self):
        invalid = self.client.post("/analyze", json={"input_type": "email", "content": " " * 20})
        self.assertEqual(invalid.status_code, 422)
        self.assertEqual(self.client.get("/investigations/missing").status_code, 404)
        url = self.submit("https://example.test/notice", "url")
        self.assertIsNone(url["baseline"])
        self.assertEqual(url["risk_level"], "pending")
        alert = self.submit("Payment required immediately.", "alert")
        self.assertIsNone(alert["baseline"])
        self.assertEqual(alert["risk_level"], "high")

    @unittest.skipUnless(FRONTEND_DIST.is_dir(), "Build the dashboard before testing static assets")
    def test_dashboard_serves_built_assets(self):
        response = self.client.get("/dashboard/")
        self.assertEqual(response.status_code, 200)
        entry = re.search(r'src="([^"]+\.js)"', response.text)
        self.assertIsNotNone(entry)
        self.assertEqual(self.client.get(entry.group(1)).status_code, 200)

    def test_automation_feed_only_exposes_approved_findings(self):
        feed = "/automation/approved"
        self.assertEqual(self.client.get(feed).status_code, 404)
        with patch.dict(os.environ, {"SENTINEL_AUTOMATION_TOKEN": "test-token"}):
            headers = {"Authorization": "Bearer test-token"}
            self.assertEqual(self.client.get(feed).status_code, 401)
            for decision in ("reject", "approve"):
                report = self.submit("Verify your identity immediately.", "alert")
                reviewed = self.client.post(
                    "/investigations/" + report["investigation_id"] + "/review",
                    json={"decision": decision, "note": "Private analyst note"},
                )
                self.assertEqual(reviewed.status_code, 200)
            findings = self.client.get(feed, headers=headers).json()
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["investigation_id"], report["investigation_id"])
            self.assertNotIn("Private analyst note", str(findings))
            self.assertEqual(self.client.get(feed, headers=headers, params={"after": findings[0]["sequence"]}).json(), [])

    def test_hosted_assessment_submits_only_controlled_indicators(self):
        def completion(request, timeout):
            self.assertEqual(timeout, 8)
            self.assertNotIn(b"private.example", request.data)
            choice = {"hypothesis": "suspicious_link", "indicators": ["HTTP URL"]}
            payload = {"choices": [{"message": {"content": json.dumps(choice)}}]}
            return io.BytesIO(json.dumps(payload).encode())

        with patch.dict(os.environ, {
            "SENTINEL_GROQ_API_KEY": "test-key", "SENTINEL_GROQ_MODEL": "test-model"
        }), patch("backend.app.services.hosted_assessment.urlopen", side_effect=completion):
            report = self.submit("http://private.example/login", "url")
        self.assertEqual(report["assessment"]["hypothesis"], "suspicious_link")
