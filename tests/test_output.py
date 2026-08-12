from pathlib import Path
import tempfile
import unittest

from a2afirewall.report import write_html
from a2afirewall.sarif import build_sarif


class OutputTests(unittest.TestCase):
    def result(self):
        return {
            "verdict": "FAIL",
            "fingerprint": "sha256:abc",
            "summary": {"risk_score": 25, "blocking_findings": 1, "interfaces": 1, "skills": 1,
                        "baseline_compared": True},
            "inventory": {"name": "<script>x</script>", "version": "1", "interfaces": [
                {"binding": "HTTP+JSON", "host": "<host>", "protocol_version": "1.0"}],
                "skills": ["<skill>"], "security_schemes": ["auth"]},
            "findings": [{"rule_id": "x.rule", "severity": "critical", "location": "$.<x>",
                          "message": "<img src=x>", "category": "audit"}],
        }

    def test_html_escapes_untrusted_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            write_html(self.result(), path)
            html = path.read_text(encoding="utf-8")
        self.assertNotIn("<script>x</script>", html)
        self.assertIn("&lt;skill&gt;", html)
        self.assertIn("&lt;img src=x&gt;", html)

    def test_sarif_shape_and_level(self):
        sarif = build_sarif(self.result(), "agent-card.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")
        self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["jsonPath"], "$.<x>")


if __name__ == "__main__":
    unittest.main()
