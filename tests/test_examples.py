from pathlib import Path
import unittest

from a2afirewall.audit import audit_card
from a2afirewall.model import Policy, load_json


ROOT = Path(__file__).parents[1]


class ExampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = Policy.from_dict(load_json(ROOT / "examples" / "policy.json"))
        cls.baseline = load_json(ROOT / "examples" / "baseline-card.json")
        cls.risky = load_json(ROOT / "examples" / "risky-card.json")

    def test_baseline_passes(self):
        result = audit_card(self.baseline, self.policy)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["summary"]["blocking_findings"], 0)

    def test_risky_card_exercises_major_rule_families(self):
        result = audit_card(self.risky, self.policy, baseline=self.baseline)
        rules = {item["rule_id"] for item in result["findings"]}
        expected = {
            "interface.embedded_credentials", "interface.private_network", "interface.https_required",
            "secret.embedded", "content.prompt_injection", "security.anonymous",
            "signature.required", "extension.required_not_allowed", "drift.security_scheme_removed",
            "drift.skill_security_removed", "drift.unversioned_change",
        }
        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(expected <= rules, expected - rules)


if __name__ == "__main__":
    unittest.main()
