from copy import deepcopy
import unittest

from a2afirewall.audit import audit_card
from a2afirewall.model import Policy
from test_audit import card, rule_ids


class DriftTests(unittest.TestCase):
    def test_unversioned_change(self):
        baseline = card()
        current = deepcopy(baseline)
        current["description"] = "A changed description."
        self.assertIn("drift.unversioned_change", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_versioned_change_is_recorded(self):
        baseline = card()
        current = deepcopy(baseline)
        current["version"] = "1.1.0"
        self.assertIn("drift.version_changed", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_security_removal(self):
        baseline = card()
        current = deepcopy(baseline)
        del current["securityRequirements"]
        self.assertIn("drift.security_removed", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_scheme_removal(self):
        baseline = card()
        current = deepcopy(baseline)
        current["securitySchemes"] = {}
        self.assertIn("drift.security_scheme_removed", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_new_skill_is_blocking_by_default(self):
        baseline = card()
        current = deepcopy(baseline)
        extra = deepcopy(current["skills"][0])
        extra["id"] = "export"
        current["skills"].append(extra)
        result = audit_card(current, Policy(), baseline=baseline)
        finding = next(item for item in result["findings"] if item["rule_id"] == "drift.skill_added")
        self.assertEqual(finding["severity"], "high")

    def test_new_skill_can_be_allowed(self):
        baseline = card()
        current = deepcopy(baseline)
        extra = deepcopy(current["skills"][0])
        extra["id"] = "export"
        current["skills"].append(extra)
        result = audit_card(current, Policy(allow_new_skills=True), baseline=baseline)
        finding = next(item for item in result["findings"] if item["rule_id"] == "drift.skill_added")
        self.assertEqual(finding["severity"], "low")

    def test_signature_removal(self):
        baseline = card()
        baseline["signatures"] = [{"protected": "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0", "signature": "abc"}]
        current = deepcopy(baseline)
        current["signatures"] = []
        self.assertIn("drift.signatures_removed", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_security_alternative_added(self):
        baseline = card()
        current = deepcopy(baseline)
        current["securitySchemes"]["mtls"] = {"mtlsSecurityScheme": {}}
        current["securityRequirements"].append({"mtls": []})
        self.assertIn("drift.security_alternative_added", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_security_scope_removed(self):
        baseline = card()
        baseline["securityRequirements"] = [{"bearer": ["records.read"]}]
        current = deepcopy(baseline)
        current["securityRequirements"] = [{"bearer": []}]
        self.assertIn("drift.security_scopes_removed", rule_ids(audit_card(current, Policy(), baseline=baseline)))

    def test_skill_security_removed(self):
        baseline = card()
        baseline["skills"][0]["securityRequirements"] = [{"bearer": []}]
        current = deepcopy(baseline)
        del current["skills"][0]["securityRequirements"]
        self.assertIn("drift.skill_security_removed", rule_ids(audit_card(current, Policy(), baseline=baseline)))


if __name__ == "__main__":
    unittest.main()
