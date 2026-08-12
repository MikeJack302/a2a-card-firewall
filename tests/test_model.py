from pathlib import Path
import tempfile
import unittest

from a2afirewall.model import Policy, load_json


class PolicyTests(unittest.TestCase):
    def test_lists_are_converted_to_tuples(self):
        policy = Policy.from_dict({"allowed_hosts": ["agent.example.com"]})
        self.assertEqual(policy.allowed_hosts, ("agent.example.com",))

    def test_unknown_field_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown"):
            Policy.from_dict({"surprise": True})

    def test_duplicate_allowlist_item_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicates"):
            Policy.from_dict({"allowed_hosts": ["a.example", "a.example"]})

    def test_boolean_is_strict(self):
        with self.assertRaisesRegex(ValueError, "allow_http"):
            Policy.from_dict({"allow_http": 1})

    def test_invalid_json_reports_location(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text('{"broken":', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "line 1, column"):
                load_json(path)


if __name__ == "__main__":
    unittest.main()
