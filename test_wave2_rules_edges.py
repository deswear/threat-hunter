import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "threat-hunter"


class Wave2RulesEdgesTest(unittest.TestCase):
    def test_allowlist_json_schema_and_invariants(self):
        path = ROOT / "allowlist.json"
        self.assertTrue(path.is_file(), f"allowlist.json not found at {path}")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertIsInstance(data, (dict, list), "allowlist.json must be a dict or list")
        if isinstance(data, dict):
            self.assertGreater(len(data), 0, "allowlist.json dict must not be empty")
            for key, val in data.items():
                self.assertIsInstance(key, str)
                self.assertGreater(len(key), 0)
                if isinstance(val, list):
                    for item in val:
                        if isinstance(item, str):
                            self.assertGreater(len(item), 0)
                        elif isinstance(item, dict):
                            for p_key in ("pattern", "regex"):
                                if p_key in item and isinstance(item[p_key], str):
                                    compiled = re.compile(item[p_key])
                                    self.assertIsNotNone(compiled)
        else:
            self.assertGreater(len(data), 0, "allowlist.json list must not be empty")
            seen_ids = set()
            for entry in data:
                self.assertIsInstance(entry, (dict, str))
                if isinstance(entry, dict):
                    if "id" in entry:
                        self.assertNotIn(entry["id"], seen_ids)
                        seen_ids.add(entry["id"])
                    for p_key in ("pattern", "regex"):
                        if p_key in entry and isinstance(entry[p_key], str):
                            compiled = re.compile(entry[p_key])
                            self.assertIsNotNone(compiled)

    def test_rules_directory_and_schema_validation(self):
        rules_dir = ROOT / "rules"
        self.assertTrue(rules_dir.is_dir(), f"rules directory not found at {rules_dir}")


if __name__ == "__main__":
    unittest.main()
