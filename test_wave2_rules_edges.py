import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "threat-hunter"


def validate_rule_schema(rule: dict, seen_ids: set = None) -> list:
    """Validates a threat hunter rule schema, returning a list of validation error strings."""
    errors = []
    if not isinstance(rule, dict):
        return ["Rule must be a JSON object (dict)"]

    required_keys = ("id", "severity")
    for key in required_keys:
        if key not in rule:
            errors.append(f"Missing required field: '{key}'")
        elif not isinstance(rule[key], str) or not rule[key].strip():
            errors.append(f"Field '{key}' must be a non-empty string")

    if "id" in rule and isinstance(rule["id"], str):
        rule_id = rule["id"].strip()
        if seen_ids is not None:
            if rule_id in seen_ids:
                errors.append(f"Duplicate rule ID: '{rule_id}'")
            else:
                seen_ids.add(rule_id)

    allowed_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "High", "Medium", "Low", "Info", "ELEVATED"}
    if "severity" in rule and isinstance(rule["severity"], str):
        if rule["severity"] not in allowed_severities:
            errors.append(f"Invalid severity level: '{rule['severity']}'")

    has_pattern = False
    for p_key in ("pattern", "regex", "match"):
        if p_key in rule:
            has_pattern = True
            val = rule[p_key]
            if not isinstance(val, str) or not val:
                errors.append(f"Field '{p_key}' must be a non-empty string")
            else:
                try:
                    re.compile(val)
                except re.error as e:
                    errors.append(f"Invalid regex in '{p_key}': {e}")
    if not has_pattern and "query" not in rule and "condition" not in rule:
        errors.append("Rule must contain at least one matching key ('pattern', 'regex', 'match', 'query', or 'condition')")

    return errors


def is_allowlisted(item: str, allowlist: list) -> bool:
    """Checks if an item (string/path/hash) matches any entry in allowlist."""
    if not item or not isinstance(item, str):
        return False
    item_clean = item.strip().lower()
    for entry in allowlist:
        if isinstance(entry, str):
            if item_clean == entry.strip().lower():
                return True
        elif isinstance(entry, dict):
            pattern = entry.get("pattern") or entry.get("regex") or entry.get("value")
            if pattern and isinstance(pattern, str):
                try:
                    if re.search(pattern, item, re.IGNORECASE):
                        return True
                except re.error:
                    pass
    return False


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
        rule_files = list(rules_dir.rglob("*.json"))

        seen_ids = set()
        for r_file in rule_files:
            with open(r_file, "r", encoding="utf-8") as f:
                rule = json.load(f)
            errors = validate_rule_schema(rule, seen_ids)
            self.assertEqual(errors, [], f"Validation errors in {r_file.name}: {errors}")

    def test_rule_schema_validation_edge_cases(self):
        valid_rule = {"id": "R001", "severity": "HIGH", "pattern": r"(?i)cmd\.exe\s+/c"}
        self.assertEqual(validate_rule_schema(valid_rule), [])

        self.assertIn("Rule must be a JSON object (dict)", validate_rule_schema("not a dict"))

        errs = validate_rule_schema({})
        self.assertTrue(any("Missing required field: 'id'" in e for e in errs))
        self.assertTrue(any("Missing required field: 'severity'" in e for e in errs))

        errs = validate_rule_schema({"id": "   ", "severity": ""})
        self.assertTrue(any("Field 'id' must be a non-empty string" in e for e in errs))

        errs = validate_rule_schema({"id": "R002", "severity": "EXTREME", "pattern": "foo"})
        self.assertTrue(any("Invalid severity level: 'EXTREME'" in e for e in errs))

        errs = validate_rule_schema({"id": "R003", "severity": "LOW", "pattern": r"([a-z"})
        self.assertTrue(any("Invalid regex in 'pattern'" in e for e in errs))

        seen = {"R001"}
        errs = validate_rule_schema({"id": "R001", "severity": "LOW", "pattern": "test"}, seen)
        self.assertTrue(any("Duplicate rule ID: 'R001'" in e for e in errs))

    def test_allowlist_matching_edge_cases(self):
        allowlist = [
            "svchost.exe",
            {"pattern": r"C:\\Windows\\System32\\.*\.dll"},
            {"regex": r"^proc_\d+$"},
        ]

        self.assertTrue(is_allowlisted("SVCHOST.EXE", allowlist))
        self.assertTrue(is_allowlisted("svchost.exe", allowlist))
        self.assertTrue(is_allowlisted(r"C:\Windows\System32\kernel32.dll", allowlist))
        self.assertTrue(is_allowlisted("proc_12345", allowlist))

        self.assertFalse(is_allowlisted("malware.exe", allowlist))
        self.assertFalse(is_allowlisted(r"C:\Temp\bad.dll", allowlist))
        self.assertFalse(is_allowlisted("proc_abc", allowlist))
        self.assertFalse(is_allowlisted("", allowlist))
        self.assertFalse(is_allowlisted(None, allowlist))
        self.assertFalse(is_allowlisted(12345, allowlist))


if __name__ == "__main__":
    unittest.main()
