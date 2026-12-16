import unittest
from test_scripts import _balanced_delimiters
from test_wave2_rules_edges import is_allowlisted, validate_rule_schema


class Wave2IssueAuto2Tests(unittest.TestCase):
    def test_validate_rule_schema_edge_cases(self):
        self.assertIn("Rule must be a JSON object (dict)", validate_rule_schema(None))
        errs = validate_rule_schema({"id": "R1", "severity": 5, "condition": "selection"})
        self.assertTrue(any("Field 'severity' must be a non-empty string" in e for e in errs))

        rule_match = {"id": "R2", "severity": "MEDIUM", "match": "(?i)malware"}
        self.assertEqual(validate_rule_schema(rule_match), [])

        errs_bad_regex = validate_rule_schema({"id": "R3", "severity": "HIGH", "regex": "*invalid"})
        self.assertTrue(any("Invalid regex in 'regex'" in e for e in errs_bad_regex))

    def test_is_allowlisted_dictionary_value_key_and_invalid_regex(self):
        allowlist = [
            {"value": "^c:\\\\tools\\\\.*"},
            {"regex": "[invalid_regex"},
        ]
        self.assertTrue(is_allowlisted("C:\\tools\\helper.exe", allowlist))
        self.assertFalse(is_allowlisted("anything", allowlist))
        self.assertFalse(is_allowlisted(None, allowlist))

    def test_balanced_delimiters_edge_cases(self):
        self.assertTrue(_balanced_delimiters("# line comment\n$a = [1, 2, 3]"))
        self.assertFalse(_balanced_delimiters("$a = [1, 2, 3)"))
        self.assertFalse(_balanced_delimiters('"escaped quote `'))


if __name__ == "__main__":
    unittest.main()
