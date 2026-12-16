import unittest
from test_scripts import _balanced_delimiters
from test_wave2_rules_edges import is_allowlisted, validate_rule_schema


class Wave2IssueAutoTests(unittest.TestCase):
    def test_balanced_delimiters_ps_quotes_and_comments(self):
        self.assertTrue(_balanced_delimiters("Write-Host 'It''s fine (balanced)'"))
        self.assertTrue(_balanced_delimiters('Write-Host "Nested `( quote `" test"'))
        self.assertTrue(_balanced_delimiters("# Comment with unmatched (\n$x = (1 + 2)"))
        self.assertFalse(_balanced_delimiters("$x = (1 + 2}"))
        self.assertFalse(_balanced_delimiters("Write-Host 'unclosed string"))

    def test_validate_rule_schema_type_and_condition_handling(self):
        errs = validate_rule_schema({"id": 12345, "severity": "HIGH", "pattern": "abc"})
        self.assertTrue(any("Field 'id' must be a non-empty string" in e for e in errs))

        rule_with_query = {"id": "R100", "severity": "LOW", "query": "EventID=4625"}
        self.assertEqual(validate_rule_schema(rule_with_query), [])

        no_match_keys = {"id": "R101", "severity": "INFO"}
        errs_no_match = validate_rule_schema(no_match_keys)
        self.assertTrue(any("Rule must contain at least one matching key" in e for e in errs_no_match))

    def test_is_allowlisted_edge_cases_and_whitespace(self):
        allowlist = [
            "  C:\\Safe\\App.exe  ",
            {"pattern": "System32.*\\.dll$"},
            {"invalid_key": "ignored"},
        ]
        self.assertTrue(is_allowlisted("c:\\safe\\app.exe", allowlist))
        self.assertTrue(is_allowlisted("System32\\kernel32.dll", allowlist))
        self.assertFalse(is_allowlisted("   ", allowlist))
        self.assertFalse(is_allowlisted("C:\\Unsafe\\App.exe", allowlist))


if __name__ == "__main__":
    unittest.main()
