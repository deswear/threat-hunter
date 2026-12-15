import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "threat-hunter"

class Wave2EdgesTest(unittest.TestCase):
    def test_invariant_culture_enforcement_in_wave2_scripts(self):
        scripts = ["EventHunt.ps1", "Fix-PenTestFindings.ps1", "PenTest.ps1"]
        for name in scripts:
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("InvariantCulture", content, f"{name} must enforce InvariantCulture")

    def test_safe_path_validation_patterns(self):
        scripts = ["EventHunt.ps1", "PenTest.ps1", "PhoneHunt.ps1", "Fix-PenTestFindings.ps1"]
        for name in scripts:
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("Test-SafePath", content, f"{name} missing Test-SafePath")
            self.assertIn(r"[\x00-\x1f]", content, f"{name} missing control char check")

    def test_formula_injection_protection_in_csv_outputs(self):
        scripts = ["PenTest.ps1", "PhoneHunt.ps1"]
        for name in scripts:
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("Protect-CsvField", content, f"{name} missing Protect-CsvField")
            self.assertIn("hasFormulaPrefix", content, f"{name} missing formula injection check")

    def test_fix_scripts_no_dynamic_invoke_expression(self):
        scripts = ["Fix-PenTestFindings.ps1", "Fix-Security.ps1"]
        for name in scripts:
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotRegex(content, r"(?i)\bInvoke-Expression\b|\biex\b")

if __name__ == "__main__":
    unittest.main()
