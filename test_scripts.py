"""PowerShell betiklerinin statik sözdizimi, kodlama ve güvenlik kuralları doğrulaması."""
import math
import re
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "threat-hunter"
SCRIPTS = ["ThreatHunt.ps1", "ScriptHunt.ps1", "Remediate.ps1", "Hardening.ps1", "Fix-Security.ps1", "PhoneHunt.ps1", "Restart-UmdfDevices.ps1", "PenTest.ps1"]


def _balanced_delimiters(text: str) -> bool:
    """Yorum ve dizge dışındaki (), {}, [] dengesini denetler."""
    pairs = {")": "(", "}": "{", "]": "["}
    stack = []
    in_sq = in_dq = in_comment = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
        elif in_sq:
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    i += 1
                else:
                    in_sq = False
        elif in_dq:
            if ch == "`" and i + 1 < len(text):
                i += 1
            elif ch == '"':
                in_dq = False
        else:
            if ch == "#":
                in_comment = True
            elif ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch in "({[":
                stack.append(ch)
            elif ch in ")}]":
                if not stack or stack[-1] != pairs[ch]:
                    return False
                stack.pop()
        i += 1
    return len(stack) == 0 and not in_sq and not in_dq


class ThreatHunterScriptsTest(unittest.TestCase):
    def test_all_scripts_exist_and_valid_utf8(self):
        for name in SCRIPTS:
            p = ROOT / name
            self.assertTrue(p.exists(), f"{name} eksik")
            content = p.read_text(encoding="utf-8")
            self.assertGreater(len(content), 100, name)
            self.assertTrue(_balanced_delimiters(content), f"{name} parantez/süslü parantez dengesiz")

    def test_invariant_culture_for_turkish_locale_safety(self):
        for name in ("ThreatHunt.ps1", "ScriptHunt.ps1", "Remediate.ps1", "Hardening.ps1", "Fix-Security.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("InvariantCulture", content, f"{name} InvariantCulture içermeli")

    def test_threathunt_optimizations_and_json_array(self):
        content = (ROOT / "ThreatHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("$pmap[[int]$p.ParentProcessId]", content)
        self.assertIn("$threatMap = @{}", content)
        self.assertIn("ConvertTo-Json -InputObject $sorted", content)

    def test_fix_security_handles_unquoted_paths(self):
        content = (ROOT / "Fix-Security.ps1").read_text(encoding="utf-8")
        self.assertIn("function Get-ExePath($cmd)", content)
        self.assertIn("Test-Path -LiteralPath $exe", content)

    def test_phonehunt_batched_adb_and_redaction(self):
        content = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("settings list global", content)
        self.assertIn("settings list secure", content)
        self.assertIn("$thirdByPkg = @{}", content)
        self.assertIn("<konum>", content)
        self.assertIn("<hesap-", content)
        self.assertIn("[10/10]", content)
        self.assertNotIn("[1/9]", content)

    def test_executive_summary_risk_score_and_reports(self):
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("function Get-RiskScore($highCount, $medCount, $lowCount)", content, name)
            self.assertIn("RiskScore = $riskScore", content, name)
            self.assertIn("RiskLevel = $riskLevel", content, name)
            self.assertIn("summary.json", content, name)
            self.assertIn("summary.html", content, name)
            self.assertIsNotNone(re.search(r"\[math\]::Min\(100,\s*\[math\]::Max\(0,\s*\$rawScore\)\)", content), name)

    def test_mitre_attack_technique_mapping_tags(self):
        required_techniques = ("T1547.001", "T1543.003", "T1059", "T1071")
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("function Get-MitreTechnique($cat)", content, name)
            self.assertIn("MitreTechnique", content, name)
            for tech in required_techniques:
                self.assertIn(tech, content, f"{name} missing MITRE tag {tech}")
        phone_content = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("T1418", phone_content)

    def test_baseline_snapshot_diffing(self):
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("[string]$BaselinePath", content, name)
            self.assertIn("[switch]$SaveBaseline", content, name)
            self.assertIn("function Compare-HuntBaseline($currentFindings, $baselineFindings)", content, name)
            for status in ("NEW", "PERSISTENT", "RESOLVED"):
                self.assertIn(f"Status = '{status}'", content, f"{name} missing {status}")
            self.assertIn("baseline-diff.json", content, name)
            self.assertIn("baseline.json", content, name)
            self.assertIn("BaselineDiff", content, name)

    @staticmethod
    def _strip_ps_strings_and_comments(text: str) -> str:
        """Yorumları ve dizge değişmezlerini kaldırarak çalıştırılabilir kod parçalarını döndürür."""
        out = []
        in_sq = in_dq = in_comment = False
        i = 0
        while i < len(text):
            ch = text[i]
            if in_comment:
                if ch == "\n":
                    in_comment = False
                    out.append("\n")
            elif in_sq:
                if ch == "'":
                    if i + 1 < len(text) and text[i + 1] == "'":
                        i += 1
                    else:
                        in_sq = False
                        out.append(" ")
            elif in_dq:
                if ch == "`" and i + 1 < len(text):
                    i += 1
                elif ch == '"':
                    in_dq = False
                    out.append(" ")
            else:
                if ch == "#":
                    in_comment = True
                elif ch == "'":
                    in_sq = True
                elif ch == '"':
                    in_dq = True
                else:
                    out.append(ch)
            i += 1
        return "".join(out)

    def test_path_validation_and_literal_path_usage(self):
        for name in SCRIPTS:
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("function Test-SafePath(", content, f"{name} Test-SafePath tanımlamalı")
            self.assertIn(r"[\x00-\x1f]", content, f"{name} kontrol karakteri denetimi içermeli")
            self.assertIn(r"\.\.", content, f"{name} yol geçişi ('..') denetimi içermeli")
            self.assertIn("-LiteralPath", content, f"{name} dosya işlemlerinde -LiteralPath kullanmalı")

    def test_safe_quoting_and_injection_prevention(self):
        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("function Format-ShArg(", phone)
        self.assertNotIn("sha256sum '$path'", phone)
        self.assertIn("Format-ShArg $path", phone)
        self.assertIn("Format-ShArg $r.Pkg", phone)
        self.assertIn("Format-ShArg $v", phone)
        self.assertIn("^[A-Za-z0-9._:-]+$", phone)
        self.assertIn("[^A-Za-z0-9._-]", phone)

        fix = (ROOT / "Fix-Security.ps1").read_text(encoding="utf-8")
        self.assertIn('sc.exe delete "$s"', fix)
        self.assertIn("^[A-Za-z0-9._-]+$", fix)

        umdf = (ROOT / "Restart-UmdfDevices.ps1").read_text(encoding="utf-8")
        self.assertIn('pnputil /restart-device "$id"', umdf)
        self.assertIn(r'[\x00-\x1f"]', umdf)

    def test_csv_and_html_output_sanitization(self):
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("function ConvertTo-SafeHtml(", content, name)
            self.assertIn("[System.Net.WebUtility]::HtmlEncode", content, name)
            self.assertIn("Content-Security-Policy", content, name)
            self.assertIn("ConvertTo-SafeHtml $_.Severity", content, name)
            self.assertIn("ConvertTo-SafeHtml $_.Category", content, name)
            self.assertIn("ConvertTo-SafeHtml $_.Item", content, name)
            self.assertIn("ConvertTo-SafeHtml $_.Detail", content, name)

        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("function Protect-CsvField(", phone)
        self.assertIn("^[=+\\-@\\t]", phone)
        self.assertGreaterEqual(phone.count("Export-Csv -LiteralPath"), 3)
        self.assertNotRegex(phone, r"Export-Csv\s+(?!-LiteralPath)")

    def test_no_unsafe_invoke_expression_and_tls12_for_network_calls(self):
        unsafe_exec_re = re.compile(r"(?i)\b(Invoke-Expression|iex|Invoke-Command)\b|DownloadString\s*\(")
        net_call_re = re.compile(r"(?i)\b(Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)\b|Net\.WebClient|HttpClient")
        for name in SCRIPTS:
            content = (ROOT / name).read_text(encoding="utf-8")
            code_only = self._strip_ps_strings_and_comments(content)
            self.assertIsNone(
                unsafe_exec_re.search(code_only),
                f"{name} güvensiz dinamik kod çalıştırma (Invoke-Expression/iex) içeremez",
            )
            if net_call_re.search(code_only):
                self.assertIn(
                    "Tls12",
                    content,
                    f"{name} ağ çağrısı yapıyorsa TLS 1.2 zorunlu kılmalı",
                )

    def test_phonehunt_posix_single_quote_escaping_and_adb_hardening(self):
        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        # PowerShell double-quoted replacement must emit single backslash '\'' (not '\\'')
        self.assertIn("""-replace "'", "'\\''\"""", phone)
        self.assertNotIn("""-replace "'", "'\\\\''\"""", phone)
        # Fallback and batched sha256sum must both use Format-ShArg with -- option separator
        self.assertIn("sha256sum -- $quoted", phone)
        self.assertIn('"sha256sum -- " + (Format-ShArg $path)', phone)
        # PATH fallback for adb discovery
        self.assertIn("Get-Command adb -ErrorAction SilentlyContinue", phone)
        # Strict Google LLC Authenticode subject matching (CN and O), not loose 'Google' substring
        self.assertIn("CN=(\"?", phone)
        self.assertIn("Google LLC", phone)
        self.assertIn("O=(\"?", phone)
        self.assertNotIn("-notmatch 'Google'", phone)

    def test_phonehunt_stable_parent_baseline_path(self):
        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("Split-Path -Path $OutDir -Parent", phone)
        self.assertIn("Join-Path $OutRoot 'baseline.json'", phone)
        self.assertNotIn("Join-Path $OutDir 'baseline.json'", phone)

    def test_phonehunt_severity_branch_and_tryparse_guards(self):
        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        # No duplicate Medium/Medium severity branch
        self.assertNotRegex(phone, r"\{\s*'Medium'\s*\}\s*else\s*\{\s*'Medium'\s*\}")
        self.assertIn("{ 'High' } else { 'Medium' }", phone)
        # All double conversions must use [double]::TryParse, no raw [double] casts
        self.assertGreaterEqual(phone.count("[double]::TryParse("), 6)
        self.assertNotRegex(phone, r"\[double\](?!::TryParse)")

    def test_fix_security_try_catch_and_error_action_stop(self):
        fix = (ROOT / "Fix-Security.ps1").read_text(encoding="utf-8")
        for cmd in (
            "Set-MpPreference -EnableNetworkProtection Enabled",
            "Set-MpPreference -CloudBlockLevel High",
            "Add-MpPreference -AttackSurfaceReductionRules_Ids",
        ):
            self.assertIn(cmd, fix)
            m = re.search(rf"try\s*\{{[^}}]*{re.escape(cmd)}[^\n]*-ErrorAction Stop[^}}]*Note\s+\"[^}}]*\}}\s*catch\s*\{{", fix, flags=re.S)
            self.assertIsNotNone(m, f"{cmd} must be wrapped in try/catch with -ErrorAction Stop before Note")

    def test_restart_umdf_requires_administrator(self):
        umdf = (ROOT / "Restart-UmdfDevices.ps1").read_text(encoding="utf-8")
        self.assertIn("#Requires -RunAsAdministrator", umdf)

    def test_html_summary_includes_escaped_mitre_technique_column(self):
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("<th>MitreTechnique</th>", content, name)
            self.assertIn("ConvertTo-SafeHtml $_.MitreTechnique", content, name)

    def test_no_utf8_mojibake_and_invariant_lowercase(self):
        mojibake_re = re.compile(r"Ä±|Ã§|ÅŸ|Ã¼|Ã¶|ÄŸ|â€|\ufffd")
        for name in SCRIPTS:
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(mojibake_re.search(content), f"Mojibake detected in {name}")
            code_only = self._strip_ps_strings_and_comments(content)
            self.assertNotRegex(code_only, r"\.To(Lower|Upper)\(", f"Locale-sensitive ToLower/ToUpper in {name}")
        threat = (ROOT / "ThreatHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("(I/ı)", threat)

    def test_html_reports_enforce_strict_csp_and_escape_all_dynamic_fields(self):
        expected_csp = (
            "<meta http-equiv=`\"Content-Security-Policy`\" "
            "content=`\"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
            "base-uri 'none'; form-action 'none';`\">"
        )
        expected_vars = {
            "ThreatHunt.ps1": {
                "$cspMeta",
                "$safeGeneratedAt",
                "$riskScore",
                "$safeRiskLevel",
                "$highCnt",
                "$medCnt",
                "$lowCnt",
                "$infoCnt",
                "$diffBanner",
                "$htmlRows",
            },
            "PhoneHunt.ps1": {
                "$cspMeta",
                "$safeModel",
                "$safeAndroid",
                "$safePatch",
                "$safeGeneratedAt",
                "$riskScore",
                "$safeRiskLevel",
                "$cnt",
                "$diffBanner",
                "$htmlRows",
            },
        }
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn(f'$cspMeta = "{expected_csp}"', content, name)
            self.assertIn('<head><meta charset=`"utf-8`">$cspMeta<title>', content, name)
            self.assertNotIn("unsafe-eval", content, name)

            fn_match = re.search(r"function ConvertTo-SafeHtml\([^\n]*\)\s*\{.*?\n\}", content, flags=re.S)
            self.assertIsNotNone(fn_match, name)
            fn_body = fn_match.group(0)
            self.assertIn("if ($null -eq $Value) { return '' }", fn_body, name)
            self.assertIn("[System.Net.WebUtility]::HtmlEncode", fn_body, name)
            self.assertIn("-replace \"'\", '&#39;'", fn_body, name)

            self.assertIn("$safeRiskLevel = ConvertTo-SafeHtml $riskLevel", content, name)
            self.assertIn("$safeGeneratedAt = ConvertTo-SafeHtml $execSummary.GeneratedAt", content, name)

            report_match = re.search(r'^\$htmlReport\s*=\s*".*"$', content, flags=re.M)
            self.assertIsNotNone(report_match, name)
            report_rhs = report_match.group(0).split("=", 1)[1]
            found_vars = set(re.findall(r"\$[A-Za-z_][A-Za-z0-9_]*", report_rhs))
            self.assertEqual(found_vars, expected_vars[name], f"{name} unexpected $htmlReport vars: {found_vars}")

            # Numeric badges in $htmlReport must be explicitly integer-cast
            self.assertIn("$([int]$riskScore)", report_rhs, name)

        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        for expr in (
            "$safeModel = ConvertTo-SafeHtml $p['ro.product.model']",
            "$safeAndroid = ConvertTo-SafeHtml $p['ro.build.version.release']",
            "$safePatch = ConvertTo-SafeHtml $p['ro.build.version.security_patch']",
        ):
            self.assertIn(expr, phone)

    def test_csv_formula_injection_neutralization_covers_all_triggers(self):
        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        fn_match = re.search(r"function Protect-CsvField\([^\n]*\)\s*\{.*?\n\}", phone, flags=re.S)
        self.assertIsNotNone(fn_match, "PhoneHunt.ps1")
        fn_body = fn_match.group(0)
        self.assertIn("if ($null -eq $Value) { return '' }", fn_body, "PhoneHunt.ps1")
        self.assertIn(r"^[\t\r]", fn_body, "PhoneHunt.ps1")
        self.assertIn(r"^\s*[=+\-@\t\r]", fn_body, "PhoneHunt.ps1")
        self.assertIn(r"^[=+\-@\t]", fn_body, "PhoneHunt.ps1")
        self.assertIn("return \"'\" + $s", fn_body, "PhoneHunt.ps1")

        for field_expr in (
            "Path = (Protect-CsvField $_.Path)",
            "Pkg = (Protect-CsvField $_.Pkg)",
            "Installer = (Protect-CsvField $_.Installer)",
            "Version = (Protect-CsvField $_.Version)",
            "Origin = (Protect-CsvField $_.Origin)",
            "FirstInstall = (Protect-CsvField $_.FirstInstall)",
            "Dangerous = (Protect-CsvField $_.Dangerous)",
            "Pkg = (Protect-CsvField $r.Pkg)",
            "Path = (Protect-CsvField $path)",
            "Sha256 = (Protect-CsvField $h)",
        ):
            self.assertIn(field_expr, phone, f"PhoneHunt.ps1 missing CSV protection: {field_expr}")

    def test_safe_output_path_and_symlink_reparse_guards(self):
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("function Assert-NotSymlink(", content, name)
            self.assertIn("[IO.FileAttributes]::ReparsePoint", content, name)
            self.assertIn("symbolic links and reparse points are not allowed", content, name)
            self.assertIn("parent directory cannot be a symbolic link or reparse point", content, name)
            self.assertIn("^\\\\\\\\[.?]\\\\", content, name)
            self.assertIn("function Get-SafeOutputPath(", content, name)
            self.assertIn("[IO.Path]::IsPathRooted($safeRel)", content, name)
            self.assertIn("StartsWith($basePrefix, [StringComparison]::OrdinalIgnoreCase)", content, name)
            self.assertIn("[IO.Directory]::Exists($candidate)", content, name)
            self.assertIn("Assert-NotSymlink $OutDir 'OutDir'", content, name)
            self.assertIn("-PathType Container", content, name)
            self.assertIn("Assert-NotSymlink $effectiveBaseline 'BaselinePath'", content, name)

            # No file write under $OutDir may bypass Get-SafeOutputPath with a raw Join-Path $OutDir
            self.assertNotRegex(
                content,
                r"(Out-File|Export-Csv)\s+-LiteralPath\s+\(Join-Path\s+\$OutDir",
                f"{name} has file write under $OutDir bypassing Get-SafeOutputPath",
            )

        phone = (ROOT / "PhoneHunt.ps1").read_text(encoding="utf-8")
        for out_call in (
            "Get-SafeOutputPath $OutDir \"raw\\$safeName.txt\" 'RawFile'",
            "Get-SafeOutputPath $OutDir 'raw\\packages.csv' 'PackagesCsv'",
            "Get-SafeOutputPath $OutDir 'raw\\thirdparty.csv' 'ThirdPartyCsv'",
            "Get-SafeOutputPath $OutDir 'raw\\apk-sha256.csv' 'ApkSha256Csv'",
            "Get-SafeOutputPath $OutDir 'summary.html' 'SummaryHtml'",
            "Get-SafeOutputPath $OutDir 'rapor.txt' 'TextReport'",
        ):
            self.assertIn(out_call, phone, f"PhoneHunt.ps1 missing safe output call: {out_call}")

    def test_path_validation_fails_closed_under_silently_continue(self):
        for name in ("ThreatHunt.ps1", "PhoneHunt.ps1", "ScriptHunt.ps1"):
            content = (ROOT / name).read_text(encoding="utf-8")
            fn_match = re.search(r"function Stop-UnsafePath\([^\n]*\)\s*\{.*?\n\}", content, flags=re.S)
            self.assertIsNotNone(fn_match, f"{name} must define Stop-UnsafePath")
            fn_body = fn_match.group(0)
            self.assertIn("$script:ErrorActionPreference = 'Stop'", fn_body, name)
            self.assertIn("$ErrorActionPreference = 'Stop'", fn_body, name)
            self.assertIn("throw $Message", fn_body, name)

            # Because $ErrorActionPreference = 'SilentlyContinue' suppresses bare throw in PowerShell,
            # no throw statement may exist outside Stop-UnsafePath in these scripts.
            outside_helper = content[: fn_match.start()] + content[fn_match.end() :]
            outside_code = self._strip_ps_strings_and_comments(outside_helper)
            self.assertNotRegex(
                outside_code,
                r"\bthrow\b",
                f"{name} has bare throw outside Stop-UnsafePath that SilentlyContinue would suppress",
            )
            self.assertGreaterEqual(content.count("Stop-UnsafePath "), 10, name)
            self.assertIn("failed to resolve path", content, name)
            self.assertIn("unable to inspect attributes", content, name)

    def test_ci_workflow_runs_unittest_discover(self):
        ci = ROOT.parent / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci.exists(), ".github/workflows/ci.yml missing")
        ci_text = ci.read_text(encoding="utf-8")
        self.assertIn("unittest discover", ci_text)

    def test_scripthunt_optional_step_of_threathunt(self):
        threat = (ROOT / "ThreatHunt.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$IncludeScripts", threat)
        self.assertIn("ScriptHunt.ps1", threat)
        self.assertIn("-OutDir $scriptOut -PassThru", threat)
        self.assertIn("script-hunt", threat)
        readme = (ROOT.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn("ScriptHunt.ps1", readme)
        self.assertIn("-IncludeScripts", readme)
        self.assertIn("## Quick start", readme)
        self.assertIn("findings.json", readme)

    def test_scripthunt_is_read_only_and_offline(self):
        content = (ROOT / "ScriptHunt.ps1").read_text(encoding="utf-8")
        code = self._strip_ps_strings_and_comments(content)
        for banned in (
            "Remove-Item",
            "Clear-Content",
            "Set-Content",
            "Stop-Process",
            "Start-Process",
            "Invoke-WebRequest",
            "Invoke-RestMethod",
            "Invoke-Expression",
            "ExtractToFile",
            "ExtractToDirectory",
            "ZipArchiveMode",
        ):
            self.assertNotIn(banned, code, banned)
        self.assertNotRegex(code, r"\.Run\b")
        self.assertNotRegex(code, r"\.Exec\b")
        self.assertIn("ZipFile]::OpenRead", content)
        self.assertIn("-Algorithm SHA256", content)
        self.assertIn("$MaxContentBytes = 5MB", content)
        self.assertIn("<user>", content)
        self.assertIn("<hesap-", content)
        self.assertIn("defaultuser0", content)
        self.assertNotIn("ExtractToFile", content)
        self.assertNotIn("ExtractToDirectory", content)

    def test_scripthunt_heuristics_flag_fixtures_and_ignore_minified_library(self):
        """Synthetic fixtures only. These strings are not malware and are never executed."""
        content = (ROOT / "ScriptHunt.ps1").read_text(encoding="utf-8")
        cfg = _script_hunt_config(content)
        for name, pattern in cfg["regexes"].items():
            re.compile(pattern)

        self.assertIn("function Get-ContentHeuristics([string]$Text)", content)
        self.assertIn("if ($evalMatches.Count -ge $EvalChainMinCount)", content)
        self.assertIn("if ($lineText.Length -ge $LongLineMinChars)", content)
        self.assertIn("if ($lineEval.Count -ge $LongLineMinEvalCalls)", content)
        self.assertIn("if ($Text.Length -ge $EntropyMinChars)", content)
        self.assertIn("if ($entropy -ge $EntropyRaw)", content)
        self.assertIn(
            "elseif (($entropy -ge $EntropyWithMarkers) -and ($evalMatches.Count -ge 1))",
            content,
        )
        self.assertIn("if ($Text -match $RxWScriptShell)", content)
        self.assertIn("if (($Text -match $RxFetchClient) -and ($Text -match $RxExecSink))", content)
        self.assertIn("function Test-JavaUserWritableJar([string]$Command)", content)
        self.assertIn("if ($Command -notmatch $RxJavaExe)", content)
        self.assertIn("if ($Command -notmatch $RxJarSwitch)", content)
        self.assertIn("if ($Command -notmatch $RxUserWritable)", content)
        self.assertGreaterEqual(content.count("Get-ContentHeuristics"), 2)
        self.assertIn("if ($ent -ge $ConfigBlobEntropy)", content)

        eval_chain = "\n".join(
            [
                'var a = eval("1+1");',
                'var b = atob("YQ==");',
                'var c = unescape("%41");',
                "var d = String.fromCharCode(65);",
                'var e = new Function("return 2");',
            ]
        )
        self.assertIn("obfuscation-eval-chain", _content_hits(eval_chain, cfg))

        long_obfuscated = 'var a = eval(atob("YQ=="));' * 40
        self.assertGreaterEqual(len(long_obfuscated), cfg["LongLineMinChars"])
        long_hits = _content_hits(long_obfuscated, cfg)
        self.assertIn("obfuscation-eval-chain", long_hits)
        self.assertIn("obfuscation-long-line", long_hits)

        unit = "function add(a,b){return a+b;}"
        minified = unit * ((int(cfg["LongLineMinChars"]) // len(unit)) + 3)
        self.assertGreaterEqual(len(minified), cfg["LongLineMinChars"])
        self.assertNotIn("\n", minified)
        self.assertEqual(_content_hits(minified, cfg), [])

        wscript = 'var sh = new ActiveXObject("WScript.Shell");'
        self.assertIn("wscript-shell", _content_hits(wscript, cfg))
        self.assertNotIn("wscript-shell", _content_hits(minified, cfg))

        download = (
            'var http = new ActiveXObject("MSXML2.XMLHTTP"); '
            'var stream = new ActiveXObject("ADODB.Stream"); '
            'stream.SaveToFile("out.bin", 2);'
        )
        self.assertIn("download-exec", _content_hits(download, cfg))
        self.assertNotIn(
            "download-exec",
            _content_hits('var x = new XMLHttpRequest(); x.open("GET", "/status");', cfg),
        )

        hook = "post('https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz')"
        self.assertIn("webhook-exfil", _content_hits(hook, cfg))
        self.assertNotIn("webhook-exfil", _content_hits("https://example.com/status", cfg))

        clip = 'navigator.clipboard.writeText("bc1qheuristiconly");'
        self.assertIn("clipboard-wallet", _content_hits(clip, cfg))
        self.assertNotIn(
            "clipboard-wallet",
            _content_hits('navigator.clipboard.writeText("hello");', cfg),
        )

        bad_jar = r"javaw.exe -jar C:\Users\example\AppData\Roaming\JavaUpdate\update.jar"
        good_jar = r'"C:\Program Files\Java\jdk\bin\java.exe" -jar "C:\Program Files\Vendor\app.jar"'
        mixed_jar = (
            r'"C:\Program Files\Java\jdk\bin\javaw.exe" -jar '
            r'"C:\Users\example\AppData\Roaming\Oracle\java-update.jar"'
        )
        self.assertTrue(_java_user_writable_jar(bad_jar, cfg))
        self.assertFalse(_java_user_writable_jar(good_jar, cfg))
        self.assertTrue(_java_user_writable_jar(mixed_jar, cfg))

        self.assertIsNotNone(re.search(cfg["regexes"]["RxJarRatName"], "com/adwind/Client.class"))
        self.assertIsNone(re.search(cfg["regexes"]["RxJarRatName"], "jquery-3.6.0.min.js"))
        self.assertIsNotNone(re.search(cfg["regexes"]["RxConfigBlobName"], "config.dat"))
        self.assertIsNone(re.search(cfg["regexes"]["RxConfigBlobName"], "readme.txt"))
        risky = re.compile(cfg["regexes"]["RxRiskyPerm"])
        for perm in ("<all_urls>", "*://*/*", "webRequest", "cookies", "clipboardRead", "nativeMessaging"):
            self.assertIsNotNone(risky.search(perm), perm)
        self.assertIsNone(risky.search("storage"))
        self.assertIsNone(risky.search("my_cookies_extra"))

        redacted = _redact_user_paths(
            r"C:\Users\example\AppData\Local\Temp\a.js | C:\Users\Public\Desktop\b.js",
            cfg["regexes"]["RxUserProfilePath"],
        )
        self.assertNotIn("example", redacted)
        self.assertIn("\\Users\\<user>\\", redacted)
        self.assertIn("\\Users\\Public\\", redacted)

    def test_remediate_is_opt_in_and_non_destructive(self):
        content = (ROOT / "Remediate.ps1").read_text(encoding="utf-8")
        code = self._strip_ps_strings_and_comments(content)
        raw = content.replace("Remove-ItemProperty", "")
        scrubbed = code.replace("Remove-ItemProperty", "")
        self.assertNotIn("Remove-Item", raw)
        self.assertNotIn("Remove-Item", scrubbed)
        for banned in (
            "Unregister-ScheduledTask",
            "Invoke-WebRequest",
            "Invoke-RestMethod",
            "Start-BitsTransfer",
            "WebClient",
            "HttpClient",
            "Invoke-Expression",
            "Clear-Content",
        ):
            self.assertNotIn(banned, code, banned)
        self.assertIn("ProgramData", content)
        self.assertIn("ThreatHunter\\Quarantine", content)
        self.assertIn(".quarantined", content)
        self.assertIn("[switch]$Remediate", content)
        self.assertIn("[bool]$Confirm = $true", content)
        self.assertIn("[switch]$Force", content)
        self.assertIn("[string]$MinSeverity = 'High'", content)
        self.assertIn("[switch]$KillProcess", content)
        self.assertIn("[switch]$IncludeSigned", content)
        self.assertIn("[string]$Restore = ''", content)
        self.assertIn("allowlist.json", content)
        self.assertIn("D:P(A;;FA;;;SY)(A;;FA;;;BA)", content)
        self.assertIn("Browser extensions are report-only", content)
        self.assertIn("function Stop-LoggedProcess(", content)
        run_body = _ps_function_body(content, "Disable-RunKeyValue")
        task_body = _ps_function_body(content, "Disable-TaskAfterExport")
        wmi_body = _ps_function_body(content, "Remove-WmiAfterExport")
        kill_body = _ps_function_body(content, "Stop-LoggedProcess")
        self.assertLess(run_body.find("Write-TextFile"), run_body.find("Remove-ItemProperty"))
        self.assertLess(task_body.find("Export-ScheduledTask"), task_body.find("Disable-ScheduledTask"))
        self.assertLess(task_body.find("Write-TextFile"), task_body.find("Disable-ScheduledTask"))
        self.assertLess(wmi_body.find("Write-TextFile"), wmi_body.find("Remove-CimInstance"))
        self.assertLess(kill_body.find("Add-LogLine"), kill_body.find("Stop-Process"))
        for name in ("ThreatHunt.ps1", "ScriptHunt.ps1"):
            hunt = (ROOT / name).read_text(encoding="utf-8")
            self.assertIn("[switch]$Remediate", hunt, name)
            self.assertIn("if ($Remediate -or $Restore)", hunt, name)
            self.assertIn("Remediate.ps1", hunt, name)
            self.assertIn("-Confirm:$Confirm", hunt, name)
        readme = (ROOT.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn("WARNING", readme)
        self.assertIn("-Remediate", readme)
        self.assertIn("-Confirm:$false", readme)
        self.assertIn("-Force", readme)
        self.assertIn("-KillProcess", readme)
        self.assertIn("-Restore", readme)
        ci = (ROOT.parent / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("Invoke-Pester", ci)


def _ps_function_body(content: str, name: str) -> str:
    match = re.search(rf"(?m)^function {re.escape(name)}\b[^\n]*\{{", content)
    if not match:
        raise AssertionError(f"missing function {name}")
    depth = 1
    i = match.end()
    while i < len(content) and depth:
        if content[i] == "{":
            depth += 1
        elif content[i] == "}":
            depth -= 1
        i += 1
    if depth:
        raise AssertionError(f"unbalanced function {name}")
    return content[match.start():i]


def _ps_string_assign(content: str, name: str) -> str:
    match = re.search(rf"(?m)^\${re.escape(name)} = '((?:''|[^'])*)'\s*$", content)
    if not match:
        raise AssertionError(f"missing string assignment ${name}")
    return match.group(1).replace("''", "'")


def _ps_number_assign(content: str, name: str) -> float:
    match = re.search(rf"(?m)^\${re.escape(name)} = (\d+(?:\.\d+)?)\s*$", content)
    if not match:
        raise AssertionError(f"missing number assignment ${name}")
    return float(match.group(1))


def _script_hunt_config(content: str) -> dict:
    number_names = (
        "EvalChainMinCount",
        "LongLineMinChars",
        "LongLineMinEvalCalls",
        "EntropyWithMarkers",
        "EntropyRaw",
        "EntropyMinChars",
        "ConfigBlobEntropy",
        "ConfigBlobMinBytes",
    )
    regex_names = [m.group(1) for m in re.finditer(r"(?m)^\$(Rx\w+) = '", content)]
    cfg = {name: _ps_number_assign(content, name) for name in number_names}
    cfg["regexes"] = {name: _ps_string_assign(content, name) for name in regex_names}
    return cfg


def _shannon(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = float(len(text))
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _content_hits(text: str, cfg: dict) -> list:
    """Mirror of Get-ContentHeuristics. Patterns and thresholds come from ScriptHunt.ps1."""
    if not text:
        return []
    hits = []
    patterns = cfg["regexes"]
    eval_re = re.compile(patterns["RxEvalCall"])
    eval_count = len(eval_re.findall(text))
    if eval_count >= cfg["EvalChainMinCount"]:
        hits.append("obfuscation-eval-chain")
    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if len(line) >= cfg["LongLineMinChars"] and len(eval_re.findall(line)) >= cfg["LongLineMinEvalCalls"]:
            hits.append("obfuscation-long-line")
            break
    if len(text) >= cfg["EntropyMinChars"]:
        entropy = _shannon(text)
        if entropy >= cfg["EntropyRaw"]:
            hits.append("obfuscation-entropy")
        elif entropy >= cfg["EntropyWithMarkers"] and eval_count >= 1:
            hits.append("obfuscation-entropy")

    def has(name: str) -> bool:
        return re.search(patterns[name], text) is not None

    if has("RxWScriptShell"):
        hits.append("wscript-shell")
    if has("RxActiveXSpawn"):
        hits.append("activex-spawn")
    if has("RxPowerShellSpawn"):
        hits.append("powershell-spawn")
    if has("RxFetchClient") and has("RxExecSink"):
        hits.append("download-exec")
    if has("RxWebhook"):
        hits.append("webhook-exfil")
    if has("RxClipboard") and has("RxWallet"):
        hits.append("clipboard-wallet")
    return hits


def _java_user_writable_jar(command: str, cfg: dict) -> bool:
    if command is None or command.strip() == "":
        return False
    patterns = cfg["regexes"]
    if re.search(patterns["RxJavaExe"], command) is None:
        return False
    if re.search(patterns["RxJarSwitch"], command) is None:
        return False
    if re.search(patterns["RxUserWritable"], command) is None:
        return False
    return True


def _redact_user_paths(text: str, pattern: str) -> str:
    keep = {"public", "default", "default user", "all users", "defaultuser0"}

    def repl(match: re.Match) -> str:
        full = match.group(0)
        leaf = re.split(r"[\\/]", full)[-1]
        if leaf.casefold() in keep:
            return full
        slash = "/" if full.startswith("/") else "\\"
        return f"{slash}Users{slash}<user>"

    return re.sub(pattern, repl, text)



class PenTestScriptTest(unittest.TestCase):
    """PenTest.ps1: salt-okunur öz-denetim; sömürü, değişiklik ve dış hedef taraması yok."""

    def setUp(self):
        self.content = (ROOT / "PenTest.ps1").read_text(encoding="utf-8")
        self.code = ThreatHunterScriptsTest._strip_ps_strings_and_comments(self.content)

    def test_no_exploit_or_change_commands(self):
        forbidden = re.compile(r"(?i)\b(Set-ItemProperty|New-ItemProperty|Remove-Item|Set-Acl|Start-Process|"
                               r"Stop-Service|Set-Service|Disable-\w+|Enable-\w+|Set-NetFirewall\w*|Invoke-Expression|iex)\b")
        self.assertIsNone(forbidden.search(self.code))

    def test_no_external_target_scanning(self):
        self.assertIsNone(re.search(r"(?i)Test-NetConnection|Test-Connection|TcpClient|Get-NetTCPConnection\s+-RemoteAddress", self.code))

    def test_dashboard_upload_https_only_and_key_not_logged(self):
        self.assertIn("https://", self.content)
        self.assertIn("Tls12", self.content)
        self.assertNotIn("Write-Host $ApiKey", self.content)
        self.assertNotIn("Write-Host $DashboardUrl", self.content)

    def test_safe_output_and_csp_and_csv(self):
        for fn in ("Test-SafePath(", "Get-SafeOutputPath(", "ConvertTo-SafeHtml(", "Protect-CsvField("):
            self.assertIn(fn, self.content)
        self.assertIn("Content-Security-Policy", self.content)
        self.assertIn("Export-Csv -LiteralPath", self.content)

    def test_mitre_and_baseline_and_risk(self):
        self.assertIn("function Get-MitreTechnique($cat)", self.content)
        self.assertIn("T1574.009", self.content)
        self.assertIn("function Compare-HuntBaseline(", self.content)
        self.assertIn("baseline.json", self.content)
        self.assertIn("function Get-RiskScore(", self.content)

    def test_no_locale_sensitive_case_ops(self):
        self.assertNotRegex(self.code, r"\.To(Lower|Upper)\(")
        self.assertIsNone(re.search(r"Ä±|Ã§|ÅŸ|Ã¼|Ã¶|ÄŸ|â€|\ufffd", self.content))

    def test_no_password_values_in_output(self):
        # Parolalar yalnızca varlık olarak raporlanır; değer yazılmaz.
        self.assertNotIn("Key Content = $", self.content)
        self.assertIn("(names/keys not shown)", self.content)
        self.assertIn("(value present; not shown)", self.content)


class PenTestViewerTest(unittest.TestCase):
    """Yerel görüntüleyici: ağ yok, innerHTML yok, sıkı CSP."""

    def setUp(self):
        self.html = (ROOT / "PenTestViewer.html").read_text(encoding="utf-8")

    def test_strict_csp_no_network(self):
        self.assertIn("default-src 'none'", self.html)
        self.assertIn("connect-src 'none'", self.html)
        self.assertNotIn("script-src 'unsafe-inline'", self.html)
        self.assertIn("script-src 'sha256-", self.html)
        self.assertNotRegex(self.html, r"(?i)\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon")

    def test_no_html_injection_sinks(self):
        self.assertNotRegex(self.html, r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(")
        self.assertIn("textContent", self.html)

    def test_reads_only_local_file(self):
        self.assertIn("FileReader", self.html)
        self.assertIn('type="file"', self.html)


class FixPenTestFindingsTest(unittest.TestCase):
    """Fix-PenTestFindings.ps1: varsayılan kuru çalıştırma, önce yedek, geri alma."""

    def setUp(self):
        self.content = (ROOT / "Fix-PenTestFindings.ps1").read_text(encoding="utf-8")
        self.code = ThreatHunterScriptsTest._strip_ps_strings_and_comments(self.content)

    def test_dry_run_is_default(self):
        self.assertIn("[switch]$Apply", self.content)
        self.assertIn("Dry run only", self.content)

    def test_backup_written_before_any_change(self):
        backup = self.code.index("ConvertTo-Json -Depth 4 | Out-File")
        apply_loop = self.code.index("foreach ($c in $changes)")  # ana uygulama döngüsü; geri alma bölümü değil
        for x in ("Remove-SmbShare", "Set-ItemProperty -LiteralPath $c.Path", "Set-SmbServerConfiguration -RequireSecuritySignature $true"):
            self.assertLess(backup, self.code.index(x, apply_loop), x)

    def test_shares_limited_to_users_path(self):
        self.assertIn("$_.Path -eq 'C:\\Users'", self.content)
        self.assertIn("$_.Name -in 'Users','123'", self.content)

    def test_restore_supported(self):
        self.assertIn("[string]$Restore", self.content)
        self.assertIn("New-SmbShare", self.content)
        self.assertIn("Changes = @($changes)", self.content)
        self.assertIn("function Test-SafePath(", self.content)

    def test_no_dynamic_execution_or_downloads(self):
        self.assertIsNone(re.search(r"(?i)Invoke-Expression|\biex\b|Invoke-WebRequest|DownloadString", self.code))


if __name__ == "__main__":
    unittest.main(verbosity=1)
