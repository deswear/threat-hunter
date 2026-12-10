rule TH_Suspicious_Download_Invoke
{
    meta:
        description = "Heuristic strings for a script that downloads code and invokes it"
        severity = "high"
        mitre = "T1059"
    strings:
        $download = "DownloadString" ascii nocase
        $invoke = "Invoke-Expression" ascii nocase
        $encoded = "-encodedcommand" ascii nocase
    condition:
        ($download and $invoke) or $encoded
}
