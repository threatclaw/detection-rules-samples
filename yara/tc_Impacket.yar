rule TC_HackTool_Impacket_OffensiveScript {
    meta:
        family = "Impacket"
        description = "Impacket offensive tooling (secretsdump/wmiexec/psexec/ntlmrelayx…) — Python AD attack scripts and their PyInstaller builds"
        license = "ThreatClaw maison, proprietary (EULA)"
        mitre_attack = "T1003.006,T1021.002,T1047,T1557.001"
    strings:
        $imp1 = "from impacket.smbconnection" ascii
        $imp2 = "from impacket.dcerpc" ascii
        $imp3 = "impacket.examples" ascii
        // offensive tool markers (the actual attack scripts, not benign impacket use)
        $t1 = "secretsdump" ascii nocase
        $t2 = "wmiexec" ascii nocase
        $t3 = "ntlmrelayx" ascii nocase
        $t4 = "GetUserSPNs" ascii
        $t5 = "SAMR SIDs" ascii
        $t6 = "[*] Dumping" ascii
    condition:
        1 of ($imp*) and 1 of ($t*)
}
