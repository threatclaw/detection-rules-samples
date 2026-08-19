rule TC_C2_Sliver_Implant_Go {
    meta:
        family = "Sliver"
        description = "Sliver C2 implant (BishopFox) — open-source Cobalt Strike alternative. Detects the Go implant by its package path, robust across OS/arch and stripping."
        license = "ThreatClaw maison, proprietary (EULA)"
        mitre_attack = "T1071,T1573,T1105"
    strings:
        $imp1 = "github.com/bishopfox/sliver/implant/sliver/transports" ascii
        $imp2 = "github.com/bishopfox/sliver/implant/sliver/cryptography" ascii
        $imp3 = "github.com/bishopfox/sliver/implant/sliver/handlers" ascii
        $imp4 = "github.com/bishopfox/sliver/implant/sliver/pivots" ascii
        $imp5 = "github.com/bishopfox/sliver/protobuf/sliverpb" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d) and 3 of ($imp*)
}
