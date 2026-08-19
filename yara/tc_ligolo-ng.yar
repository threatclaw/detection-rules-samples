rule TC_HackTool_ligolo_ng_Go {
    meta:
        family = "ligolo-ng"
        description = "Ligolo-ng reverse tunneling / pivot agent — Go offensive tool"
        license = "ThreatClaw maison, proprietary (EULA)"
        mitre_attack = "T1090,T1572"
    strings:
        $p0 = "github.com/nicocha30/ligolo-ng/pkg/agent" ascii
        $p1 = "github.com/nicocha30/ligolo-ng/pkg/agent/handler" ascii
        $p2 = "github.com/nicocha30/ligolo-ng/pkg/agent/neterror" ascii
        $p3 = "github.com/nicocha30/ligolo-ng/pkg/agent/smartping" ascii
        $p4 = "github.com/nicocha30/ligolo-ng/pkg/agent/smartping/pinger" ascii
        $p5 = "github.com/nicocha30/ligolo-ng/pkg/protocol" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d) and 2 of ($p*)
}
