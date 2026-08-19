rule TC_HackTool_Chisel_Go {
    meta:
        family = "Chisel"
        description = "Chisel TCP/UDP tunnel over HTTP/WebSocket (jpillora) — offensive pivot/tunnel tool"
        license = "ThreatClaw maison, proprietary (EULA)"
        mitre_attack = "T1090,T1572"
    strings:
        $pkg1 = "github.com/jpillora/chisel/share" ascii
        $pkg2 = "github.com/jpillora/chisel/client" ascii
        $pkg3 = "github.com/jpillora/chisel/server" ascii
        $u1   = "chisel server --keygen" ascii
        $u2   = "chisel server --keyfile" ascii
        $env  = "CHISEL_" ascii
    condition:
        // Go binary (ELF or PE) carrying the chisel package path + a usage marker
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d)
        and 2 of ($pkg*) and 1 of ($u*, $env)
}
