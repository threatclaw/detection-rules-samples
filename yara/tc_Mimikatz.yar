/*
   YARA Rule Set
   Author: ThreatClaw
   Date: 2026-07-15
   Identifier: mimikatz
   Reference: https://github.com/Neo23x0/yarGen
*/

/* Rule Set ----------------------------------------------------------------- */

rule Win32_mimikatz {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file Win32_mimikatz.exe"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "94795fd89366e01bd6ce6471ff27c3782e2e16377a848426cf0b2e6baee9449b"
   strings:
      $x1 = "ERROR kuhl_m_lsadump_getUsersAndSamKey ; kull_m_registry_RegOpenKeyEx SAM Accounts (0x%08x)" fullword wide
      $x2 = "ERROR kuhl_m_lsadump_getUsersAndSamKey ; kull_m_registry_RegOpenKeyEx user (%s)" fullword wide
      $x3 = "ERROR kuhl_m_lsadump_update_dc_password ; A /target argument is needed" fullword wide
      $x4 = "ERROR kuhl_m_lsadump_getComputerAndSyskey ; kull_m_registry_RegOpenKeyEx LSA KO" fullword wide
      $x5 = "ERROR kuhl_m_lsadump_getUsersAndSamKey ; kuhl_m_lsadump_getSamKey KO" fullword wide
      $x6 = "ERROR kuhl_m_lsadump_lsa ; kull_m_process_getVeryBasicModuleInformationsForName (0x%08x)" fullword wide
      $x7 = "ERROR kuhl_m_lsadump_lsa_getHandle ; OpenProcess (0x%08x)" fullword wide
      $x8 = "ERROR kuhl_m_lsadump_trust ; kull_m_process_getVeryBasicModuleInformationsForName (0x%08x)" fullword wide
      $x9 = "ERROR kuhl_m_lsadump_dcsync ; kull_m_rpc_drsr_ProcessGetNCChangesReply" fullword wide
      $x10 = "ERROR kuhl_m_dpapi_chrome ; Input 'Login Data' file needed (/in:\"%%localappdata%%\\Google\\Chrome\\User Data\\Default\\Login Da" wide
      $x11 = "ERROR kuhl_m_kernel_processProtect ; Argument /process:program.exe or /pid:processid needed" fullword wide
      $x12 = "ERROR kuhl_m_lsadump_netsync ; I_NetServerTrustPasswordsGet (0x%08x)" fullword wide
      $x13 = "ERROR kull_m_rpc_drsr_ProcessGetNCChangesReply_decrypt ; Checksums don't match (C:0x%08x - R:0x%08x)" fullword wide
      $x14 = "ERROR kuhl_m_lsadump_sam ; kull_m_registry_RegOpenKeyEx (SAM) (0x%08x)" fullword wide
      $x15 = "ERROR kuhl_m_lsadump_getHash ; Unknow SAM_HASH revision (%hu)" fullword wide
      $x16 = "ERROR kuhl_m_lsadump_changentlm ; Argument /oldpassword: or /oldntlm: is needed" fullword wide
      $x17 = "ERROR kuhl_m_lsadump_enumdomains_users ; /user or /rid is needed" fullword wide
      $x18 = "ERROR kuhl_m_lsadump_zerologon ; Missing /account argument, usually a DC$ account" fullword wide
      $x19 = "ERROR kuhl_m_lsadump_update_dc_password ; A /account argument is needed" fullword wide
      $x20 = "livessp.dll" fullword wide /* reversed goodware string 'lld.pssevil' */

      $op0 = { 8b 55 0c 6a 01 8d 85 00 ff ff ff 50 ff 75 08 8d }
      $op1 = { 8b 45 08 8b f0 83 c0 34 6a 0d 59 8b fb f3 a5 8b }
      $op2 = { 89 74 24 0c 39 73 34 76 66 89 74 24 10 6a 20 6a }
   condition:
      uint16(0) == 0x5a4d and filesize < 3000KB and
      ( 1 of ($x*) and all of ($op*) )
}

rule x64_mimikatz {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file x64_mimikatz.exe"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1"
   strings:
      $x1 = "ERROR kuhl_m_lsadump_getUsersAndSamKey ; kull_m_registry_RegOpenKeyEx SAM Accounts (0x%08x)" fullword wide
      $x2 = "ERROR kuhl_m_lsadump_getUsersAndSamKey ; kull_m_registry_RegOpenKeyEx user (%s)" fullword wide
      $x3 = "ERROR kuhl_m_lsadump_update_dc_password ; A /target argument is needed" fullword wide
      $x4 = "ERROR kuhl_m_lsadump_getComputerAndSyskey ; kull_m_registry_RegOpenKeyEx LSA KO" fullword wide
      $x5 = "ERROR kuhl_m_lsadump_getUsersAndSamKey ; kuhl_m_lsadump_getSamKey KO" fullword wide
      $x6 = "ERROR kuhl_m_lsadump_lsa ; kull_m_process_getVeryBasicModuleInformationsForName (0x%08x)" fullword wide
      $x7 = "ERROR kuhl_m_lsadump_lsa_getHandle ; OpenProcess (0x%08x)" fullword wide
      $x8 = "ERROR kuhl_m_lsadump_trust ; kull_m_process_getVeryBasicModuleInformationsForName (0x%08x)" fullword wide
      $x9 = "ERROR kuhl_m_lsadump_dcsync ; kull_m_rpc_drsr_ProcessGetNCChangesReply" fullword wide
      $x10 = "ERROR kuhl_m_dpapi_chrome ; Input 'Login Data' file needed (/in:\"%%localappdata%%\\Google\\Chrome\\User Data\\Default\\Login Da" wide
      $x11 = "ERROR kuhl_m_kernel_processProtect ; Argument /process:program.exe or /pid:processid needed" fullword wide
      $x12 = "ERROR kuhl_m_lsadump_netsync ; I_NetServerTrustPasswordsGet (0x%08x)" fullword wide
      $x13 = "ERROR kull_m_rpc_drsr_ProcessGetNCChangesReply_decrypt ; Checksums don't match (C:0x%08x - R:0x%08x)" fullword wide
      $x14 = "ERROR kuhl_m_lsadump_sam ; kull_m_registry_RegOpenKeyEx (SAM) (0x%08x)" fullword wide
      $x15 = "ERROR kuhl_m_lsadump_getHash ; Unknow SAM_HASH revision (%hu)" fullword wide
      $x16 = "ERROR kuhl_m_lsadump_changentlm ; Argument /oldpassword: or /oldntlm: is needed" fullword wide
      $x17 = "ERROR kuhl_m_lsadump_enumdomains_users ; /user or /rid is needed" fullword wide
      $x18 = "ERROR kuhl_m_lsadump_zerologon ; Missing /account argument, usually a DC$ account" fullword wide
      $x19 = "ERROR kuhl_m_lsadump_update_dc_password ; A /account argument is needed" fullword wide
      $x20 = "livessp.dll" fullword wide /* reversed goodware string 'lld.pssevil' */

      $op0 = { 48 8b cd e8 fb 1d 01 00 48 8d 0d 34 16 0d 00 e8 }
      $op1 = { 45 3b c8 72 34 4c 8d 4c 24 30 48 8b d7 4c 89 7c }
      $op2 = { e8 23 76 0c 00 8b 4b 30 4c 8d 5f 34 4c 89 5b 34 }
   condition:
      uint16(0) == 0x5a4d and filesize < 4000KB and
      ( 1 of ($x*) and all of ($op*) )
}

rule Win32_mimilib {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file Win32_mimilib.dll"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "e60c210687e79347d06f9a144ee84417ba9ac4c1f303720f2fe4509734d670d6"
   strings:
      $x1 = "0: kd> !process 0 0 lsass.exe" fullword ascii
      $s2 = "0: kd> .process /r /p <EPROCESS address>" fullword ascii
      $s3 = "mimilib.dll" fullword wide
      $s4 = "# Search for LSASS process" fullword ascii
      $s5 = " '## v ##'   https://blog.gentilkiwi.com/mimikatz             (oe.eo)" fullword ascii
      $s6 = "%p - lsasrv!LogonSessionListCount" fullword ascii
      $s7 = "%p - lsasrv!LogonSessionList" fullword ascii
      $s8 = "kiwidns.log" fullword wide
      $s9 = "kiwifilter.log" fullword wide
      $s10 = "kiwinp.log" fullword wide
      $s11 = "kiwissp.log" fullword wide
      $s12 = "kiwisub.log" fullword wide
      $s13 = "kcredentialprovider.log" fullword wide
      $s14 = " * Password : " fullword ascii
      $s15 = "masterkey" fullword ascii
      $s16 = "lsasrv!g_fSystemCredsInitialized" fullword ascii
      $s17 = "%p - lsasrv!hAesKey" fullword ascii
      $s18 = "Unknown version in Kerberos credentials structure" fullword ascii
      $s19 = "dpapisrv!g_fSystemCredsInitialized" fullword ascii
      $s20 = "%p - lsasrv!h3DesKey" fullword ascii

      $op0 = { 6a 34 5b ff 75 e4 6a 40 8b 3d 68 50 00 10 ff d7 }
      $op1 = { 8b be 74 54 00 10 0f af 7c 24 34 57 6a 40 ff d3 }
      $op2 = { 55 8b ec 83 ec 5c 56 57 33 c0 8d 7d e8 ab ab ab }
   condition:
      uint16(0) == 0x5a4d and filesize < 90KB and
      ( 1 of ($x*) and 4 of them and all of ($op*) )
}

rule x64_mimilib {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file x64_mimilib.dll"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "aef6ce3014add838cf676b57957d630cd2bb15b0c9193cf349bcffecddbc3623"
   strings:
      $x1 = "0: kd> !process 0 0 lsass.exe" fullword ascii
      $s2 = "0: kd> .process /r /p <EPROCESS address>" fullword ascii
      $s3 = "mimilib.dll" fullword wide
      $s4 = "# Search for LSASS process" fullword ascii
      $s5 = " '## v ##'   https://blog.gentilkiwi.com/mimikatz             (oe.eo)" fullword ascii
      $s6 = "%p - lsasrv!LogonSessionListCount" fullword ascii
      $s7 = "%p - lsasrv!LogonSessionList" fullword ascii
      $s8 = "kiwidns.log" fullword wide
      $s9 = "kiwifilter.log" fullword wide
      $s10 = "kiwinp.log" fullword wide
      $s11 = "kiwissp.log" fullword wide
      $s12 = "kiwisub.log" fullword wide
      $s13 = "kcredentialprovider.log" fullword wide
      $s14 = " * Password : " fullword ascii
      $s15 = "masterkey" fullword ascii
      $s16 = "lsasrv!g_fSystemCredsInitialized" fullword ascii
      $s17 = "%p - lsasrv!hAesKey" fullword ascii
      $s18 = "Unknown version in Kerberos credentials structure" fullword ascii
      $s19 = "dpapisrv!g_fSystemCredsInitialized" fullword ascii
      $s20 = "%p - lsasrv!h3DesKey" fullword ascii

      $op0 = { b8 79 ff ff ff 3b c8 7f 5e 74 54 81 f9 6b ff ff }
      $op1 = { 83 f8 01 74 1e 8b 13 48 8d 0d bd 34 00 00 ff 15 }
      $op2 = { 48 8d 0d 41 34 00 00 ff 15 f3 54 00 00 8b 7b 04 }
   condition:
      uint16(0) == 0x5a4d and filesize < 100KB and
      ( 1 of ($x*) and 4 of them and all of ($op*) )
}

rule Win32_mimispool {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file Win32_mimispool.dll"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "05842de51ede327c0f55df963f6de4e32ab88f43a73b9e0e1d827bc70199eff0"
   strings:
      $s1 = "mimispool.dll" fullword wide
      $s2 = "Copyright (c) 2007 - 2021 gentilkiwi (Benjamin DELPY)" fullword wide
      $s3 = "mimispool (mimikatz)" fullword wide
      $s4 = "mimispool for Windows (mimikatz)" fullword wide
      $s5 = "mimispool" fullword wide
      $s6 = "gentilkiwi (Benjamin DELPY)" fullword wide
      $s7 = "Build with love for POC only" fullword wide
      $s8 = "3(404H4" fullword ascii /* Goodware String - occured 1 times */
      $s9 = "0.3.0.0" fullword wide /* Goodware String - occured 1 times */
      $s10 = "t>95$3" fullword ascii
      $s11 = "6\"6(656E6Z6d6" fullword ascii
      $s12 = "<O<T<k<" fullword ascii
      $s13 = "0D1b1k1" fullword ascii
      $s14 = "9pHuCj" fullword ascii
      $s15 = "0X1`1d1l1p1x1|1" fullword ascii
      $s16 = "lVWj@3" fullword ascii
      $s17 = "9-93999?9E9K9R9Y9`9g9n9u9|9" fullword ascii
      $s18 = "595A5G5M5s5|5" fullword ascii

      $op0 = { 83 7c 24 08 01 75 05 e8 7d }
      $op1 = { 33 c0 40 c2 0c 00 c3 33 c9 56 41 33 f6 39 4c 24 }
      $op2 = { c7 45 9c 1c 21 00 10 ff 15 28 20 00 10 50 ff 15 }
   condition:
      uint16(0) == 0x5a4d and filesize < 30KB and
      ( 8 of them and all of ($op*) )
}

rule Win32_mimilove {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file Win32_mimilove.exe"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "cc585d962904351ce1d92195b0fc79034dc3b13144f7c7ff24cd9f768b25e9ef"
   strings:
      $s1 = "mimilove.exe" fullword wide
      $s2 = " '## v ##'   https://blog.gentilkiwi.com/mimikatz             (oe.eo)" fullword wide
      $s3 = "ERROR wmain ; OpenProcess (0x%08x)" fullword wide
      $s4 = "ERROR mimilove_lsasrv ; kull_m_memory_copy / KIWI_MSV1_0_LOGON_SESSION_TABLE_50 (0x%08x)" fullword wide
      $s5 = "ERROR mimilove_lsasrv ; LogonSessionTable is NULL" fullword wide
      $s6 = "ERROR mimilove_kerberos ; kull_m_memory_copy / KERB_HASHPASSWORD_5 (0x%08x)" fullword wide
      $s7 = "ERROR mimilove_kerberos ; kull_m_memory_copy / KIWI_KERBEROS_LOGON_SESSION_50 (0x%08x)" fullword wide
      $s8 = "ERROR mimilove_kerberos ; KerbLogonSessionList is NULL" fullword wide
      $s9 = "ERROR mimilove_kerberos ; kull_m_memory_copy / KIWI_KERBEROS_KEYS_LIST_5 (0x%08x)" fullword wide
      $s10 = "ERROR kull_m_kernel_ioctl_handle ; DeviceIoControl (0x%08x) : 0x%08x" fullword wide
      $s11 = "UndefinedLogonType" fullword wide
      $s12 = "Copyright (c) 2007 - 2021 gentilkiwi (Benjamin DELPY)" fullword wide
      $s13 = "ERROR wmain ; GetVersionEx (0x%08x)" fullword wide
      $s14 = "ERROR mimilove_lsasrv ; kull_m_memory_copy / KIWI_MSV1_0_PRIMARY_CREDENTIALS (0x%08x)" fullword wide
      $s15 = "ERROR mimilove_lsasrv ; kull_m_memory_copy / KIWI_MSV1_0_CREDENTIALS (0x%08x)" fullword wide
      $s16 = "KERBEROS Credentials (no tickets, sorry)" fullword wide
      $s17 = " * Username : %wZ" fullword wide
      $s18 = "ERROR mimilove_kerberos ; kull_m_memory_copy / ptr 1 (0x%08x)" fullword wide
      $s19 = "ERROR mimilove_kerberos ; kerberos pattern not found (0x%08x)" fullword wide
      $s20 = "ERROR mimilove_kerberos ; kerberos module info (0x%08x)" fullword wide

      $op0 = { 89 45 cc 6a 34 8d 45 cc 50 8d 45 c4 8d 8d 7c ff }
      $op1 = { 89 45 b8 c7 45 bc f7 ff ff ff 89 5d d4 89 5d f4 }
      $op2 = { 89 45 d4 c7 45 d8 f8 ff ff ff 89 7d f0 89 7d f4 }
   condition:
      uint16(0) == 0x5a4d and filesize < 70KB and
      ( 8 of them and all of ($op*) )
}

rule x64_mimispool {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file x64_mimispool.dll"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "66928c3316a12091995198710e0c537430dacefac1dbe78f12a331e1520142bd"
   strings:
      $s1 = "mimispool.dll" fullword wide
      $s2 = "Copyright (c) 2007 - 2021 gentilkiwi (Benjamin DELPY)" fullword wide
      $s3 = "mimispool (mimikatz)" fullword wide
      $s4 = "mimispool for Windows (mimikatz)" fullword wide
      $s5 = "mimispool" fullword wide
      $s6 = "gentilkiwi (Benjamin DELPY)" fullword wide
      $s7 = "Build with love for POC only" fullword wide
      $s8 = "0.3.0.0" fullword wide /* Goodware String - occured 1 times */
      $s9 = " A^A]A\\_^" fullword ascii

      $op0 = { 8b 4d 28 e8 b0 fc ff ff 89 45 34 eb 07 c7 45 34 }
      $op1 = { 48 83 ec 28 83 fa 01 75 0c 48 8d 0d b0 11 00 00 }
      $op2 = { 48 83 c4 28 c3 cc c2 00 00 cc 40 53 48 83 ec 20 }
   condition:
      uint16(0) == 0x5a4d and filesize < 30KB and
      ( all of them and all of ($op*) )
}

rule x64_mimidrv {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file x64_mimidrv.sys"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "d30f51bfd62695df96ba94cde14a7fae466b29ef45252c6ad19d57b4a87ff44e"
   strings:
      $s1 = "powershell.exe" fullword ascii
      $s2 = "$http://blog.gentilkiwi.com/mimikatz 0" fullword ascii
      $s3 = "mimikatz.exe" fullword ascii
      $s4 = "c:\\security\\mimikatz\\mimidrv\\objfre_wnet_amd64\\amd64\\mimidrv.pdb" fullword ascii
      $s5 = "mimidrv.sys" fullword wide
      $s6 = "!http://ocsp.globalsign.com/rootr103" fullword ascii
      $s7 = "\"http://crl.globalsign.com/root.crl0c" fullword ascii
      $s8 = " ! ZwSetInformationProcess 0x%08x for %u/%-14S" fullword wide
      $s9 = "MmProbeAndLockProcessPages" fullword wide
      $s10 = "PsSetCreateProcessNotifyRoutine" fullword wide
      $s11 = "PostOperation : " fullword wide
      $s12 = "KeServiceDescriptorTable : 0x%p (%u)" fullword wide
      $s13 = "Copyright (c) 2007 - 2021 gentilkiwi (Benjamin DELPY)" fullword wide
      $s14 = "Raw command (not implemented yet) : %s" fullword wide
      $s15 = "* Callback [type %u] - Handle 0x%p (@ 0x%p)" fullword wide
      $s16 = "SeRegisterLogonSessionTerminatedRoutineEx" fullword wide
      $s17 = "RtlGetSystemBootStatus" fullword wide
      $s18 = "*mimikatz driver 2.2." fullword wide
      $s19 = "\\DosDevices\\mimidrv" fullword wide
      $s20 = "ObReferenceSecurityDescriptor" fullword wide

      $op0 = { f8 b4 00 00 30 50 00 00 c0 b0 }
      $op1 = { 61 01 49 6f 44 65 6c 65 74 65 53 79 6d 62 6f 6c }
   condition:
      uint16(0) == 0x5a4d and filesize < 100KB and
      ( 8 of them and all of ($op*) )
}

rule Win32_mimidrv {
   meta:
        family = "Mimikatz"
        license = "ThreatClaw maison — forged from samples, proprietary (EULA)"
        sample_count = "9"
        mitre_attack = "T1003.001,T1003.002"
      description = "mimikatz - file Win32_mimidrv.sys"
      author = "ThreatClaw"
      reference = "https://github.com/Neo23x0/yarGen"
      date = "2026-07-15"
      hash1 = "4ff7578df7293e50c9bdd48657a6ba0c60e1f6d06a2dd334f605af34fe6f75a5"
   strings:
      $s1 = "powershell.exe" fullword ascii
      $s2 = "$http://blog.gentilkiwi.com/mimikatz 0" fullword ascii
      $s3 = "mimikatz.exe" fullword ascii
      $s4 = "c:\\security\\mimikatz\\mimidrv\\objfre_wnet_x86\\i386\\mimidrv.pdb" fullword ascii
      $s5 = "mimidrv.sys" fullword wide
      $s6 = "PsCreateSystemProcess" fullword wide
      $s7 = "!http://ocsp.globalsign.com/rootr103" fullword ascii
      $s8 = "\"http://crl.globalsign.com/root.crl0c" fullword ascii
      $s9 = " ! ZwSetInformationProcess 0x%08x for %u/%-14S" fullword wide
      $s10 = "PsSetCreateProcessNotifyRoutine" fullword wide
      $s11 = "PsGetThreadSessionId" fullword wide
      $s12 = "NtSetInformationProcess" fullword wide
      $s13 = "PostOperation : " fullword wide
      $s14 = "KeServiceDescriptorTable : 0x%p (%u)" fullword wide
      $s15 = "Copyright (c) 2007 - 2021 gentilkiwi (Benjamin DELPY)" fullword wide
      $s16 = "Raw command (not implemented yet) : %s" fullword wide
      $s17 = "* Callback [type %u] - Handle 0x%p (@ 0x%p)" fullword wide
      $s18 = "*mimikatz driver 2.2." fullword wide
      $s19 = "\\DosDevices\\mimidrv" fullword wide
      $s20 = "CREATE_NAMED_PIPE" fullword wide

      $op0 = { a1 88 64 01 00 b9 4e e6 40 bb 85 c0 74 04 3b c1 }
      $op1 = { 3c 84 00 00 18 40 00 00 8c 80 }
      $op2 = { 96 84 00 00 7e 84 00 00 62 84 00 00 4a 84 00 00 }
   condition:
      uint16(0) == 0x5a4d and filesize < 90KB and
      ( 8 of them and all of ($op*) )
}

