# Detection Rules Samples — Sigma, YARA, Falco, OPA, Semgrep, osquery

Free samples of the detection content maintained by [ThreatClaw](https://threatclaw.io).
Real rules, not snippets: every one is executed against its actual engine before release,
mapped to MITRE ATT&CK, and shipped with the investigation playbook an analyst follows
when it fires.

**Sigma rules arrive pre-converted for Splunk, Microsoft Sentinel, Elastic, IBM QRadar,
CrowdStrike Falcon LogScale and Panther.** No conversion step on your side.

---

## One rule, six query languages

This is what "pre-converted" means in practice. The same detection, ready to paste into
whichever engine you run.

**Source** — [`sigma/lolbin-nmcap-capture.yml`](sigma/lolbin-nmcap-capture.yml)

```yaml
title: Network Monitor nmcap Traffic Capture
id: fd7f2163-a0e6-4c6c-acb2-ffef78d8ccac
description: Detects Microsoft Network Monitor's nmcap.exe launched to capture
  network traffic. A rare binary on endpoints; attackers use it for on-host packet
  capture and credential sniffing.
author: ThreatClaw
tags:
  - attack.credential_access
  - attack.discovery
  - attack.t1040
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: /nmcap.exe
    CommandLine|contains: /capture
  condition: selection
falsepositives:
  - Legitimate network troubleshooting by IT staff; rare enough to review.
level: medium
```

**Splunk (SPL)**
```
Image="*/nmcap.exe" CommandLine="*/capture*"
```

**Microsoft Sentinel / Defender (KQL)**
```kusto
DeviceProcessEvents
| where FolderPath endswith "/nmcap.exe" and ProcessCommandLine contains "/capture"
```

**Elastic (Lucene / ECS)**
```
process.executable:*\/nmcap.exe AND process.command_line:*\/capture*
```

**IBM QRadar (AQL)**
```sql
SELECT * FROM events WHERE devicetype=12
  AND (LOWER("Process Path") LIKE '%/nmcap.exe' OR LOWER("Process Name") LIKE '%/nmcap.exe')
  AND LOWER(Command) LIKE '%/capture%'
```

**CrowdStrike Falcon LogScale / NG-SIEM**
```
event_platform=/^Win$/i event_simpleName=/^ProcessRollup2$/i or event_simpleName=/^SyntheticProcessRollup2$/i
ImageFileName=/\/nmcap\.exe$/i CommandLine=/\/capture/i
```

**Panther** — see [`sigma-siem-formats/panther/`](sigma-siem-formats/panther/) for the
SDYAML detection object, with `Reports` mapped to ATT&CK tactic and technique.

---

## What is in this repository

| Directory | Engine | Files |
|---|---|---|
| [`sigma/`](sigma/) | Sigma, SIEM and log detection | 8 rules |
| [`sigma-siem-formats/`](sigma-siem-formats/) | the same rules in 6 query languages | 46 files |
| [`yara/`](yara/) | YARA, malware and file identification | 5 rules |
| [`falco-kubernetes/`](falco-kubernetes/) | Falco, container and Kubernetes runtime | 1 ruleset |
| [`opa-rego/`](opa-rego/) | OPA / Rego, policy as code and admission control | 2 policies |
| [`semgrep/`](semgrep/) | Semgrep, static code analysis | 2 rulesets |
| [`osquery/`](osquery/) | osquery, endpoint hunting | 2 queries |
| [`velociraptor/`](velociraptor/) | Velociraptor, DFIR artifacts | 2 artifacts |
| [`suricata/`](suricata/) | Suricata, network intrusion detection | 1 ruleset |
| [`waf/`](waf/) | ModSecurity / Coraza, application layer | 1 ruleset |
| [`playbooks/`](playbooks/) | investigation playbooks, one per rule | 47 |

---

## The playbooks

Every rule ships with an investigation playbook, in **CACAO 2.0** (the OASIS standard):
the `.json` imports into a SOAR, the matching `.html` opens in a browser.

They are **generated deterministically, without a language model**: no step is invented.
They are **read-only** by design, so a playbook never carries an executable command.
Remediation leads are informational and the response decision stays with a human.

Playbooks build on **MITRE ATT&CK** and **MITRE D3FEND**.

Open [`START-HERE.html`](START-HERE.html) to browse every rule with its conversions and
its playbook side by side.

---

## How these rules are built

**Executed, not linted.** Every rule runs against the real engine before release. A rule
that only parses is not a rule that works.

**Tuned for near-zero false positives.** The YARA pack was run against 4,476 clean samples
with zero false positives, and ships with a signed attestation. This matters more than
coverage counts: a rule that fires on noise gets disabled, and a disabled rule protects
nobody.

**Mapped to MITRE ATT&CK**, tactic and technique, on every rule.

**Versioned and signed.** Feeds are directories you pull, pin to a version and diff.
There is no platform to adopt and no agent to install.

---

## The full catalogue

These are samples. The maintained feeds cover twelve packs:

Sigma (6,500+ rules) · YARA (17,000+) · Suricata (62,504) · IOC (3.5M+ indicators) ·
LLM Red-Team (31,000+ adversarial prompts) · Policy-as-code (2,590+ Rego policies across
16 frameworks) · osquery (1,440+ queries) · WAF (1,200+ rules, 700+ CVE virtual patches) ·
Nuclei (1,000+ templates) · SAST (960+ rules, 1,371 secret patterns) · Velociraptor
(450+ artifacts) · Cloud-Native (435 Falco rules).

→ **[threatclaw.io/en/feeds](https://threatclaw.io/en/feeds)**

The ThreatClaw engine itself is open source under AGPL v3:
**[github.com/threatclaw/threatclaw](https://github.com/threatclaw/threatclaw)**

---

## Who maintains this

ThreatClaw is built by CYBERCONSULTING, a French security company, SIRET 934 828 849 00013.
Yvann Lievre, ISO 27001 Lead Auditor, listed by the French government cybercrime programme
Cybermalveillance.gouv.fr.

Found a rule that would misfire in your environment? Open an issue. That feedback is worth
more to us than a download.

Contact: contact@threatclaw.net
