# PLAN.md - soc-home-lab

Status: approved by the owner on 2026-11-11; owner amendments A1-A12 accepted on 2026-11-11 and
A13-A25 on 2026-11-12 (they replace the A13-A19 of 2026-11-11, see the changelog).
Phases 1 and 2 done (Phase 2 on 2026-12-26; its ten 2b-2 deviations accepted by the owner the same day).
Phase 3 done on 2026-12-27; its owner decisions P3-1 to P3-6 are marked in the text below. Its eight
content deviations were accepted by the owner on 2026-12-26, the one of the Splunk smoke run with the
owner's lab report. Phases 4 and 5 done on 2026-12-27, and Phase 6 with the release v1.0.0; all their
deviations are accepted by the owner (changelog, 2026-12-27).

A detection-as-code repository for SOC L1 hiring managers. For each technique: one attack (an
Atomic Red Team test, or one documented Kali procedure) -> one Sigma rule (sometimes two) ->
committed Splunk SPL and Elastic Lucene conversions produced with pySigma, plus a hand-written
Wazuh rule -> the same attack run against Wazuh, Splunk and Elastic, one SIEM at a time -> one
SOC-style incident write-up with real, sanitized evidence. The product is the parity matrix and
the honest list of gaps, including the cases where a SIEM did not detect something.

Claude Code cannot reach the lab. Every lab action is done by the owner from runbooks in this
repository; the owner brings back exports and screenshots into `inbox/`, and the sanitizer turns
them into committed evidence.

## Contents

- 0. Decisions (D1-D27)
- 1. Repository layout
- 2. Threat model: publishing lab evidence safely
- 3. Lab design summary
- 4. Phases 1-6
- 5. Owner lab time
- 6. Risks and open questions
- 7. Changelog

---

## 0. Decisions

All decisions D1-D27 were **approved** by the owner on 2026-11-11. Package versions were read
from the PyPI JSON API on 2026-11-11. The owner's amendments A1-A12 (after an advisor review of
the plan, accepted on 2026-11-11) and A13-A25 (after the owner's pre-lab inspection of the VMs,
accepted on 2026-11-12) are written into the decisions below, each marked with its amendment
number.

### D1. Repository shape: content repo with a small typed Python tool

Decision: detection content lives in plain directories (`rules/`, `pipelines/`, `conversions/`,
`wazuh/`, `mapping/`, `navigator/`, `evidence/`, `docs/`). The tooling is one internal package,
`src/soclab/`, with a CLI `python -m soclab {check,convert,sanitize,navigator,report}`. It is not
published to PyPI; `pyproject.toml` exists for the pins, the editable install and tool config.
Reason: the checks need real code (drift, cross-references, sanitizer), and the gate needs
coverage over something testable. One package keeps imports and coverage simple.
Rejected: loose scripts in `scripts/` (hard to type-check and test as a unit); a published
package (nobody else needs it; release work with no value for the goal).

### D2. Python versions and CI matrix

Decision: `requires-python = ">=3.11"`; local venv 3.13. CI matrix: `ubuntu-24.04` and
`windows-2025`, Python 3.11, 3.12, 3.13, 3.14 (8 gate jobs), `fail-fast: false`, plus one
`secrets` job (D23). Actions: `actions/checkout@v5`, `actions/setup-python@v6`.
Reason: the drift test must produce byte-identical conversions on every OS and Python the
project claims, and the owner works on Windows while CI and WSL are Linux, so both OSes are
needed (line endings, path separators, encodings are exactly where earlier projects broke).
pySigma 1.5.1 declares 3.10-3.14, and `jq` and PyYAML ship win_amd64 and manylinux wheels for
3.11-3.14 (checked), so the whole range installs from wheels. Named runner images instead of
`-latest` make an image change an explicit commit.
Rejected: 3.10 (end of life in October 2026, and the pySigma 2.x line already requires 3.11, so
keeping it would block the D3 upgrade); 3.15 (not declared by pySigma 1.5.1; add it when the
pinned toolchain declares it); Linux only (hides Windows path and line-ending bugs the owner
would hit first); macOS (no user of this repository runs it, adds cost).

### D3. Sigma toolchain: the pySigma 1.x line, exact pins

Verified on PyPI on 2026-11-11:

| Package (PyPI name) | Latest | Requires pySigma | Pinned here |
|---|---|---|---|
| `pySigma` | 2.1.0 (2026-11-09) | - | **1.5.1** |
| `sigma-cli` | 4.0.0 (needs pySigma >=2) | 3.1.0: `>=1.3.0,<2.0.0` | **3.1.0** |
| `pySigma-backend-splunk` | 3.0.0 (needs pySigma >=2.0.1) | 2.1.0: `>=1,<2` | **2.1.0** |
| `pySigma-backend-elasticsearch` | 2.1.1 (2026-08-10) | `>=1.4.0,<2.0.0` | **2.1.1** |
| `pySigma-pipeline-sysmon` | 3.0.0 (needs pySigma >=2.0.1) | 2.0.0: `>=1.0.0,<2.0.0` | **2.0.0** |
| `pySigma-pipeline-windows` | 3.0.0 (needs pySigma >=2.0) | 2.0.1: `>=1.0,<2.0` | **2.0.1** |

Decision: pin the set in the right-hand column with `==` in `pyproject.toml`. All six packages
are LGPL (2.1 or 3.0); they are used unmodified as dependencies, never vendored.
Reason: the newest Elasticsearch backend (2.1.1) still requires pySigma <2.0.0, so the newest
sigma-cli (4.0.0) and Splunk backend (3.0.0) cannot be installed in the same environment as any
Elastic backend. The 1.x set above is the newest set where every requirement is satisfied at
once, in a single `.venv`. pySigma 1.5.1 is from 2026-09-21, so this is not an old toolchain.
Upgrade rule: when a pySigma-backend-elasticsearch release accepts pySigma 2.x, upgrade all six
together in one commit, regenerate `conversions/`, and review the conversion diff as a content
change (recorded in the CHANGELOG).
Rejected: pySigma 2.1.0 with Splunk 3.0.0 and no Elastic conversion (drops a SIEM); two venvs,
one per backend (breaks the single-venv rule and makes the drift test depend on which venv runs
it); installing an unreleased Elastic backend from GitHub (network rule: PyPI only; unreleased
code is not a stable pin).
Dev tools, exact pins (latest on PyPI today): `ruff==0.17.4`, `mypy==2.4.1`, `pytest==9.2.0`,
`pytest-cov==7.1.0`, `types-PyYAML==6.0.12.20261103`. PyYAML comes with pySigma (`>=6.0.3`) and
is used directly too, so it is also declared (`PyYAML==6.0.3`). Transitive dependencies are not
locked; the drift test (D9) catches any transitive change that alters a conversion.

### D4. Elastic target: Lucene query syntax

Decision: the Elastic conversions target **Lucene** (`LuceneBackend`, `-t lucene`) with the
`ecs_windows` pipeline plus a small lab pipeline (D6). Committed per rule: the plain query
(`conversions/elastic/<rule>.lucene`) and, if `sigma list formats lucene` in the pinned version
lists it, the Elastic Security rule export (`siem_rule_ndjson`) so the owner can import the rules
instead of retyping them. Brute-force thresholds, which Lucene cannot express, are configured as
an Elastic Security threshold rule documented in the write-up and recorded as a manual step.
(P3-4) The `siem_rule_ndjson` export is finished in code, because a processing pipeline cannot reach
these fields: `python -m soclab convert` sets `enabled: false`, the licence MIT, the index pattern
`logs-*`, and a look-back that is longer than the interval (the backend writes the same value for
both, so an event that arrives late is never searched). It leaves the `threat` block empty: the
backend fills it from ATT&CK data that it downloads from github.com, which the network rule forbids
and which would make the output depend on a cache. The ATT&CK ID stays in the rule's tags. The drift
check (D9) covers the finished file.
Reason: Lucene is the backend's primary, documented target in 2.1.1; Elastic Security custom
query rules and Kibana Discover both accept it, so the same text is both the hunt query and the
alert. It is the most mature output and the one a hiring manager can paste into Kibana.
Rejected: EQL (useful for sequences, which these rules do not need; harder to read for L1);
ES|QL (not among the formats documented for 2.1.1; would allow aggregation for brute force; if
Phase 3 finds the pinned version supports it for correlation rules, it is proposed as a
deviation, not assumed); KQL (no pySigma backend); hand-written queries (defeats the point of a
single source of truth).

### D5. Splunk target: plain SPL plus a savedsearches app

Decision: `SplunkBackend` with the `splunk_windows` pipeline plus the lab pipeline (D6); commit
the plain query (`conversions/splunk/<rule>.spl`) and one `savedsearches.conf` (`savedsearches`
format) for a `soc_home_lab` app the owner installs on the Splunk VM. Brute force uses a Sigma
correlation rule (`event_count`), which the Splunk backend supports; if the pinned version
refuses it, the refusal is recorded as `unsupported` and the threshold is written as a documented
manual SPL search.
Reason: SPL is what L1 roles use; the savedsearches app makes "the rule is installed" a fact,
not a claim. Licence caveat (risk R3): Splunk Free has no scheduled searches or alerts; with a
Free licence, "detected" in Splunk means the committed search returns the attack events in the
run window, and the write-up says so.
(A14) The Splunk VM came with Splunk Enterprise 9.3.0 and no indexed data. The owner reports that
the 9.3 line reached end of support on 2026-07-24 and that 9.3.0 is its first, unpatched release,
so the owner removes it and installs the current Splunk Enterprise release (runbook 07: removal
with a check that nothing is left, download in a NAT window from the owner's splunk.com account,
checksum against the value Splunk publishes, a dedicated non-root user, systemd boot-start, the
admin account created at first start through `user-seed.conf`, never written here). The licence
(R3) is resolved: Splunk runs with the Free licence for the whole project, switched at once after
the install, with instrumentation off. Every Splunk outcome therefore uses the Free definition of
`detected`: the committed search, run ad hoc or as a saved search, returns the attack events for
the run window. `versions.md` records the licence type once; `run.yaml` has no licence field. If
the owner decides to stay on 9.3.0, he says so; runbook 07 then documents the existing install
and the README Limitations state that the version is past end of support.
(A15) Splunk Free has no authentication, so the Splunk VM's firewall is the access control
(threat model T13, D10, runbook 07).
Rejected: CIM data-model queries (need the CIM add-on and accelerated data models; more moving
parts on an 8 GB VM).

### D6. Lab pipelines and field verification

Decision: `pipelines/splunk-lab.yml` and `pipelines/elastic-lab.yml` (pySigma processing
pipeline YAML) add the lab's index or index pattern and fix any field or `source` name that the
stock pipelines get wrong for this lab's ingestion (Splunk UF with `renderXml`, Elastic Agent's
Windows integration instead of Winlogbeat). Each fix is justified by a sanitized field-check
sample in `evidence/_fieldcheck/<siem>/` exported by the owner in Phase 2, and a test checks that
every field a converted query uses exists in that SIEM's field-check sample.
Reason: the stock `ecs_windows` pipeline targets Winlogbeat and `splunk_windows` targets classic
WinEventLog sources; the lab uses other shippers, so field names must be proven against real data
before a "not detected" can be trusted as a detection gap rather than a mapping bug.
Rejected: trusting stock pipelines (false negatives would look like SIEM gaps); hand-editing
converted queries (breaks the drift test and the single source of truth).

### D7. Techniques (7)

| # | Technique | Tactic(s) | Launched from | Procedure | Offline in the lab |
|---|---|---|---|---|---|
| 1 | T1110.001 Brute Force: Password Guessing | Credential Access | **Kali, over SMB** | Manual (netexec), not Atomic | Yes |
| 2 | T1059.001 PowerShell (encoded command) | Execution | Victim | Atomic T1059.001 | Yes, for the chosen test |
| 3 | T1136.001 Create Account: Local Account | Persistence | Victim | Atomic T1136.001 | Yes |
| 4 | T1547.001 Registry Run Keys / Startup Folder | Persistence, Privilege Escalation | Victim | Atomic T1547.001 | Yes |
| 5 | T1053.005 Scheduled Task | Execution, Persistence, Privilege Escalation | Victim | Atomic T1053.005 | Yes |
| 6 | T1003.001 OS Credential Dumping: LSASS Memory | Credential Access | Victim | Atomic T1003.001 | Yes, for the comsvcs.dll test |
| 7 | T1685.005 Disable or Modify Tools: Clear Windows Event Logs (T1070.001 before, P3-1) | Defense Impairment | Victim | Atomic T1685.005 | Yes |

Why each (interview angle):
1. T1110.001: the most common L1 alert ("many failed logons"). Teaches event 4625, logon types
   (3 = network), status and sub-status codes, source IP pivots, and thresholds. It is the only
   multi-event (correlation) detection, so it tests what each SIEM can express. Atomic Red Team's
   T1110.001 Windows tests run on the target itself or need Active Directory, so the procedure is
   a documented Kali command (`netexec smb` with netexec's local-account authentication option
   against a lab-only local account). hydra is rejected because its SMB module speaks SMBv1,
   which Windows 10 disables. (A2) The burst rule needs at least 10 failures per source IP in
   5 minutes, and a ten-word list that contains the password produces at most 9, so
   `lab/kali/wordlist.txt` holds 20 generic words; the owner appends the lab password as the
   last line at run time (never committed); `run.yaml` records the number of failed attempts
   in each run.
2. T1059.001: "what does `-EncodedCommand` mean and how do you decode it" is a standard question.
   Sysmon event 1 and PowerShell 4104 script block logging. Chosen test: the encoded-command test
   (built-ins only). Tests that download tools (Mimikatz-based ones) are excluded.
3. T1136.001: the simplest persistence signal (4720 plus `net user /add`). It is the end-to-end
   smoke test in Phase 3 because it should be detected everywhere; if it is not, the pipeline is
   wrong, not the SIEM. (A7) The run uses the Atomic test's default user name and password
   (public values in the atomics repository), not an invented account; Phase 3 adds that user
   name to the lab allowlist, taken from the `-ShowDetailsBrief` output, and the write-up states
   that the password visible in the command line is the public Atomic default.
4. T1547.001: registry persistence via Sysmon event 13; tests that registry events are mapped
   correctly in each SIEM (they often are not). Chosen test: the `reg add ...\Run` test
   (built-ins only).
5. T1053.005: scheduled tasks appear in almost every malware triage. Security 4698 (needs
   "Audit Other Object Access Events") plus `schtasks /create` in process creation. Chosen test:
   a local `schtasks` test (built-ins only).
6. T1003.001: credential dumping is the classic "escalate immediately" L1 alert. Sysmon event 10
   (process access to lsass.exe) plus `rundll32 comsvcs.dll MiniDump`. Chosen test: the
   comsvcs.dll test (built-ins only); ProcDump-based tests are excluded (download). Also run once
   with Defender on, to record prevention (D16).
7. T1685.005 (P3-1: it was T1070.001 in older ATT&CK versions; the pinned atomics commit and
   attack.mitre.org have the new ID; same technique): the required log-tampering technique. Security 1102 and System 104 plus
   `wevtutil cl`. Interesting for the write-up because the events shipped before the clear are
   still in the SIEM: "what does the SIEM still know after the attacker wiped the host".
   Chosen test: the `wevtutil cl` test (built-ins only). (A6) That test clears only the log
   named in its input argument, so one run invokes it twice through `-InputArgs`: once for
   Security (1102) and once for System (104), so both rules can match. The exact argument name
   comes from the test's YAML file at the pinned commit, never from memory: it is `log_name`.

Test names above are descriptions. The exact test numbers, names and `auto_generated_guid`s are
taken in Phase 3 from the owner's `Invoke-AtomicTest <T> -ShowDetailsBrief` output on the pinned
atomics commit (D17); they are never typed from memory.
Rejected: T1046 network service discovery (host telemetry for inbound scans is weak; needs a
network sensor, out of scope; listed as a stretch idea); T1105 ingress tool transfer with
certutil (the Atomic test downloads from the internet; would need an extra web server on Kali);
T1021 lateral movement (needs a second Windows host); T1566 phishing (no mail infrastructure);
T1486 (destructive); T1562.001 disable Defender (overlaps the Defender handling and muddies the
evidence of other runs).

### D8. Mapping file: the single source of truth

Decision: `mapping/mapping.yaml`, loaded into frozen dataclasses and validated by
`python -m soclab check`. Shape:

```yaml
schema: 1
attack: {domain: enterprise-attack, version: "<confirmed by the owner in Phase 6>"}
atomics: {commit: "<40-hex commit of the owner's atomics checkout>"}
techniques:
  - key: t1110-001-smb-password-guessing
    technique: T1110.001
    name: "Brute Force: Password Guessing"
    tactics: [credential-access]
    procedure:
      kind: manual              # atomic | manual
      runs_on: kali             # victim | kali
      runbook: docs/lab/procedures/t1110-001-smb-password-guessing.md
      atomic: null              # for kind=atomic: {test_number, test_name, guid}
    sigma: [rules/sigma/t1110_001_failed_network_logon.yml,
            rules/sigma/t1110_001_failed_network_logon_burst.yml]
    wazuh: [100110, 100111]
    runs:
      wazuh:   {outcome: not-run, evidence: null, run_id: null, builtin_alerts: []}
      splunk:  {outcome: not-run, evidence: null, run_id: null, builtin_alerts: []}
      elastic: {outcome: not-run, evidence: null, run_id: null, builtin_alerts: []}
    writeup: docs/incidents/t1110-001-smb-password-guessing.md
```

(P3-5) `writeup` is `null` as long as all three outcomes are `not-run`, and a path to an existing file
as soon as one of them is anything else. The write-ups are written in Phases 4 and 5 from real
evidence; an empty stub in Phase 3 would look like one.

Reason: one file links rule -> ATT&CK -> procedure -> evidence -> write-up, and everything else
(Navigator layer, README parity matrix, write-up detection tables) is generated from or checked
against it, so the claims cannot drift apart.
Rejected: per-rule metadata only in Sigma tags (cannot hold evidence and outcomes; Wazuh rules
are not Sigma); a database or JSON (YAML is reviewable in a diff and already a dependency).

### D9. Outcome vocabulary and conversion drift

Decision: outcome per technique and SIEM, for **this project's rule** (built-in vendor alerts are
recorded separately in `builtin_alerts`, informational only):
- `detected`: the committed rule fired (alert) or, where the SIEM licence has no alerting, the
  committed query returned the attack events for the run window;
- `partial`: telemetry arrived but the rule matched only part of the activity, or matched only
  after a documented manual threshold step;
- `not-detected`: the rule did not match; the write-up says whether telemetry was missing or the
  logic was wrong;
- `prevented`: Defender stopped the technique before its telemetry existed (only for the extra
  Defender-on run in D16);
- `unsupported`: the rule could not be expressed for that SIEM (backend refusal, recorded);
- `not-run`: no run yet, with a reason.
Conversion drift: `python -m soclab convert` converts every rule for both targets in memory,
writes `conversions/` and `conversions/manifest.yaml` (installed versions of pySigma and both
backends, pipelines used, per rule and target `converted` or `unsupported: <message>`). The check
regenerates in memory and compares bytes; it also fails if the manifest's versions differ from
the installed ones, so a version bump forces a regeneration commit. Files are sorted and written
with LF.
Rejected: a free-text "result" (not checkable); counting vendor built-in alerts as our detection
(hides gaps in our own content).

### D10. Lab network: custom host-only VMnet, static addresses, NAT only for updates

Decision: a custom VMware network `VMnet10`, host-only, VMware DHCP off, subnet
`10.10.56.0/24`, host virtual adapter on at `10.10.56.1`. Every lab VM gets two NICs (A21): one
on VMnet10 with a static address and no gateway (always connected); one on VMware NAT with DHCP
(192.168.35.0/24), **disconnected** except during an update window. As built in sitting 1
(2026-11-14; accepted by the owner, see the changelog): the existing first adapter of each VM stays
on NAT and the added second adapter is the VMnet10 one, the reverse of A21's numbering. On the
Ubuntu VMs the NAT interface is `optional: true` in netplan, so a disconnected NAT NIC does not
delay boot (VERIFY in runbook 01). (S1-2) The Wazuh OVA is Amazon Linux 2023 with
systemd-networkd; its static address is set in sitting 1 with the recipe in runbook 01.
Addresses: victim `10.10.56.10`, Wazuh `10.10.56.20`, Splunk `10.10.56.30`,
Elastic `10.10.56.40`, Kali `10.10.56.50`. Host names (A18, S1-3): `win10-victim`,
`wazuh-server`, `splunk-server`, `elastic-siem` and `kali` (the owner renamed Kali in sitting 1).
Agents always point at the SIEM's VMnet10 address.
(S1-1) VMware host-only adapters get no Windows network profile (`Get-NetConnectionProfile` on
the host lists only the Wi-Fi adapter), so the adapter cannot be set to Public; the control is
that lab VMs cannot open connections to the host. It is verified from the victim: TCP connects to
`10.10.56.1` on 445 and 135 fail and a ping times out (runbook 01). Only if one of those checks
succeeds is a host rule added that blocks inbound from `10.10.56.0/24` (runbook 01 has it). The
owner uses the host browser for SIEM UIs and `scp` from the host to fetch exports from the SIEM
VMs (never from the victim, A5; A23 gives the transfer route into and out of the victim).
(A15) Splunk VM firewall: `ufw` with default deny incoming; 9997/tcp from 10.10.56.10 only;
8000/tcp and 8089/tcp from 10.10.56.1 only; 22/tcp from 10.10.56.1 and 10.10.56.10 (A23
transfers). `ufw` is effective there because Splunk does not run in Docker.
(A1) The victim also classifies VMnet10 (no gateway) as an unidentified network on the Public
profile, where inbound SMB is blocked, so netexec would get no connection and no 4625 would ever
exist. The victim baseline adds exactly one inbound firewall rule, on the victim only: TCP 445,
remote address `10.10.56.50` only, Public profile. Verification is a TCP connect check from Kali
to `10.10.56.10:445` (runbooks 01 and 03).
(A9, amended by A14 and A18) The Splunk VM already exists from an earlier course, with Ubuntu
Server 24.04.5 and the hostname `splunk-server`, which the owner keeps; the Elastic VM keeps
`elastic-siem` (A18; the IP addresses are unchanged). The VMware display names must contain no
earlier course name: the owner confirms this in sitting 1 and puts any old display name into
`.local/denylist.txt`; such names are never written into the repository. Every search and
screenshot uses only the `soclab` index; because Splunk is reinstalled on a VM that holds no
indexed data (A14), the cleanup is a check that nothing besides this project's apps and the
`soclab` index exists (runbook 07).
(A13, A19) The Linux lab user on the Splunk and Elastic VMs is `hasker`, a lab-only account.
(S1-3, S1-4) The Wazuh VM's login user is `wazuh-user`. Kali keeps the owner's personal account
for work outside the lab; all lab work on Kali uses the separate account `kali` (same groups,
created by the owner). The personal account is never named or recorded anywhere.
(S1-6) Small configuration files in runbooks are written with `printf '%s\n' 'line' ...` or as
one-line flow-style YAML, never with typed heredocs or multi-line indented YAML: both broke when
typed at a VM console in sitting 1.
(A21) 192.168.35.0/24 is VMware's NAT, not the home LAN: it is not denylisted, the sanitizer
redacts it as a non-lab address, and NAT addresses are not recorded in `versions.md` (they change
and are not lab addresses).
(A22) The Ubuntu VMs stay on 24.04.x: runbooks 05 and 07 set `Prompt=never` in
`/etc/update-manager/release-upgrades` (VERIFY) and `do-release-upgrade` is not run; security
updates of 24.04 are still applied in NAT windows.
Reason: attack runs never have a route to the internet or the home LAN; the second NIC means
addresses never change when switching between update and attack mode, so agent configurations
stay valid. The host adapter keeps evidence transfer simple without shared folders or
drag-and-drop (which bridge more than they need to).
Rejected: switching one NIC between NAT and host-only (addresses change, agents break); LAN
Segment without host adapter (evidence transfer then needs shared folders); bridged networking
(puts the victim on the home LAN).

### D11. Memory budget

Host: ThinkPad T14s Gen 5, Core Ultra 7 155U, 32 GB RAM, 1 TB SSD, Windows 11, VMware
Workstation. One scenario = victim + one SIEM (+ Kali only for T1110.001). (A20, S1-5) The victim
keeps 6 GB, Kali keeps 6 GB (the owner also uses it outside the lab; S1-5 replaces A20's 3 GB),
and the Wazuh OVA's hardware compatibility (6.5-7.x) is not upgraded:

| VM | RAM | vCPU | Change from today |
|---|---|---|---|
| Windows 10 victim | 6 GB (set exactly) | 2-4 | from 6.1 GB, 4 vCPU; 6144 MB and 4 vCPU reported in sitting 1 |
| One SIEM VM (Wazuh OVA, Splunk or Elastic) | 8 GB | 4 | none |
| Kali | 6 GB (S1-5) | not reported | down from 8 GB; powered on only for the T1110.001 runs |
| **Scenario total** | **14 GB; 20 GB for T1110.001** | | about 18 GB left for the host, about 12 GB during the T1110.001 runs |

(S1-5) The T1110.001 scenario is victim 6 + SIEM 8 + Kali 6 = 20 GB of 32 GB, 4 GB over the
16 GB budget of the first draft; it applies only while Kali is powered on. Lower Kali to 4 GB
(18 GB in total) if the host becomes slow.

Elastic VM inside 8 GB: Elasticsearch container `mem_limit: 4g` with heap `-Xms2g -Xmx2g` (half
the container, the documented rule), Kibana `mem_limit: 2g`, about 2 GB for Ubuntu and Docker.
Reason: leaves headroom so the host stays responsive while screenshots are taken. Rejected: two
SIEMs at once (does not fit; also mixes agent traffic).

### D12. Snapshot discipline

Decision, victim: `S00-clean-os` (renamed host, lab accounts, updates done) -> `S10-telemetry`
(audit policy, PowerShell logging, Sysmon, all three agents installed with services set to
Manual and stopped) -> `S20-atomic-ready` (Invoke-AtomicRedTeam, pinned atomics, prerequisites
fetched, Defender lab mode, NAT NIC disconnected). **Every run starts by reverting the victim to
`S20-atomic-ready`.** SIEM VMs: `SIEM-ready` after ingestion works and the project's rules are
installed; revert after evidence is exported, never before. Kali: `K10-ready`.
(A13) Snapshots named `before-soc-home-lab` (Kali, the victim, the Wazuh VM, the Splunk VM),
`splunk-free-ready` (the Splunk VM) and `base-os-installed` (the Elastic VM) pre-date this
project: they are recorded in `versions.md` as pre-project baselines, are not D12 snapshots, and
no runbook reverts to them.
Rules: export before revert; never take a snapshot of the victim after an attack; snapshot
names and dates go in `docs/lab/versions.md`. Snapshots are taken with the VM powered off, so a
revert boots the VM and VMware Tools sets the clock at boot (D26). Between owner sittings,
temporary working snapshots named `tmp-...` may be taken; they are not part of this scheme and
are deleted once the D12 snapshot that replaces them exists. (Phase 2a deviation 6, accepted.)
Reason: each run must start from the same state, and the only agent running is the one for the
SIEM under test, so no agent buffers events from an earlier run and ships them to the next SIEM.
Rejected: one long-lived victim (state leaks between techniques; persistence techniques would
pollute later runs); all agents running at once (cross-talk, more RAM).

### D13. Sysmon configuration

Decision: Sysinternals Sysmon (current release, downloaded by the owner, Sysinternals licence,
never vendored) with Olaf Hartong's **sysmon-modular** default `sysmonconfig.xml` at a pinned
commit. The repository commits only `lab/sysmon/README.md`: URL, commit, sha256 of the config
file, the licence as read by the owner at that commit (expected MIT; if it is anything else the
README still only links and attributes), and the event IDs this project relies on (1, 3, 10, 11,
13). If T1003.001 needs a ProcessAccess include that the default lacks, the owner's own small
override file is committed under the repository's licence and documented.
Reason: a known, attributed baseline is more credible than a home-made one, and sysmon-modular's
default logs ProcessAccess to lsass.exe, which T1003.001 needs. Not vendoring avoids any licence
question entirely.
Rejected: SwiftOnSecurity sysmon-config (ProcessAccess is effectively off by default, so the
LSASS detection would fail for configuration reasons, not SIEM reasons); no config (default
Sysmon logs too little); writing a config from scratch (time, less credible).

### D14. Elastic: single node in Docker inside the new Ubuntu VM

Decision: Ubuntu Server 24.04 VM, 8 GB, 4 vCPU, about 80 GB disk, all of it allocated to the root
LV (A17). The VM already exists as a VMware full clone of the Splunk VM with Splunk fully removed
(hostname `elastic-siem`, kept by A18; new machine-id, SSH host keys and MAC), so runbook 05
step 1 verifies the clone instead of creating a VM: machine-id, SSH host key fingerprints and NIC
MAC differ from the Splunk VM, no old hostname in `/etc/hosts`, nothing under `/opt`, root LV
size. Swap (A17): the 4 GB swap stays, `vm.swappiness=1` is set persistently in `/etc/sysctl.d`
(VERIFY against Elastic's "disable swapping" guidance), `bootstrap.memory_lock=true` stays with
the A12 ulimits, and the heap stays 2 GB. The VM's VMnet10 NIC and static 10.10.56.40 are
configured in runbook 05 (A24). Docker Engine from Docker's apt
repository (inside the VM; Docker Desktop on the host is not used). `lab/elastic/` holds a
template following Elastic's documented compose pattern:
- a one-shot `setup` container creates a CA and node certificates with `elasticsearch-certutil`
  and sets the `kibana_system` password;
- Elasticsearch: `discovery.type=single-node`, `xpack.security.enabled=true`, HTTP and
  transport TLS on, `xpack.license.self_generated.type=basic`, heap 2 GB, `mem_limit: 4g`,
  `bootstrap.memory_lock=true` with `ulimits.memlock` soft and hard set to -1 (A12: memory
  locking fails without it; the compose template test checks both);
- Kibana: TLS on with a certificate from the same CA, `xpack.encryptedSavedObjects.encryptionKey`
  set (the detection engine needs it), `mem_limit: 2g`;
- every published port is `${LAB_IP}:<port>:<port>` (9200, 5601), never `0.0.0.0`; Docker's
  published ports bypass UFW, so the bind address is the control that matters;
- images `docker.elastic.co/...:${STACK_VERSION}`, never `latest`; the owner records the image
  digests in `versions.md`;
- `.env` (passwords, encryption key, `STACK_VERSION`, `LAB_IP`) lives only on the VM, mode 600,
  and is git-ignored here; the committed `.env.example` holds `CHANGE_ME` placeholders;
- `vm.max_map_count=262144` on the VM.
Elastic Agent on the victim runs **standalone** (no Fleet Server) with the Windows and System
integrations, writing to Elasticsearch with an API key limited to the data-stream privileges the
standalone-agent documentation lists, and trusting the lab CA. Kibana integration assets and
prebuilt rules come from Elastic's package registry, so they are installed during the NAT
window, before the VM is isolated.
`STACK_VERSION`: the newest 9.x GA when the owner builds the VM, same version for Agent.
Reason: matches the brief (security and TLS on, local `.env`, lab-only ports, heap for 8 GB) with
the fewest components. Standalone Agent avoids running Fleet Server in an 8 GB VM.
Rejected: Fleet-managed Agent (extra Fleet Server, more RAM, more setup); security off ("it's a
lab" is exactly the habit a hiring manager should not see); Winlogbeat (legacy; Elastic Agent is
what employers run).

### D15. Agents on the victim

Decision: Wazuh agent 4.14.7 (equal to the manager), Splunk Universal Forwarder, Elastic Agent
(same as the stack). (A16) The Universal Forwarder version is chosen from Splunk's documentation
so that its system requirements list Windows 10 and the version is supported with the installed
indexer version (forwarder-to-indexer compatibility); both are `VERIFY:` steps in runbook 06, and
the chosen version and the reason go in `versions.md`. All three installed in `S10-telemetry` with
services set to Manual; the run checklist starts exactly one. Collected channels for every agent
(five): Security, System, `Microsoft-Windows-Sysmon/Operational`,
`Microsoft-Windows-PowerShell/Operational` and (A4) `Microsoft-Windows-Windows Defender/Operational`,
so the Defender-on run's 1116/1117 events reach the SIEM like every other event. Splunk: index `soclab`, `renderXml = true`, Splunk
Add-on for Microsoft Windows and Splunk Add-on for Sysmon on the Splunk VM (from Splunkbase, by
the owner). Wazuh: `<localfile>` entries for the Sysmon and PowerShell channels; on the manager,
`<logall_json>yes</logall_json>` during runs so `archives.json` shows events that arrived but
did not alert (needed to tell "no telemetry" from "rule missed"). Wazuh agent enrollment password
and `client.keys` never leave the VMs.
Reason: same telemetry for all three SIEMs makes parity a fair comparison.
Rejected: different log sources per SIEM (the comparison would measure collection, not
detection).

### D16. Defender handling (inside the victim VM only)

Decision: in `S20-atomic-ready`, in this order (A24): Tamper Protection off (GUI, the only way), a
Defender path exclusion for `C:\AtomicRedTeam`, then the NAT window with the downloads of D17, then
NAT disconnected, then real-time protection off via `Set-MpPreference` in
`lab/victim/defender-lab-mode.ps1` (the script refuses to run while a default route exists). The
exclusion comes before the download because Defender quarantines parts of the atomics folder if it
is downloaded first. A revert restores this state except real-time protection, which Windows turns on
again at every boot: the lab-mode script is run again at the start of every run (Phase 2b-2 deviation
1, accepted by the owner on 2026-12-26). The host's Defender is never touched. Extra run for T1003.001: once from a snapshot with real-time
protection on, recording Defender's own events (Microsoft-Windows-Windows Defender/Operational
1116/1117) as `prevented`, because "the EDR stopped it" is a real L1 outcome. Those events reach
the SIEM through the agents' fifth channel (A4, D15), so they are exported like any other event.
Reason: the goal is to test SIEM detection, which needs the technique to execute; the Defender-on
run keeps the story honest.
Rejected: Defender fully on for all runs (most credential and persistence tests are blocked, so
SIEM detection is never exercised); uninstalling or permanently disabling Defender by policy
(more invasive than needed).

### D17. Atomic Red Team

Decision: during the victim's NAT window: install `invoke-atomicredteam` and `powershell-yaml`
from the PowerShell Gallery, download the atomics folder at a specific commit of
`redcanaryco/atomic-red-team` (recorded in the mapping, D8), then disconnect NAT and take
`S20-atomic-ready`. (P3-3) `-GetPrereqs` is not used: none of the chosen tests has a dependency. Runs use `-TestGuids <guid>` (never test
numbers, which shift), `-ExecutionLogPath` into a run folder, then `-Cleanup`. All seven
procedures run offline. Only the owner runs these, only inside the victim.
Reason: pinning the atomics commit and selecting by GUID make the run reproducible; the execution
log gives an exact UTC start time for the timeline. (A5) The execution log never leaves the
victim: the owner reads its UTC times on the victim's screen (runbook 11 gives the command that
displays it) and cross-checks them against the SIEM event timestamps.
Rejected: the `install-atomicredteam.ps1` one-liner straight from the internet (unpinned); running
from the host (machine rule).

### D18. Evidence format and the sanitizer

Decision:
- `inbox/<technique-key>/<siem>/` (git-ignored): raw exports and screenshots from the owner, plus
  `run.yaml` from `lab/run.yaml.example` (run ID `R-<technique>-<siem>-<YYYYMMDDTHHMMZ>`, UTC
  start and end, Atomic GUID, agent, outcome as observed, failed attempts for T1110.001 (A2),
  notes). The schema is `src/soclab/runs.py` (Phase 2a deviation 3, accepted; A14: no licence
  field, the Splunk licence is Free throughout and recorded once in `versions.md`):
  procedure kind `atomic`, `manual` or `fieldcheck`; the field check uses technique key `_fieldcheck` and run
  ID `R-FIELDCHECK-<siem>-<YYYYMMDDTHHMMZ>`; the run ID ends with the minute of the start time;
  `time_source` is `atomic-execution-log` (required for Atomic runs), `kali-clock` or
  `victim-clock`; the checklist items `nat_disconnected`, `only_this_agent_running`,
  `ui_timezone_utc` and `time_synced` must be true, and `defender_lab_mode` is false only for the
  Defender-on run (the only run that may be `prevented`).
- (A5, reworded by A23) No file leaves the victim directly: no shared folders, no drag-and-drop,
  no SMB share, and the victim never runs a server (no SSH server). It acts only as an SSH
  client (the Windows built-in OpenSSH client; runbook 03 checks that it is present). Victim
  telemetry reaches the host only through SIEM exports. Files that must cross in either
  direction travel through the SIEM VM that is powered on, in a per-transfer folder `~/xfer/` of
  its lab user, and nothing is left in `~/xfer/` afterwards (the runbook removes it): host ->
  victim is host `scp` to the SIEM VM, then victim `scp` from the SIEM VM; victim -> host is
  victim `scp` to the SIEM VM, then host `scp` from it. This carries the victim scripts, the
  agent configurations, the lab CA and (Phase 3) `showdetails.txt`. The owner writes `run.yaml`
  on the host; its UTC start and end come from the Atomic execution log read on the victim's
  screen, cross-checked against the SIEM event timestamps.
- `python -m soclab sanitize` writes `evidence/<technique-key>/<siem>/`: `events.jsonl` (raw
  telemetry), `alerts.jsonl` (rule hits), `run.yaml`, and screenshots `NN-<slug>.png`.
- Policy in `sanitize/policy.yaml` (committed, reviewed): per-SIEM fields to drop (agent IDs,
  host IDs, MAC addresses, cluster UUIDs, Splunk GUIDs, enrollment data); regex redactions over
  every string value (Windows SIDs `S-1-5-21-<domain>-<rid>` keep the RID, MAC addresses, machine
  GUIDs, Sysmon `ProcessGuid` machine part, IPv4/IPv6 outside `10.10.56.0/24`, profile paths to
  `C:\Users\REDACTED_USER\`, host names not in the lab allowlist to `REDACTED_HOST`, user names
  not in the lab allowlist to `REDACTED_USER`, every term of the local denylist to
  `REDACTED_TERM`); consistent pseudonyms within a run, so correlation still reads; deterministic
  output (sorted keys, LF). Pseudonyms are numbered per run (Phase 2a deviation 2, accepted):
  `REDACTED_HOST_<n>`, `REDACTED_USER_<n>`, `REDACTED_IP_<n>` (an IPv4-mapped IPv6 address shares
  the pseudonym of its IPv4 form) and `REDACTED_M_<n>` for the Sysmon GUID machine part; profile
  paths use plain `REDACTED_USER`, machine GUIDs `REDACTED_GUID`, MACs `REDACTED_MAC`, and email
  addresses are redacted to `REDACTED_EMAIL`.
- The sanitizer refuses, never trims (Phase 2a deviation 4, accepted): an export over the limits
  below, a file type it does not handle, a `run.yaml` that fails the schema or does not match its
  folder, and any output in which its final check (the redaction patterns and the hygiene checks
  run again) still finds identifying data. Its messages give file, line, field kind and counts,
  never a value.
- (A8) Address policy: kept as-is are `127.0.0.0/8`, `::1`, `0.0.0.0`, `::` and the `-`
  placeholder (they identify nothing). IPv6 link-local `fe80::/10` is redacted, because it can
  embed a MAC address. Tests cover every one of these cases.
- Lab allowlist: hosts `win10-victim`, `wazuh-server`, `splunk-server`, `elastic-siem` and `kali`
  (A18; S1-3: `wazuh-server` and `kali` are the names the owner reported in sitting 1, replacing
  the placeholder `wazuh`); users `labadmin`, `labuser`, `hasker` (A19: the Linux lab account on
  the Splunk and Elastic VMs), `wazuh-user` and `kali` (S1-3, S1-4: the Wazuh VM's login user and
  the lab account on Kali), well-known Windows principals (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`,
  `ANONYMOUS LOGON`, `-`, `<host>$`, and, Phase 2a deviation 1, accepted: `NT AUTHORITY`,
  `NT SERVICE`, `BUILTIN`, `WORKGROUP`, `Window Manager`, `Font Driver Host`, `DWM-<n>`,
  `UMFD-<n>`); the list lives in `sanitize/policy.yaml`. (A7) The user that T1136.001 creates is the Atomic test's
  default user name, `T1136.001_CMD`, added to the allowlist in Phase 3.
- Screenshots: PNG only. The sanitizer drops every chunk except `IHDR`, `PLTE`, `IDAT`, `IEND`,
  `tRNS`, `gAMA`, `cHRM`, `sRGB`, `pHYs` (so no `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`) using the
  standard library, and the check refuses any PNG with other chunks. Redaction of pixels is the
  owner's crop plus Claude's visual review (CLAUDE.md section 7), stated as a residual risk.
- `evidence/MANIFEST.yaml`: per output file its sha256, the sha256 of the raw input it came
  from (a hash, not the content), redaction counts by type, sanitizer version.
- Limits: at most 100 events and 256 KiB per JSONL file, 400 KiB per PNG, 12 MiB for `evidence/` (8 MiB
  until Phase 5).
Reason: evidence must be real (exported by the owner, transformed only by reviewed code),
private (nothing that identifies the owner or the host), and small.
Rejected: committing raw exports (identifiers, size); hand-trimming events (unreviewable, risks
fabrication); JPEG (EXIF, lossy text in screenshots).

### D19. Hygiene checks and the local denylist

Decision: `python -m soclab check` scans tracked plus untracked-not-ignored files (`git ls-files
-co --exclude-standard`) for: email addresses; Windows profile paths (`<drive>:\Users\<name>`,
`\Users\<name>\`, `/c/Users/<name>`, `/mnt/c/Users/<name>`) unless `<name>` is `REDACTED_USER`,
`Public` or `Default`, or starts with `%` or `$` (an environment variable) (a name is one or more characters other than separators, whitespace, quotes and angle
brackets, so documentation can write the `<name>` placeholder);
secret patterns (private key blocks, cloud key IDs, tokens in every file; `password=` style
assignments with a non-placeholder value in configuration-like files and Markdown, not in Python
source, where the right-hand side is code), key files and `.env` files; bidi controls, zero-width characters, BOM and
control characters other than `\n`, `\r`, `\t`; anything tracked under `inbox/` or `.local/`.
Local denylist: `.local/denylist.txt` (one term per line: host account names, the owner's real
name, home network names and address prefixes, the public IP, anything else private). Phase 1
adds `.local/` to `.git/info/exclude`; the owner writes the file. When present, every term is
searched case-insensitively in every checked file and in the sanitizer; failure messages give
file, line and term number only.
Reason: the generic patterns cannot know private words; the denylist can, without itself ever
reaching Git. `.git/info/exclude` keeps even its name out of `.gitignore`.
Rejected: committing a denylist (publishes what it protects); relying only on the CI scanner (it
runs after the push, when it is too late).

### D20. Incident write-ups

Decision: `docs/incidents/<technique-key>.md` from `docs/incidents/TEMPLATE.md`, with these
level-2 headings in this order, checked:
`Summary`, `Timeline (UTC)`, `Detection`, `Triage`, `Indicators of compromise`,
`ATT&CK mapping`, `Containment and response`, `Detection gaps`, `Lessons learned`.
Checks: timeline rows are ISO 8601 UTC with `Z` and lie within the run windows in `run.yaml`;
the Detection section has a table with one row per SIEM (rule, query file, outcome, evidence
link) whose outcomes equal the mapping's; IOCs are defanged (`10.10.56[.]50`, `hxxp`); every
relative link resolves. Triage is written as the L1 would do it (what to check, in what order,
what would make it a true or false positive, when to escalate); Containment and response says
what would be done in production versus what was done in the lab (revert).
Reason: the write-up is what the hiring manager reads; checkable structure keeps seven of them
consistent.
Rejected: one write-up per SIEM run (21 near-duplicates; parity is the story, so one per
technique with a per-SIEM table).

### D21. The gate

Decision: `scripts/gate.py`, adapted from secret-scanner's gate (same structure, `--full`,
`--log`, `--durations`, summary, non-zero on any failure). Steps in order:
1. `ruff check .`
2. `ruff format --check .`
3. `mypy --platform linux`
4. `mypy --platform win32`
5. `sigma check rules/sigma` with issues treated as failures (the exact sigma-cli 3.1.0 flags are
   confirmed from `sigma check --help` in Phase 1; the `sigma` executable is resolved next to the
   gate's interpreter, never from PATH). (Phase 3) It runs with `rules/sigma-validation.yml`: every
   validator except `attacktag` and `d3_fendtag`, which download ATT&CK and D3FEND data as soon as a
   rule has tags. `python -m soclab check` checks the `attack.*` tags instead: a known tactic or a
   technique ID, and the same technique and tactics as the mapping entry that owns the rule
6. `python -m soclab check` (D8 cross-references, D9 drift, Wazuh structure, write-ups, Navigator
   drift, evidence, hygiene, denylist; since Phase 2a, deviation 8, accepted: runbook lint, `lab/`
   template checks including the victim script guards, the word list and `run.yaml.example`,
   and the sanitizer policy)
7. `pytest -q -rs --cov --cov-branch --cov-fail-under=85` over `src/soclab` and `scripts`
   (default excludes `slow`; `--full` includes them)
Reason: content errors and tooling errors fail separately and readably; the content check runs
once, not hidden inside the coverage step.
Rejected: content checks only as pytest tests (the failure output is a pytest traceback, not a
report a reviewer can read); an architecture checker as in secret-scanner (the tool is small and
has no layering worth enforcing; a test bans network modules in `src/soclab` instead).

### D22. PreToolUse hook

Decision: copy secret-scanner v1.0.0's `scripts/hooks/guard_gate.py` and `run_guard.sh` (the
owner's own code; provenance in the docstring) with its tests, then extend: block `docker` and
`docker compose`/`docker-compose` (and `podman`) in any form; block attack tooling by program
name (`Invoke-AtomicTest`, `Install-AtomicRedTeam`, `Invoke-AtomicRedTeam`, `nxc`, `netexec`,
`crackmapexec`, `cme`, `hydra`, `nmap`, `masscan`, `msfconsole`, `msfvenom`, `impacket-*`,
`mimikatz`, `responder`, `kerbrute`); block `taskkill /IM`, `Stop-Process -Name`, `pkill`,
`killall`; block `wsl --install/--update/--unregister/--uninstall/--set-version/
--set-default-version/--set-default/-s/--import/--manage`;
block a commit message containing an email address. Everything in the brief stays: gate piping
or redirection, `git push`, `git tag`, `git add -A` / `git add .`, `git config user.*`,
`commit -a` / `--author`, `-c user.*`, `Co-Authored-By`. The launcher fails closed (exit 2) when
no Python 3.10+ is found.
Reason: the machine rules are enforced by the tool, not only by memory; the extensions cover
this project's new risks (attack tooling, Docker on the host).
Rejected: writing a new hook from scratch (the existing one is tested against hostile input).

### D23. CI

Decision: `.github/workflows/ci.yml`, `permissions: contents: read`, `concurrency` cancel in
progress, `persist-credentials: false`.
- `gate` job: the D2 matrix, `python -m pip install -e ".[dev]"`, `python scripts/gate.py --full`,
  timeout 20 minutes.
- `secrets` job: `ubuntu-24.04`, Python 3.13, `fetch-depth: 0` (the scanner reports a shallow
  clone as incomplete, exit code 4), then
  `python -m pip install "git+https://github.com/Cosmos0560/secret-scanner@v1.0.0"`,
  `secret-scanner --version` (must print 1.0.0, which proves the install-from-tag path),
  `secret-scanner scan .` and `secret-scanner scan-git .`. Exit code 1 (findings) or 4
  (incomplete) fails the job. No baseline at first; if the entropy detector flags rule UUIDs or
  IOC hashes, the fix is a reviewed `.github/secret-baseline.yaml` entry with a reason, decided
  in that phase, never a blanket exclusion.
Reason: the scanner job doubles as a test of the owner's previous project.
Rejected: SARIF upload to code scanning (needs `security-events: write`; not required here);
pinning the scanner by commit SHA instead of the tag (the brief asks for the tag path; the
version check guards against a moved tag at least partly).

### D24. Licences

Decision: repository code and the owner's own detection content: MIT (`LICENSE`). A Sigma rule
adapted from SigmaHQ keeps the Detection Rule License 1.1: original authors kept in `author`,
the original rule linked in `references` and `related: type: derived`, and listed in
`LICENSES/DRL-1.1-NOTICE.md`; the owner places the DRL 1.1 text at `LICENSES/DRL-1.1.txt`
(Claude cannot fetch it). Third-party things that are only referenced (Sysmon, sysmon-modular,
Atomic Red Team, add-ons, Elastic and Wazuh) are attributed in `docs/lab/` and never vendored.
Reason: clear provenance per file; DRL attribution is a condition of reuse.
Rejected: DRL for everything (the owner's own code needs a normal software licence).

### D25. ATT&CK and the Navigator layer

Decision: `python -m soclab navigator` writes `navigator/soc-home-lab.layer.json` (layer format
4.5, domain `enterprise-attack`, ATT&CK version from the mapping header). Score per technique =
number of SIEMs with `detected` (0-3), colour gradient red (0) to green (3), comment with the
per-SIEM outcomes, metadata linking the write-up path. A drift check compares the committed
layer to a fresh generation. ATT&CK IDs are checked for form (`^T\d{4}(\.\d{3})?$`) and
tactics against the fixed list of Enterprise tactic short names ((P3-2) `stealth` and
`defense-impairment` replace `defense-evasion`, as in the pinned atomics index); the owner confirms the ATT&CK
version and that the layer loads in Navigator (Phase 6).
Reason: a one-glance coverage picture that cannot disagree with the mapping.
Rejected: a hand-made layer (drifts); bundling ATT&CK STIX data (large; fetching it is outside
this session's network rule).

### D26. Time

Decision: every lab VM keeps VMware Tools periodic time synchronisation with the host (there is
no NTP in the isolated network). `run.yaml` and write-ups use UTC only; the sanitizer converts
timestamps it rewrites to UTC with `Z` and never alters event timestamps otherwise.
(A10) Every UI shows UTC: Kibana advanced setting `dateFormat:tz` = `UTC`, Splunk user time zone
UTC, Wazuh dashboard time zone UTC; runbook 11 also checks that "Synchronize guest time with
host" is enabled in VMware Tools for each VM. Screenshots then match the write-up timelines.
The operating-system time zone of the Linux VMs (Wazuh, Splunk, Elastic, Kali) is UTC too, so the
Wazuh `jq` time-window filters compare correctly; on the victim it is optional (Phase 2a
deviation 5, accepted).
Reason: a timeline across victim, Kali and SIEM is only meaningful if clocks agree.

### D27. Release

Decision: v1.0.0 when all seven techniques have a write-up and every SIEM cell has an outcome
other than `not-run` (any outcome, including `not-detected`). The owner tags and pushes.
Reason: completeness of reporting, not perfect detection, is the bar.

---

## 1. Repository layout

```
soc-home-lab/
  CLAUDE.md  PLAN.md  README.md  CHANGELOG.md  SECURITY.md  LICENSE  pyproject.toml
  .gitignore  .gitattributes                  # .env*, inbox/, .local/, *.gate.log; LF for text
  .claude/settings.json                       # PreToolUse hook (D22)
  .github/workflows/ci.yml                    # gate matrix + secrets job (D23)
  scripts/gate.py
  scripts/hooks/guard_gate.py  scripts/hooks/run_guard.sh
  src/soclab/
    __main__.py  cli.py
    mapping.py      # D8 loader and cross-reference checks
    ids.py          # ATT&CK, tactic, Atomic GUID, Wazuh ID forms
    convert.py      # D9 conversion + manifest + drift
    fields.py       # D6 field proof: evidence or pipelines/unproven-fields.yaml
    references.py   # D8: no rule, procedure or write-up outside the mapping
    sigma_rules.py  # rule metadata checks beyond sigma check (author, tags, DRL notice)
    wazuh.py        # D-structural checks of Wazuh XML
    writeups.py     # D20 checks
    navigator.py    # D25
    sanitize.py  png.py  policy.py   # D18
    evidence.py     # manifest, limits, allowlist checks
    hygiene.py  denylist.py          # D19
    report.py       # README parity matrix block
  rules/sigma/<technique>_<what>.yml
  rules/sigma-validation.yml                  # D21 step 5
  pipelines/splunk-lab.yml  pipelines/elastic-lab.yml  pipelines/unproven-fields.yaml
  conversions/manifest.yaml
  conversions/splunk/<rule>.spl  conversions/splunk/savedsearches.conf
  conversions/splunk/app.conf
  conversions/elastic/<rule>.lucene  conversions/elastic/soc-home-lab-rules.ndjson
  wazuh/rules/soc_lab_rules.xml
  mapping/mapping.yaml
  navigator/soc-home-lab.layer.json
  sanitize/policy.yaml
  lab/                                        # templates the owner copies into the VMs
    elastic/docker-compose.yml  elastic/.env.example  elastic/elastic-agent.yml.example
    elastic/build_query.py                    # P3-6
    splunk/inputs.conf  splunk/outputs.conf.example  splunk/indexes.conf
    wazuh/agent-localfile.xml  wazuh/manager-logall.xml
    victim/audit-policy.ps1  victim/powershell-logging.ps1  victim/defender-lab-mode.ps1
    sysmon/README.md
    run.yaml.example
  docs/
    lab/00-overview.md ... 12-detections.md  lab/versions.md  lab/procedures/<technique-key>.md
    incidents/TEMPLATE.md  incidents/<technique>.md
    evidence-handling.md  parity.md  phase-reports.md
  LICENSES/DRL-1.1.txt  LICENSES/DRL-1.1-NOTICE.md     # only if a rule is derived
  evidence/MANIFEST.yaml  evidence/_fieldcheck/<siem>/  evidence/<technique>/<siem>/
  inbox/                                      # git-ignored, raw drop zone
  tests/
```

---

## 2. Threat model: publishing lab evidence safely

Scope: what can go wrong when lab artefacts (events, alerts, screenshots, configs, write-ups,
commit history) become public on GitHub, and what can go wrong in the lab itself.

**Assets**
- A1 Owner identity: real name beyond the chosen public one, email, host account names, Windows
  profile paths, home network names and addresses, public IP.
- A2 Machine identifiers: Windows SIDs, MachineGuid, Sysmon ProcessGuid machine part, MAC
  addresses, VMware UUIDs, agent IDs, Elastic cluster UUID, Splunk instance GUID.
- A3 Credentials: lab account passwords, `elastic` and `kibana_system` passwords, Kibana
  encryption key, Agent API key, Wazuh admin and API passwords, Wazuh enrollment password and
  `client.keys`, Splunk admin password, Splunk licence, Splunkbase or Elastic account data.
- A4 Attack products: the LSASS dump, any hash or credential material produced by a technique.
- A5 The owner's other environment: the host, the home LAN, other projects and containers.
- A6 Integrity of claims: the parity matrix and write-ups must reflect what actually happened.

**Adversaries**: anyone reading the public repository (recruiters, OSINT collectors, automated
secret scrapers that clone new public repositories within minutes); CI log readers; a careless
future edit (accidental commit of `inbox/` or `.env`).

**Trust boundaries**: VM <-> host (exports cross here, raw); `inbox/` <-> `evidence/` (the
sanitizer); local repository <-> GitHub (the push, irreversible in practice); CI logs (public).

| ID | Threat | Mitigation | Check |
|---|---|---|---|
| T1 | Owner identity in events (user names, host names, profile paths) | Neutral host names and lab accounts before `S00`; sanitizer maps anything not allowlisted; denylist | allowlist check on evidence; profile-path and denylist hygiene checks |
| T2 | Credentials committed (`.env`, configs, screenshots of login pages) | `.env` only on the VM; templates use `CHANGE_ME`; `.gitignore`; screenshots never show login or settings pages with secrets | secret and key-file hygiene checks; CI `secret-scanner scan` and `scan-git`; Claude's visual review |
| T3 | Machine identifiers in events | Policy drops ID fields and regex-redacts SIDs, GUIDs, MACs, non-lab IPs | sanitizer tests with planted identifiers; evidence check re-runs the redaction regexes on committed files and fails on any hit |
| T4 | Screenshot leakage (taskbar, tabs, bookmarks, clock, notifications, other windows; metadata chunks) | Crop to the SIEM content area; PNG only; chunk stripping; Claude lists what is visible before staging | PNG chunk check; size limit; review step in CLAUDE.md section 7 |
| T5 | Raw data committed by mistake | `inbox/` and `.local/` git-ignored; explicit-path staging only (hook) | check fails if anything under `inbox/` or `.local/` is tracked |
| T6 | Leak reaches GitHub history | Hygiene checks run in the gate before every commit; the owner runs `secret-scanner scan-git .` locally before each push; if something leaks before a push, rewrite locally; if after a push, rotate it (lab credentials are single-use and never reused anywhere) and treat it as public | CI `scan-git` is the backstop, not the defence |
| T7 | Attack products leave the victim | The LSASS dump is never exported; only the event that shows it was created; the dump is deleted by `-Cleanup` and the snapshot revert | write-up states it; evidence check refuses `.dmp` and any file over the size limit |
| T8 | Lab reaches the host, home LAN or internet during runs | VMnet10 host-only, NAT NIC disconnected, SIEM ports bound to the lab IP, lab VMs cannot open connections to the host (S1-1: checked from the victim; a host block rule only as fallback); attack tooling only in VMs (machine rule plus hook) | runbook checklist item "NAT disconnected" ticked in every `run.yaml`; compose template test |
| T9 | CI logs expose sensitive values | Checks print file, line and check name or term number, never the matched value | tests assert that failure messages do not contain the planted value |
| T10 | Fabricated or "improved" evidence | Evidence only via the sanitizer from `inbox/`; manifest links each file to the hash of its raw input; outcomes come from `run.yaml` | manifest check; outcome cross-check write-up vs mapping |
| T11 | Publishing detection gaps helps attackers | Techniques and gaps are textbook public knowledge; no novel evasion is developed | accepted |
| T12 | Victim is an unpatched Windows 10 (end of support October 2025) | It is never on a network with anything but lab VMs during runs; NAT only for downloads | runbook |
| T13 | Splunk Free has no authentication: anyone who can reach port 8000 or 8089 is an administrator, including a compromised victim during a run (A15) | `ufw` on the Splunk VM, default deny incoming; 9997/tcp from 10.10.56.10 only; 8000/tcp and 8089/tcp from 10.10.56.1 only; 22/tcp from 10.10.56.1 and 10.10.56.10 (A23 transfers); effective because Splunk does not run in Docker | runbook 07 verification: `ufw status verbose` and refused connects from the victim to 8000 and 8089 |

**Residual risks (accepted, stated in `docs/evidence-handling.md`)**: pixel content of screenshots
is checked by people, not by code; a private word the owner forgets to put in the denylist is only
caught by review; a determined reader can infer the lab's general setup (that is the point of the
project).

**Before every push (owner)**: run the gate; run `secret-scanner scan-git .` locally; look at
`git log -p origin/main..` for new evidence files; then push.

---

## 3. Lab design summary

```
                 host (Windows 11, VMware Workstation)
                 VMnet10 adapter 10.10.56.1  (Public firewall profile, browser + scp)
                                   |
   ------------------------- VMnet10 10.10.56.0/24 (host-only, no DHCP) ----------------------
     |               |                |                 |                     |
  win10-victim     wazuh            splunk-server     elastic-siem           kali
  .10  6 GB        .20  8 GB        .30  8 GB         .40  8 GB (Docker)     .50  6 GB
  Sysmon + 3       OVA 4.14.7       Splunk Ent.       ES + Kibana 9.x        netexec
  agents (one on)  1514/1515/443    9997/8000         9200/5601 on .40 only

   Other NIC of each VM: VMware NAT, disconnected except during an update window.
   One SIEM powered on at a time.
```

Scenario loop (per SIEM batch, to save SIEM boot time):
1. Power on the SIEM (revert to `SIEM-ready` if a previous batch left data you do not want).
2. For each technique: revert the victim to `S20-atomic-ready`; power on; start this SIEM's
   agent only; confirm the agent is connected; tick "NAT disconnected"; run the procedure;
   wait for ingestion; check the rule; export events and alerts from the SIEM (host browser or
   `scp` from the SIEM VM, never from the victim, A5); take screenshots; write `run.yaml` on the
   host into `inbox/<technique>/<siem>/`; power the victim off.
3. Power the SIEM off. Next SIEM.

---

## 4. Phases

Every phase ends with the 5-line report in `docs/phase-reports.md` (CLAUDE.md section 2) and is
done only after the full gate passed on Windows and in WSL on the committed code. "Owner lab
tasks" are the owner's; Claude prepares them and checks what comes back.

### Phase 1: skeleton, gate, hook, CI

Scope:
- `git init -b main`; `.gitignore` (`.venv/`, caches, `*.gate.log`, `.env*` with `!.env.example`
  under `lab/`, `inbox/`, `.local/`, `.claude/settings.local.json`, `*.dmp`), `.gitattributes`
  (`* text=auto eol=lf`, `*.png binary`); add `.local/` to `.git/info/exclude`.
- `pyproject.toml` with the D3 pins; `.venv` (3.13); editable install.
- `scripts/gate.py` (D21) and the hook (D22) with `.claude/settings.json`.
- `src/soclab/` skeleton: CLI with `check` working for hygiene, denylist, ID forms and an empty
  mapping (`techniques: []`); other subcommands present and refusing with "not implemented in
  this phase".
- Confirm `sigma check` flags and the `sigma` executable path for the gate.
- CI workflow (D23); MIT `LICENSE`; README stub stating "work in progress"; `SECURITY.md`
  (GitHub private vulnerability reporting); `CHANGELOG.md`; `docs/phase-reports.md`;
  `docs/lab/versions.md` table with empty cells.
- WSL check clone and venv.
Tests: hook (every blocked form, quoted text allowed, launcher fail-closed, the D22 additions);
gate (step list, summary, exit status, `--log`); hygiene (each pattern with positive and negative
fixtures, bidi and zero-width written as escapes, profile paths with and without
`REDACTED_USER`); denylist (absent, present, tracked file fails, message never contains the
term); ID forms; mapping loader (schema errors reported with path); socket ban fixture.
Owner lab tasks: none in the lab. Non-lab:
- [x] Write `.local/denylist.txt` (host account names, real name if not the public one, home
      Wi-Fi name, home LAN prefix, public IP, anything else private). Never share its content.
      (Done as sitting 0 of Phase 2.)
- [ ] Create the empty GitHub repository when ready, push after the phase (owner's step), and
      report whether both CI jobs are green, especially `secret-scanner --version`.
Exit criteria: full gate green on Windows and WSL; hook blocks every listed form in a live test
in this session; owner reports CI result after pushing (may be checked at the start of Phase 2).
Owner lab time: 0 h (about 15 minutes of non-lab work).
Report format:
```
Built: repository skeleton, gate (7 steps), PreToolUse hook (+D22 rules), soclab check (hygiene, denylist, IDs), CI workflow
Tests added: <n> (hook, gate, hygiene, denylist, IDs, mapping loader)
Real coverage: <full-gate number>
Known gaps: <e.g. CI not yet run on GitHub; sigma check flags as found>
Deviations from PLAN.md: <list or "none">
```

### Phase 2: lab runbooks and configuration templates

Split (owner decision, 2026-11-11): Phase 2a is everything that needs no lab evidence (the A1-A12
amendments, runbooks 00-11, `lab/` templates, the `versions.md` skeleton, tests, and the minimal
sanitizer slice tested only on synthetic fixtures). Phase 2b is the owner's lab feedback, runbook
fixes, `versions.md` values, the field-check exports sanitized into `evidence/_fieldcheck/`, and
the exit criteria below. Phase 2 is reported done only at the end of 2b.

Scope: runbooks in `docs/lab/` (every command block labelled "Runs on: host | victim | Kali |
Wazuh VM | Splunk VM | Elastic VM"). (A11) Claude cannot read vendor documentation, so every
runbook ends with a "Sources to check" list of official documentation URLs; every command whose
syntax depends on a product version is marked `VERIFY:` with what the owner should compare it
against; vendor default credentials (the Wazuh OVA's included) are never written, only "the
documented default credentials".
- `00-overview.md`: topology, IP plan, memory, the scenario loop, and the order to do things.
- `01-network.md`: create VMnet10 in the Virtual Network Editor (host-only, DHCP off,
  10.10.56.0/24, host adapter on); (A21) one NIC on VMnet10 with a static address and no gateway,
  one on NAT with DHCP, `optional: true` for the NAT interface in the Ubuntu netplan (VERIFY);
  the four VMs other than Elastic (A24: the Elastic VM's VMnet10 NIC and static 10.10.56.40 are
  configured in runbook 05, and the ping-matrix rows for .40 follow in sitting 4); static
  addresses with the recipes that worked in sitting 1 (Windows `New-NetIPAddress`, Ubuntu netplan
  in a separate one-line file, S1-2: the Wazuh OVA with systemd-networkd, Kali with `nmcli`);
  S1-1: the check that the victim cannot connect to the host, with the host block rule as a
  fallback; verification (ping matrix inside the lab; nothing reaches the internet with NAT
  disconnected; A1: TCP connect from Kali to `10.10.56.10:445`).
- `02-snapshots.md`: D12 names, when to take, when to revert, "export before revert".
- `03-victim-baseline.md`: rename to `win10-victim`, create `labadmin`, sign in as `labadmin` and
  only then remove the original account and its profile (threat model T1; Phase 2a deviation 7,
  accepted; A24), create `labuser`, Windows Update before the RAM is set to exactly 6 GB (A20,
  A24), time sync, the UTC time zone (required, A24), a check that the built-in OpenSSH client is
  present and no server is installed (A23, VERIFY), the `~/xfer/` transfer route (A23),
  `lab/victim/audit-policy.ps1` (Logon, Account Management, Other Object
  Access, Process Creation with command line, Audit Policy Change),
  `lab/victim/powershell-logging.ps1` (script block logging); (A1) the single inbound firewall
  rule TCP 445 from `10.10.56.50` on the Public profile; (A3) account lockout set explicitly with
  `net accounts /lockoutthreshold:0` so repeated brute-force runs cannot lock `labuser`, its
  output recorded in `versions.md` (the README Limitations section states this setting).
- `04-sysmon.md`: D13, with the licence check steps and the sha256 to record.
- `05-elastic-vm.md`: (A17) step 1 verifies the clone (machine-id, SSH host key fingerprints and
  NIC MAC differ from the Splunk VM, no old hostname in `/etc/hosts`, nothing under `/opt`, root
  LV size), the hostname stays `elastic-siem` (A18), VMnet10 NIC and static 10.10.56.40 with the
  ping rows for .40 (A24), `Prompt=never` (A22), `vm.swappiness=1` (A17), Docker Engine,
  `vm.max_map_count`, copy `lab/elastic/`, fill `.env`, `docker compose up -d`, check health, create the Agent API key, install
  integration assets in the NAT window, verify TLS from the host browser with the lab CA.
- `06-agents.md`: Wazuh agent 4.14.7 (enrollment, localfile entries), Splunk UF (A16: version
  chosen from Splunk's system requirements and compatibility documentation; outputs to
  `10.10.56.30:9997`, `lab/splunk/inputs.conf`), Elastic Agent standalone (`elastic-agent.yml`
  from the template, CA, API key); set all three services to Manual; how to start exactly one.
  (A23) Configuration files and the lab CA reach the victim through the `~/xfer/` route of D18.
- `07-splunk.md`: (A14) remove the old 9.3.0 install (stop, disable boot-start, remove
  `/opt/splunk` and the old unit, check that nothing is left); download the current Splunk
  Enterprise for Linux from splunk.com in a NAT window (the owner's own account), verify the
  checksum Splunk publishes, install, run Splunk as a dedicated non-root user, boot-start with
  systemd, the admin account through `user-seed.conf` at first start (never written), a check
  that the seed file is gone or holds no plaintext password, the Free licence group at once,
  instrumentation off; (A15) `ufw` rules and their verification; (A22) `Prompt=never`; then (A9,
  A18) the hostname stays `splunk-server`, check that nothing besides this project's apps and the
  `soclab` index exists; index `soclab` (the only index in searches and screenshots), receiving
  port, the two add-ons, licence record (R3: Free, recorded once in `versions.md`).
- `08-wazuh.md`: change the OVA's default passwords first, `logall_json`, where custom rules go,
  `wazuh-analysisd -t`, restart, how to read `alerts.json` and `archives.json`.
- `09-atomic.md`: D17 and D16 step by step in the A24 order (Tamper Protection off, path
  exclusion, NAT window and downloads, NAT off, real-time protection off); `S20-atomic-ready`.
- `10-kali.md`: RAM 6 GB (S1-5), host name `kali` and the lab account `kali` (S1-3, S1-4),
  netexec present, (A25) installer ISOs
  disconnected from every VM's CD/DVD drive, the 20-word list in `lab/kali/wordlist.txt` (A2:
  generic words; the owner appends the lab password as the last line at run time, never in Git;
  netexec's local-account authentication option).
- `11-run-and-export.md`: the per-run checklist (A5: nothing leaves the victim directly; UTC
  times read from the Atomic execution log on the victim's screen; A10: every UI in UTC and
  VMware Tools time sync checked); export recipes per SIEM (Splunk: search with the
  run window, Export as JSON; Elastic: Dev Tools `_search` with the Lucene query in
  `query_string` and the run window, save the response, plus the alerts index; Wazuh: `jq`
  filter on `alerts.json` and `archives.json` for the run window, `scp` to the host); screenshot
  rules (crop to content, PNG, file names `01-alert.png`, `02-query.png`, `03-event.png`; A25:
  never a screenshot of the VMware window, which shows host paths and VM names);
  `inbox/` layout; `run.yaml` fields.
- `versions.md`: (A13) tables of the lab facts the owner reported before sitting 1 (VM, role, OS,
  hostname, RAM, vCPU, disk, hardware compatibility, pre-project snapshots; no NAT addresses) and
  the table the owner fills (Windows build, Sysmon and config commit, agent versions with the
  reason for the UF version (A16), Splunk and its licence type (A14), Wazuh, Elastic
  `STACK_VERSION` and image digests, Kali, netexec, Invoke-AtomicRedTeam,
  atomics commit, VMware Workstation, A3: the victim's `net accounts` output).
Templates in `lab/` (D14, D15, D16), `lab/kali/wordlist.txt` (A2) and `lab/run.yaml.example`.
Tests: compose template: every port mapping starts with `${LAB_IP}:`; security and both TLS
settings on; `ES_JAVA_OPTS` has equal `-Xms`/`-Xmx` no larger than half of `mem_limit`; (A12)
Elasticsearch `ulimits.memlock` soft and hard are -1; images use `${STACK_VERSION}`;
`.env.example` secret keys are exactly `CHANGE_ME`. Splunk `inputs.conf` has the five channels
(A4), `renderXml = true`, `index = soclab`. Wazuh snippets are well-formed XML.
Runbook lint: every fenced block has a "Runs on:" label, every runbook is linked from
`00-overview.md`, every `lab/` file is referenced by a runbook. `run.yaml.example` loads with the
run schema.
Owner lab tasks (checklist):
- [x] Sitting 1 housekeeping (A18, A21, A25): confirm that no VMware display name contains an
      earlier course name; report the Wazuh VM's and Kali's host names and login users and the
      Wazuh VM's `/etc/os-release`; disconnect the installer ISOs from every VM's CD/DVD drive.
      (Sitting 1, 2026-11-14: names, users and `/etc/os-release` reported. 2026-12-26: display names
      confirmed; no drive is connected at power on, three drives still name an ISO image, see the
      changelog.)
- [x] Create VMnet10; add the VMnet10 NIC to the four VMs other than Elastic; set static
      addresses (the Elastic VM's in runbook 05); verify the ping matrix and that nothing reaches
      the internet with NAT disconnected. (Sitting 1, 2026-11-14; inbound to the
      victim, the rows for .40 and the no-route check on the Linux VMs reported on 2026-12-26.)
- [x] Victim baseline (rename, accounts, updates, RAM exactly 6 GB, time sync, UTC, audit policy,
      PowerShell logging, OpenSSH client check); take `S00-clean-os` after updates.
- [x] Install Sysmon with the pinned sysmon-modular config; record commit, sha256, licence.
- [x] Elastic VM per `05-elastic-vm.md`: verify the clone first (A17), then the network (A24),
      swappiness, Docker and the stack; record `STACK_VERSION` and digests.
- [x] Splunk (A14, A15): remove 9.3.0, install the current Enterprise release (checksum, non-root
      user, boot-start, `user-seed.conf`), Free licence group, instrumentation off, `ufw` rules
      verified, index, receiving, add-ons; record the version and the licence type. Wazuh: change
      default passwords; enable `logall_json`.
- [x] Install the three agents (A16: UF version chosen from Splunk's documentation); Manual
      start; take `S10-telemetry`.
- [x] Install Invoke-AtomicRedTeam and the pinned atomics; Defender lab mode; disconnect NAT;
      take `S20-atomic-ready`. Kali: take `K10-ready`.
- [x] Field check, per SIEM: revert victim, start that SIEM's agent, run `whoami`,
      `reg add HKCU\Software\soclab-fieldcheck /v x /d 1 /f` and one failed `runas` logon;
      export the resulting Sysmon event 1, Sysmon event 13 and Security 4625 as JSON to
      `inbox/_fieldcheck/<siem>/` with a `run.yaml`. (Done for all three; the Sysmon configuration
      logs no event 13 for this key, see the changelog.)
- [x] Fill `docs/lab/versions.md` values in chat (Claude writes them in), and report every step
      where the runbook was wrong. (Values not reported are listed by name in
      `docs/phase-reports.md`.)
Exit criteria: gate green; owner confirms each runbook ran (deviations recorded and the runbook
fixed); `versions.md` complete; field-check exports from all three SIEMs sanitized into
`evidence/_fieldcheck/` (the sanitizer's first slice is built here, minimal: JSON in, policy
redactions, manifest; PNG handling comes in Phase 4).
Owner lab time: about 17-21 h, the sum of the sitting checklist in `docs/phase-reports.md`
(sitting 0: 0.25 h; sitting 1: about 4.5 h as it actually took on 2026-11-14, troubleshooting
included, against 2-2.5 h planned; sittings 2-9 as planned: 2-2.5, 1.5-2, 1.5-2, 1-1.5, 2.5-3,
1.5-2, 1-1.5 and 1-1.5 h). The first estimate was 6-8 h.
Report format:
```
Built: runbooks 00-11, versions.md, lab/ templates, minimal sanitizer, field-check evidence for <SIEMs>
Tests added: <n> (templates, runbook lint, run schema, sanitizer core)
Real coverage: <full-gate number>
Known gaps: <runbook steps the owner could not complete, missing field checks>
Deviations from PLAN.md: <list or "none">
```

### Phase 3: detection content

Scope:
- Sigma rules (owner-authored with Claude; `author` is the owner's public name; `status:
  experimental`):
  - `t1110_001_failed_network_logon.yml` (Security 4625, LogonType 3) and
    `t1110_001_failed_network_logon_burst.yml` (correlation `event_count` >= 10 per source IP
    in 5 minutes; the A2 procedure produces 20 failures per run);
  - `t1059_001_powershell_encoded_command.yml` (process creation);
  - `t1136_001_local_account_created.yml` (Security 4720) and
    `t1136_001_net_user_add.yml` (process creation);
  - `t1547_001_run_key_set.yml` (registry set);
  - `t1053_005_schtasks_create.yml` (process creation) and `t1053_005_task_registered.yml`
    (Security 4698);
  - `t1003_001_lsass_access.yml` (process access) and `t1003_001_comsvcs_minidump.yml` (process
    creation);
  - `t1685_005_security_log_cleared.yml` (Security 1102), `t1685_005_system_log_cleared.yml`
    (System 104) and `t1685_005_wevtutil_clear.yml` (process creation).
  If a rule is adapted from SigmaHQ (that source is fetched by the owner, not Claude), D24
  applies.
- `pipelines/*-lab.yml` fixed against `evidence/_fieldcheck/` (D6).
- `python -m soclab convert`; committed `conversions/` and manifest.
- `wazuh/rules/soc_lab_rules.xml`, IDs 100100-100199 grouped by technique (T1110: 100110-100119,
  T1059: 100120-..., and so on), each rule a child of the stock Sysmon or Security rule whose ID
  the owner reads from the manager's ruleset (noted in a comment), with `<mitre><id>`; the brute
  force rule uses `frequency`, `timeframe` and `same_field` on the source address.
- Mapping entries for all seven techniques with outcomes `not-run`; procedure runbooks
  `docs/lab/procedures/<technique>.md` with the exact commands and the Atomic GUIDs from the
  owner's `-ShowDetailsBrief` output. (A6) The T1685.005 procedure invokes the chosen test twice
  through `-InputArgs` (`log_name` = Security, then System). (A7)
  The T1136.001 procedure uses the Atomic default user name and password; that user name
  (`T1136.001_CMD`) is added to the lab allowlist.
- `docs/incidents/TEMPLATE.md`.
Tests: drift (regenerate equals committed; manifest version mismatch fails; a changed rule without
regeneration fails); `unsupported` is recorded, not raised; Sigma metadata checks (missing tag,
email in author, derived rule without DRL notice); Wazuh structure (malformed XML, DOCTYPE, ID out
of range, duplicate ID, missing `<mitre>`, rule not in mapping, mapping ID not in XML);
mapping cross-references (missing file, file referenced twice, unknown tactic, bad GUID); field
presence (every field in each converted query exists in that SIEM's field-check sample).
Owner lab tasks:
- [x] Victim, from `S20-atomic-ready`, NAT disconnected: `Invoke-AtomicTest <T> -ShowDetailsBrief` for
      T1059.001, T1136.001, T1547.001, T1053.005, T1003.001, T1685.005, saved as
      `inbox/atomics/showdetails.txt` (route: D18, A23). (P3-3) No `-GetPrereqs`, no NAT window and no
      new `S20-atomic-ready`: none of the chosen tests has a dependency.
- [x] Wazuh manager: the stock rules for the events of this project in `inbox/wazuh/` (command in
      `08-wazuh.md`).
- [x] After Claude commits the content: copy `soc_lab_rules.xml` to the manager, run
      `wazuh-analysisd -t`, restart, paste the result; install the Splunk app; import or create
      the Elastic rules (and the T1110 threshold rule as written in its procedure).
- [x] Smoke run: T1136.001 on all three SIEMs (full run checklist), into `inbox/`.
Exit criteria: gate green; manager accepts the rules; Splunk app and Elastic rules installed;
T1136.001 smoke run exported from all three SIEMs (its outcome may be anything; a failure is
diagnosed before Phase 4 starts).
Owner lab time: 3-4 h.
Report format:
```
Built: <n> Sigma rules, conversions (<n> converted, <n> unsupported), <n> Wazuh rules, mapping for 7 techniques
Tests added: <n> (drift, Sigma metadata, Wazuh structure, mapping, field presence)
Real coverage: <full-gate number>
Known gaps: <unsupported conversions, pipeline fixes still unproven, smoke-run result per SIEM>
Deviations from PLAN.md: <list or "none">
```

### Phase 4: evidence and write-ups, part A (host techniques)

Techniques: T1136.001 (smoke run reused if valid), T1059.001, T1547.001, T1053.005.
Scope: complete the sanitizer (PNG chunk stripping, all policy rules, manifest, limits);
`docs/evidence-handling.md` (public version of section 2); sanitize the runs; update mapping
outcomes; four write-ups; generated parity block in `docs/parity.md`.
Tests: sanitizer (each redaction type with planted values; consistent pseudonyms within a run;
idempotent; deterministic; denylist terms redacted; unknown host and user replaced; non-lab IP
replaced, lab IP kept); PNG (crafted bytes with `tEXt`, `eXIf`, `tIME` removed; CRCs valid;
non-PNG refused); evidence check (unlisted file, hash mismatch, over limit, `.dmp`); write-up
checks (missing or reordered section, non-UTC timestamp, outcome mismatch, IOC not defanged,
broken link).
Owner lab tasks (12 runs, batched per SIEM):
- [ ] For each SIEM, for each of the four techniques: the full run checklist in
      `11-run-and-export.md`; files into `inbox/<technique>/<siem>/`: `run.yaml`,
      `events.json` (raw), `alerts.json` (raw), `01-alert.png`, `02-query.png` (and
      `03-event.png` if useful).
- [ ] For any `not-detected`: also export the `archives.json` slice (Wazuh) or an unfiltered
      search for the run window (Splunk, Elastic), so the write-up can say whether telemetry
      existed.
- [ ] Review each write-up draft for accuracy against what you saw.
Exit criteria: gate green; four write-ups pass the checks; every SIEM cell for these four
techniques has an outcome from a real run; owner approved the screenshots and drafts.
Owner lab time: 5-6 h (12 runs at about 25-30 minutes, plus SIEM switching).
Report format:
```
Built: sanitizer (complete), evidence for 4 techniques x 3 SIEMs, 4 write-ups, parity.md
Tests added: <n> (sanitizer, PNG, evidence, write-up checks)
Real coverage: <full-gate number>
Known gaps: <every not-detected / partial cell with its reason>
Deviations from PLAN.md: <list or "none">
```

### Phase 5: evidence and write-ups, part B (network, credential access, tampering)

Techniques: T1110.001 (Kali), T1003.001 (plus the Defender-on run), T1685.005.
First item, before T1003.001 runs (owner decision, 2026-12-27): tune the Sigma rule
`t1003_001_lsass_access`, regenerate its conversions, and tune Wazuh rule 100160. Both match the Wazuh
agent itself (`C:\Program Files (x86)\ossec-agent\wazuh-agent.exe` opens lsass.exe with 0x1fffff when
its service starts). The owner installs the tuned rules in the three SIEMs before the run.
Scope: sanitize, mapping outcomes, three write-ups; the brute-force write-up covers the
threshold logic per SIEM (Splunk correlation, Elastic threshold rule, Wazuh frequency) and which
was generated from Sigma and which was manual; the log-clearing write-up says what each SIEM
still had after the clear; the LSASS write-up covers the Defender prevention run; a "Detection
gaps" summary in `docs/parity.md`.
Tests: brute-force specific checks (the manual threshold step is documented in the write-up when
a conversion is `unsupported`); any new sanitizer case found in these exports (netexec output, if
used, is never committed raw).
Owner lab tasks (9 runs + 1 Defender-on run):
- [x] T1110.001: Kali powered on from `K10-ready`; append the lab password of `labuser` as the
      last line of the wordlist copy on Kali (A2, never committed); run the netexec command from
      the procedure (local-account authentication); record the number of failed attempts in
      `run.yaml`; per SIEM.
- [x] T1003.001: per SIEM, then once more on any one SIEM from a Defender-on state (procedure
      gives the steps); export Defender Operational events too.
- [x] T1685.005: per SIEM; export what the SIEM holds for the run window before and after the
      clear.
- [x] Re-run any Phase 3-5 technique whose rule was tuned: none; the one tuned rule was changed before its
      first technique run.
Exit criteria: gate green; all 21 SIEM cells have an outcome from a real run (or `unsupported`
with the reason); seven write-ups pass the checks; owner approved screenshots and drafts.
Owner lab time: 5-7 h (brute force and log clearing need careful exports; tuning re-runs 1-2 h).
Report format:
```
Built: evidence for 3 techniques x 3 SIEMs + Defender-on run, 3 write-ups, gap summary
Tests added: <n> (what they cover)
Real coverage: <full-gate number>
Known gaps: <every not-detected / partial / unsupported cell with its reason>
Deviations from PLAN.md: <list or "none">
```

### Phase 6: README, Navigator layer, v1.0.0

Scope: `python -m soclab navigator` and the committed layer with drift check; README: what this
is in three sentences, the generated parity matrix (drift-checked block), how one technique
flows from attack to write-up (T1059.001 as the walk-through), lab design summary, how to
reproduce (links to runbooks), claim-to-evidence table (every row names an existing test node,
evidence file or write-up; checked), Limitations (lab scale, single victim, licence limits,
manual threshold steps, pixel review, A3: account lockout disabled on the victim); CHANGELOG 1.0.0; final hygiene sweep;
`pip-audit` on the venv (PyPI vulnerability service), findings reported.
Tests: navigator (score per outcome mix, colours, comments, drift); README block drift; claim
table references exist.
Owner lab tasks:
- [x] Load the layer in ATT&CK Navigator, confirm the current Enterprise ATT&CK version (Claude
      writes it into the mapping), take `evidence/navigator/01-layer.png` (cropped).
- [ ] Final read of the README and write-ups.
- [ ] `secret-scanner scan-git .` locally, push, confirm CI green, create the `v1.0.0` tag and
      the GitHub release yourself.
Exit criteria: gate green on Windows and WSL; CI green on GitHub (owner); tag created (owner).
Owner lab time: 0.5-1 h.
Report format:
```
Built: Navigator layer, README with parity matrix and claim table, CHANGELOG 1.0.0
Tests added: <n> (navigator, README drift, claim table)
Real coverage: <full-gate number>
Known gaps: <final list of detection gaps and project limitations>
Deviations from PLAN.md: <list or "none">
```

---

## 5. Owner lab time

| Phase | Owner lab time | Main work |
|---|---|---|
| 1 | 0 h (15 min non-lab) | denylist, GitHub repository, first push |
| 2 | about 17-21 h (sitting checklist; sitting 1 took about 4.5 h) | VMnet10, Elastic VM, Sysmon, agents, Atomic setup, snapshots, field check |
| 3 | 3-4 h | Atomic details, stock Wazuh IDs, install rules in three SIEMs, smoke run |
| 4 | 5-6 h | 12 runs |
| 5 | 5-7 h | 10 runs, tuning re-runs |
| 6 | 0.5-1 h | Navigator, review, push, tag |
| **Total** | **about 30-39 h** | |

---

## 6. Risks and open questions

- R1 Field names: Elastic Agent's Windows integration and Winlogbeat ECS differ in places;
  Splunk's `renderXml` sources are `XmlWinEventLog:...` while stock pipelines may emit
  `WinEventLog:...`. Mitigation: D6 field-check samples and the field-presence test.
- R2 Correlation support: Lucene cannot express the brute-force threshold; the pinned Splunk
  backend probably can (to be proven by the conversion). Mitigation: D4, D5, `unsupported` is a
  recorded outcome.
- R3 Splunk licence: Free has no scheduled alerts. Resolved by A14 (2026-11-12): Splunk runs with
  the Free licence for the whole project, so every Splunk outcome uses the D5 Free definition of
  `detected`; `versions.md` records the licence type once and `run.yaml` has no licence field.
  Free also has no authentication: threat model T13 (A15).
- R4 Wazuh testing: `wazuh-logtest` is awkward for Windows eventchannel events; behavioural
  proof is the live run, structural proof is in CI. Stated in the README limitations.
- R5 Secret-scanner false positives on rule UUIDs or IOC hashes. Mitigation: D23 reviewed baseline.
- R6 Elastic integration assets and prebuilt rules need the package registry: done in the NAT
  window (D14).
- R7 Atomics drift: pinned commit and GUIDs (D17).
- R8 Elastic in 8 GB: heap 2 GB is enough for one victim's logs for a few days; if Kibana is slow,
  raise the VM to 9 GB and lower Kali, recorded in versions.md.
- R9 Tamper Protection can only be turned off in the GUI; the runbook says so.
- R10 Clock skew: VMware Tools time sync (D26); the timeline check catches gross skew.
- R11 Toolchain upgrade to pySigma 2.x when the Elastic backend allows it (D3 upgrade rule).
- Answered 2026-11-11: the owner's public name for Sigma `author` and `pyproject.toml` `authors`
  is "Otabek Yakubov" (name only, no email).
- Open question: is Kali needed for anything beyond T1110.001? Plan says no.
- Resolved by A23 (2026-11-12): the `-ShowDetailsBrief` output (Phase 3, `showdetails.txt`) leaves
  the victim through the `~/xfer/` route of D18: victim `scp` to the SIEM VM that is powered on,
  then host `scp` from it, then the folder is emptied.

---

## 7. Changelog

- 2026-11-11: first draft (all decisions proposed).
- 2026-11-11: owner approved the plan; Phase 1 started.
- 2026-11-11, Phase 1 facts for later phases (not deviations): with the pinned set installed,
  `sigma list targets` shows `lucene`, `eql`, `esql`, `elastalert`, `splunk` and `splunk_spl2`;
  `sigma list formats lucene` includes `siem_rule_ndjson`. D4 stays Lucene; ES|QL for the
  brute-force correlation rule is evaluated in Phase 3 as D4 says. The gate runs sigma-cli as
  `python -m sigma.cli.main check --fail-on-error --fail-on-issues rules/sigma`.
- 2026-11-11, Phase 1 deviations, accepted by the owner on 2026-11-11 (D19 and D22 updated): (1) the hook also blocks `podman`,
  `masscan`, `responder`, `kerbrute`, `msfvenom`, `cme`, `Invoke-AtomicRedTeam`, and
  `wsl --uninstall/--set-default/-s/--import/--manage`; (2) the profile-path check also accepts
  the built-in `Default` profile name; (3) the secret-assignment check runs on configuration-like
  files and Markdown, not on Python source (where the right-hand side is code; the format
  patterns still apply to every file).
- 2026-11-11: owner amendments A1-A12 after plan review, accepted (D7, D10, D14, D15, D16, D17,
  D18, D26, Phases 2, 3, 5 and 6 updated; each change is marked with its amendment number).
- 2026-11-11: Phase 2 split into 2a (no lab evidence needed) and 2b (owner lab feedback and the
  exit criteria), owner decision. Phase 1 marked done (owner reported CI run "ci #1" on d8d24ca
  green). Open question on the public author name answered.
- 2026-11-11, Phase 2a deviations, accepted by the owner on 2026-11-11 (D12, D18, D21, D26 and
  the Phase 2 scope updated, each marked with its deviation number): (1) D18 allowlist: the well-known
  principals also include `NT AUTHORITY`, `NT SERVICE`, `BUILTIN`, `WORKGROUP`, `Window Manager`,
  `Font Driver Host` and the numbered `DWM-<n>` / `UMFD-<n>` session accounts (all in
  `sanitize/policy.yaml`); (2) D18 pseudonyms are numbered per run (`REDACTED_HOST_<n>`,
  `REDACTED_USER_<n>`, `REDACTED_IP_<n>`, `REDACTED_M_<n>` for the Sysmon GUID machine part),
  profile paths use plain `REDACTED_USER` as D18 says, and the sanitizer also redacts email
  addresses (`REDACTED_EMAIL`); (3) D18 `run.yaml` schema made concrete in `src/soclab/runs.py`:
  procedure kind `fieldcheck` with run IDs `R-FIELDCHECK-<siem>-<stamp>`, a checklist whose
  `nat_disconnected`, `only_this_agent_running`, `ui_timezone_utc` and `time_synced` items must
  be true, and `time_source` one of `atomic-execution-log`, `kali-clock`, `victim-clock`;
  (4) the sanitizer refuses (never trims) an export over the D18 limits, refuses unknown file
  types, and refuses to write when its final check still finds identifying data; (5) beyond A10,
  the operating-system time zone of the Linux VMs is set to UTC (needed for the Wazuh `jq`
  time-window filters), and optionally the victim's; (6) runbooks take snapshots powered off (so
  the clock is set at boot, D26) and the owner handoff uses temporary `tmp-` working snapshots
  between sittings; (7) runbook 03 removes the victim's original account and profile (threat
  model T1); (8) `soclab check` gained three checks: runbooks, lab templates (including guards
  in the victim scripts, the word list and `run.yaml.example`) and the sanitizer policy.
- 2026-11-11: owner amendments A13-A19 from the pre-lab inspection, accepted; superseded on
  2026-11-12 by A13-A25 (next entry), so the A-numbers and facts in this entry are the old ones
  and are kept only as history. Lab facts reported
  by the owner (recorded in `docs/lab/versions.md`): the Splunk VM runs Ubuntu Server 24.04.4 with
  hostname `splunk-server` and no Splunk installed; the Elastic VM is a VMware full clone of the
  Splunk VM's base OS (hostname `elastic-siem`, machine-id and SSH host keys regenerated, 8 GB RAM,
  LVM about 78 GB); the Linux lab user on both is `hasker`; the VMware NAT subnet is
  192.168.35.0/24; pre-project snapshots `before-soc-home-lab` (four existing VMs) and
  `base-os-installed` (new VMs). Amendments: A13 Splunk is installed by runbook 07 and the
  licence (R3) is resolved as trial converting to Free, with `siem_licence` in `run.yaml` (D5,
  D18); A14 the Elastic VM is a clone to verify, disk target about 80 GB all in the root LV
  (D14); A15 hostnames `splunk` and `elastic` and neutral VMware display names for all five VMs
  (D10); A16 `hasker` joins the sanitizer user allowlist (D18); A17 the SIEM-VM `~/xfer/` route
  for files into and out of the victim, which resolves the open point on `showdetails.txt` (D18,
  A5 wording); A18 runbook order changes in 01, 03, 05 and 09 (D16 order); A19 installer ISOs
  disconnected and no VMware-window screenshots. Phase 2 stays in progress.
- 2026-11-12: owner amendments A13-A25 from the pre-lab inspection, accepted. They replace the
  A13-A19 of 2026-11-11 in place (owner decision): old A13 -> A14 (now: reinstall the current
  release over 9.3.0, Free licence for the whole project instead of trial-then-Free), old A14 ->
  A17, old A15 -> A18 (reversed: the hostnames `splunk-server` and `elastic-siem` are kept), old
  A16 -> A19, old A17 -> A23, old A18 -> A24, old A19 -> A25; new are A13 (lab facts in
  `versions.md`), A15 (Splunk Free has no authentication: threat T13, `ufw`), A16 (Universal
  Forwarder version), A20 (victim 6 GB, Kali 3 GB, D11 totals), A21 (NIC rules, NAT subnet), A22
  (Ubuntu stays on 24.04.x). Corrected facts: the Splunk VM runs Ubuntu Server 24.04.5 and came
  with Splunk Enterprise 9.3.0 (no indexed data); the Elastic VM is a full clone of it with
  Splunk removed. The `siem_licence` field that old A13 added to the `run.yaml` schema is removed
  again with its tests (owner decision, 2026-11-12). D5, D10, D11, D12, D14, D15, D16, D18,
  Section 2 (T13), Section 3, the Phase 2 scope and checklist and R3 updated, each change marked
  with its amendment number. Phase 2 stays in progress.
- 2026-11-14: owner lab report, sitting 1 (decisions S1-1..S1-6 accepted). The owner ran sitting 1
  (lab network) on 2026-11-14, about 4.5 h including troubleshooting; the facts are recorded in
  `docs/lab/versions.md` and the runbooks now carry the commands that worked. Decisions: S1-1
  VMware host-only adapters get no Windows network profile, so "Public profile for VMnet10" is
  replaced by the control "lab VMs cannot open connections to the host", verified from the victim
  (TCP 445 and 135 to 10.10.56.1 fail, ping times out), with a host block rule only as a
  conditional fallback (D10, T8, runbook 01); S1-2 the Wazuh OVA (Amazon Linux 2023,
  systemd-networkd) got its static address in sitting 1, nothing is deferred to sitting 6 (D10,
  runbooks 01 and 08); S1-3 allowlist hosts `wazuh-server` and `kali` replace the placeholders,
  users `wazuh-user` and `kali` added (D18, `sanitize/policy.yaml`, tests); S1-4 all lab work on
  Kali uses the separate account `kali`, the owner's personal account there is never named (D10,
  runbook 10); S1-5 Kali keeps 6 GB, the T1110.001 scenario is 20 GB of 32 GB, "lower Kali to
  4 GB if the host becomes slow" (D11, Section 3); S1-6 small configuration files are written
  with `printf '%s\n'` lines or one-line flow-style YAML (D10, all runbooks). Phase 2 owner time
  replaced by the checklist's sum, about 17-21 h (Phase 2, Section 5). Phase 2 stays in progress.
  Deviations, accepted by the owner on 2026-11-14 (reality differs from the plan, not covered by
  S1-1..S1-6): (1) adapter
  order: on every VM configured in sitting 1 the first adapter is NAT and the second is VMnet10,
  the reverse of A21's "NIC 1 on VMnet10, NIC 2 on NAT"; D10, the runbooks and
  `lab/victim/defender-lab-mode.ps1` now say "the NAT adapter" instead of "Network Adapter 2";
  (2) runbook 07's host check against the Splunk VM's NAT address is written with a placeholder
  instead of the address the owner used, because A21 says NAT addresses are not recorded.
- 2026-12-26: owner lab report, sittings 0 and 2-9 (Phase 2b-2). The owner ran runbooks 01-11 step by
  step with an advisor between 2026-11-14 and 2026-12-26; the values are in `docs/lab/versions.md`, the
  corrections in the runbooks, the three field checks in `evidence/_fieldcheck/`, and the field names
  they prove in `docs/lab/field-check.md`. All of it is owner report except what the sanitized exports
  show. Techniques stay exactly as in D7.
  Deviations, accepted by the owner on 2026-12-26:
  (1) D16: real-time protection comes back at every boot of the victim, so `S20-atomic-ready` does not
  keep it off; lab mode is applied again at the start of every run (runbooks 09 and 11).
  (2) Event 13: the three field checks wrote to `HKCU\Software\soclab-fieldcheck`, for which the pinned
  Sysmon configuration logs no event 13. The exported event 13s are background activity: they prove the
  field names, not the detection of a Run key write. Open for T1547.001 in Phase 3; runbooks 04 and 11
  now use a value under the Run key and delete it afterwards.
  (3) The victim had a third adapter (VMnet2, another lab), against A21's two adapters. The owner
  removed it before the field checks.
  (4) D12: the working snapshot `tmp-sitting1-net` was kept on Kali, the victim, Splunk and Wazuh; the
  SIEM snapshots are named `siem-ready` in lower case; `before-soc-home-lab` no longer exists on the
  Splunk VM; `S00-clean-os` and earlier victim snapshots still contain an old Wazuh agent.
  (5) A25, runbook 10: the CD/DVD drives of the victim, Splunk and Elastic VMs still name an ISO image
  instead of the physical drive; "Connect at power on" is off on all five VMs.
  (6) `lab/elastic/docker-compose.yml`: the Kibana health check accepts any HTTP version (Kibana answers
  over HTTP/2) and `es01` and `kibana` restart at boot; the file equals the one on the VM.
  (7) All four Linux VMs (Kali, Elastic, Splunk and Wazuh) take their time from VMware Tools only:
  NTP is off and VMware time sync is on. (Recorded first for Kali and Elastic only; extended by the
  owner when accepting.)
  (8) Work brought forward from Phase 4, by owner decision: `soclab check` compares every evidence file
  with `evidence/MANIFEST.yaml` (listed, sha256, size limits). PNG and write-up checks stay in Phase 4.
  (9) D18: the first real exports showed identifiers that the sanitizer missed after literal JSON escapes
  (`\n`, `\t`, `\u00XX`) and two allowed names that it redacted by mistake. The left boundary of the
  patterns was fixed, a second residue check now searches the output for identifiers collected from the
  input, and more host, user and process GUID fields were added to `sanitize/policy.yaml`.
  (10) Values the owner did not report are recorded as "not reported" (accepted by the owner on
  2026-12-26) and are listed by name in `docs/phase-reports.md`. The owner supplied some of them from
  their notes when accepting the deviations; those are recorded in `docs/lab/versions.md`.
- 2026-12-26: Phase 3 started; owner decisions P3-1 to P3-6, written into the decisions they change.
  P3-1: T1070.001 is now T1685.005 ("Disable or Modify Tools: Clear Windows Event Logs"): the pinned
  atomics commit has no T1070.001 folder and attack.mitre.org has the same new ID; technique,
  procedure and the number of techniques (7) do not change (D7, Phases 3 and 5). Older entries of this
  changelog keep the old ID. P3-2: tactic list (D25): `stealth` and `defense-impairment` added;
  `defense-evasion` removed, because the pinned atomics index no longer uses it, no mapping entry needs
  it, and keeping it would let an outdated tag pass; the owner confirms the exact ATT&CK version in
  Phase 6. P3-3: no `-GetPrereqs`, no NAT window and no new `S20-atomic-ready` in Phase 3; the
  show-details step ran from `S20-atomic-ready` (D17, Phase 3 checklist). P3-4: the Elastic rule export
  is finished in code, without a `threat` block (D4). P3-5: `writeup: null` while all outcomes are
  `not-run` (D8). P3-6: runbook 11 builds the Elastic `query.json` from the committed `.lucene` file with
  a standard-library Python script instead of typing the query.
- 2026-12-26: Phase 3a deviations, all eight accepted by the owner on 2026-12-26.
  (1) D21 step 6: `soclab check` has four more steps than the plan names for Phase 3: conversions, Wazuh
  rules, fields and references. The field proof of D6 is therefore part of the gate's own report and
  not only a test.
  (2) D6: a field that no field check can prove yet does not fail the check when it is listed in
  `pipelines/unproven-fields.yaml` (Sysmon 10 in all three SIEMs, the System log in Splunk and
  Elastic). An entry that evidence proves later must be removed.
  (3) D6: one fix that the owner's brief did not name: in Splunk the provider of an event is in the
  field `Name`, so `Provider_Name` is mapped to it.
  (4) Phase 3 scope: a Wazuh rule names several stock parents, not one: the general rule and the stock
  rules that could take the event first. Its level is at least that of every stock rule it takes over,
  so two rules (100120, 100131) are level 12 while their Sigma rules are `medium`.
  (5) Wazuh process rules match `originalFileName` only, because the fields of one Wazuh rule are joined
  with AND. The Sigma rules also match the path of the image.
  (6) The Elastic threshold rule of T1110.001 searches 10 minutes instead of the 5 of the Sigma rule,
  because events arrive late. Its outcome can be `partial` at best (D9).
  (7) Runbook 11: the window for exported Elastic alerts ends 20 minutes after the run, because an alert
  has the time at which its rule ran.
  (8) Elastic's prebuilt rules stay disabled. Runbook 05 left that choice to Phase 3; the consequence is
  that `builtin_alerts` for Elastic is always empty.
- 2026-12-27: Phase 3 done; owner lab report, sittings 11 and 12 (2026-12-26 to 2026-12-27). The rules
  are installed and accepted in all three SIEMs, the three `siem-ready` snapshots are retaken
  (`docs/lab/versions.md`), and the T1136.001 smoke run was `detected` in each SIEM (runbook 12,
  section 6). The outcomes in the mapping stay `not-run` until the evidence is committed in Phase 4.
  Deviation, accepted by the owner: D12, the victim was not reverted to `S20-atomic-ready` between the
  Wazuh and the Splunk run. The Atomic cleanup had removed the account, and the export window holds only
  the events of the Splunk run; its `run.yaml` says so. Runbook 11 now has a check that the revert really
  happened.
  Owner decision on T1003.001: the Sigma rule `t1003_001_lsass_access` and Wazuh rule 100160 also match
  the Wazuh agent, which opens lsass.exe with 0x1fffff when its service starts (seen once in Wazuh and
  four times in Splunk). No rule changes now; the tuning is the first item of Phase 5.
- 2026-12-27, Phase 4; accepted by the owner on 2026-12-27:
  (1) D18: the owner's screenshots arrived as JPEG data under the name `.png`. They were converted to real
  PNG files outside the sanitizer (same pixels, colour profile applied); the originals stay in `inbox/`. The
  sanitizer refuses a file that is not a PNG.
  (2) D18: the built-in groups `None`, `Users` and `Administrators` are on the policy's list of principals,
  because group events name them in `TargetUserName`.
  (3) D20: a timeline time may be up to two seconds before `start_utc`, because Wazuh stamps an event with
  its own clock. In the T1059.001 run that clock was up to a second behind the victim's.
  (4) Phase 5, first item, done early in the repository: the Sigma rule `t1003_001_lsass_access` and Wazuh
  rule 100160 leave out the Wazuh agent. The tuned rules were installed in the three SIEMs before the T1003.001 runs of Phase 5.
  (5) D12: in the Wazuh, Splunk and Elastic batches T1059.001, T1547.001 and T1053.005 ran in one victim session,
  without a revert in between. Their `run.yaml` files say so.
  (6) Runbook 11: the later Splunk exports were made with the REST endpoint `search/jobs/export` on the
  Splunk VM and `| fields *`. For the T1547.001 run it gave the same 36 events as the export of Splunk Web.
  Two windows of `events.json` are shorter than the runbook says, because of the size limits.
  (7) D18: the Elastic screenshots of T1059.001, T1547.001 and T1053.005 are cut from one picture of the
  Alerts page with all four alerts. No filter for the single rule was set.
  (8) Runbook 11: the Elastic alerts were also filtered by `kibana.alert.original_time`, because the alerts of
  three runs lie in one 20-minute window.
- 2026-12-27, Phase 5; accepted by the owner on 2026-12-27:
  (1) D18: the limit for `evidence/` is 12 MiB instead of 8. The 22 runs need about 10 MB; cutting them down
  would have cost the events around the attack.
  (2) D16, D18: the Defender-on run has its own folder, `evidence/<technique-key>/<siem>-defender-on/`, beside
  the normal run of that SIEM. The sanitizer accepts it only with `defender_lab_mode: false`, and refuses that
  value anywhere else.
  (3) D12: in each SIEM batch the three tests ran in one victim session, without a revert in between.
  (4) D18: four files of events were cut to a narrower time window, or in the Defender-on run by event ID, with
  a script and not by a new export. The notes of these runs name the limits.
  (5) The Defender-on run has no screenshots.
- 2026-12-27, Phase 6; accepted by the owner on 2026-12-27:
  (1) D25: `navigator` in the layer is 5.3.2, because the layer format requires the field. ATT&CK version 20
  was read from attack.mitre.org by the owner's advisor; the owner loaded the layer in the Navigator, and all
  seven techniques showed the right colour.
  (2) The picture of the layer goes to `docs/images/navigator-layer.png`, not to `evidence/navigator/`: it is
  drawn from the mapping and is not the evidence of a run. It is put together from three screenshots, because
  the matrix does not fit on one.
