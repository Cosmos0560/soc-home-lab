# Phase reports

Each phase ends with a 5-line report (CLAUDE.md section 2). Newest last.

## Phase 1: skeleton, gate, hook, CI (2026-11-11)

```
Built: repository skeleton (git init -b main), 7-step gate, PreToolUse hook (secret-scanner v1.0.0 guard + D22 rules, live-tested: git tag, piped gate, taskkill /IM, Stop-Process -Name all blocked), soclab check (hygiene, local denylist, ID forms, mapping structure and cross-references), CI workflow (gate matrix + secrets job), docs stubs
Tests added: 577 (hook 360 incl. 71 for the D22 rules, gate 12, hook launcher 8, hygiene 80, mapping 58, IDs 28, denylist and repo listing 15, CLI 10, CI policy 6)
Real coverage: 99.88% (full gate, Windows 3.13.14 and WSL 3.14.4)
Known gaps: CI has not run on GitHub yet (needs the owner's push); `src/soclab/__main__.py` shows 0% (its two import lines run only in a subprocess test); `sigma check` passes trivially until Phase 3 adds rules; the 14 tactic names are unconfirmed against the current ATT&CK version (Phase 6); `.local/denylist.txt` not yet written by the owner
Deviations from PLAN.md: three, awaiting acceptance (PLAN.md changelog): extra blocked tool names and wsl options in the hook; `Default` accepted as a profile name; secret-assignment check skips Python source
```

Deviations accepted by the owner on 2026-11-11 (PLAN.md D19 and D22 updated).

Exit criterion "owner reports CI result" met (reported 2026-11-11): Phase 1 commits 76aa202,
710ed70 and d8d24ca pushed to the private GitHub repository; run "ci #1" on d8d24ca green, workflow
wall time 1m 41s. **Phase 1: done.**

## Phase 2: lab runbooks and configuration templates

### In progress - waiting for owner lab tasks

Phase 2 is split (owner decision, 2026-11-11): Phase 2a (this session) built everything that needs
no lab evidence; Phase 2b processes the owner's lab feedback and evidence and closes the phase.
Phase 2 is **not done**. Resume in Phase 2b with the owner's reports from the sittings below.

#### Owner's Phase 2 lab checklist, in execution order

Rules for every sitting:

- Follow the runbooks in `docs/lab/`; each command block says where it runs. Nothing is run from
  Claude's session.
- Report a wrong step in chat as: runbook number and step (for example "05, step 6"), what you
  ran, the exact error text with any secret, user name or private value removed, and what worked
  instead. Never paste a password, API key, enrollment password, licence key or `.env` content.
- Values for `versions.md` are pasted in chat; Claude writes them in.
- Snapshots between sittings marked "working snapshot" are temporary safety points with a name
  of your choice starting with `tmp-`; they are not PLAN.md D12 snapshots and are deleted once
  `S10-telemetry` (victim) or `SIEM-ready` (SIEM VMs) exists.

**Sitting 0 - host only, 15 minutes (Phase 1 task, still open).** Write `.local/denylist.txt` on
the host (host account names, your real name if it is not the public one, home Wi-Fi name, home
LAN prefix, public IP), and add the Splunk VM's old display name and hostname and the victim's
current computer name and login account name. Bring back: nothing (never share its content);
say in chat that it exists. Run `python -m soclab check` once afterwards.

**Sitting 1 - network and Kali, 1-1.5 h.** Runbook 01 on the host and all five VMs: VMnet10,
two NICs per VM, static addresses, host firewall profile, the no-route and ping checks (not yet
the SMB check). Then runbook 10 on Kali: 2 GB RAM, hostname, UTC, netexec (NAT window), copy
the word list. Ends with: Kali `K10-ready`; working snapshot of the other VMs. Bring back:
VMware Workstation version, the Splunk VM's operating system, Kali release and netexec version;
the result of the ping matrix if anything differed from the table in runbook 01.

**Sitting 2 - victim part A, 1.5-2 h (Windows Update is the long part).** Runbook 03 part A on
the victim: RAM and time sync, rename to `win10-victim`, `labadmin` and `labuser`, remove the
original account and profile, updates in a NAT window, optional UTC time zone. Ends with:
victim `S00-clean-os`. Bring back: the Windows build (runbook 03, step A7).

**Sitting 3 - victim part B and Sysmon, 1-1.5 h.** Runbook 03 part B (audit policy, script
block logging, the SMB firewall rule from Kali only, `net accounts /lockoutthreshold:0`), then
runbook 04 (sysmon-modular commit, Sysmon install, event check). Then the SMB connect check from
Kali (runbook 01, section 5). Ends with: victim working snapshot. Bring back: the full
`net accounts` output; Sysmon version; sysmon-modular commit, `sysmonconfig.xml` sha256 and
licence name; whether `lsass` is in a ProcessAccess include; the SMB check result.

**Sitting 4 - Elastic VM part 1, 1-1.5 h.** Runbook 05 steps 1-4: create the Ubuntu VM, UTC,
Docker Engine from Docker's apt repository (NAT window), `vm.max_map_count`, copy the templates.
Ends with: Elastic working snapshot. Bring back: the Docker Engine version; any difference from
Docker's current install page.

**Sitting 5 - Elastic VM part 2, 1-1.5 h.** Runbook 05 steps 5-11: fill `.env` (VM only),
`docker compose up -d`, health, bindings, memory lock, image digests, TLS check from the host
browser, Kibana in UTC, Windows and System integration assets and prebuilt rules (NAT window),
the Agent API key into your password manager. Ends with: Elastic working snapshot. Bring back:
`STACK_VERSION`, both image digests, the `mlockall` result, the `ss` binding lines.

**Sitting 6 - Splunk and Wazuh, 1.5-2 h.** Runbook 07 on the Splunk VM (rename and denylist,
credentials, list then disable or remove course apps and indexes, `soclab` index, receiving port,
the two add-ons, UTC, licence type) and runbook 08 on the Wazuh VM (new passwords first,
hostname, UTC, dashboard UTC, `logall_json`, `jq`). Ends with: working snapshots of both. Bring
back: Splunk version, licence type and expiry (never the key), both add-on versions, which apps
and indexes you removed (by name only if the name is not private); `wazuh-control info` output.

**Sitting 7 - agents, 1.5-2 h.** Runbook 06 on the victim, one SIEM VM powered on at a time:
Wazuh agent (five localfile channels), Splunk Universal Forwarder (`soclab_inputs` app), Elastic
Agent standalone (template, lab CA, API key); each checked in its SIEM, then set to Manual and
stopped. Ends with: victim `S10-telemetry`; `SIEM-ready` for each SIEM VM whose ingestion works;
delete the working snapshots that these replace. Bring back: the three agent versions; the
Elastic `data_stream.dataset` values seen in Discover; any channel that did not arrive.

**Sitting 8 - Atomic Red Team and Defender lab mode, 1 h.** Runbook 09 on the victim: atomics
commit, modules and atomics in a NAT window, NAT off, Tamper Protection off (GUI), Defender lab
mode script, then the revert check. Ends with: victim `S20-atomic-ready`. Bring back: atomics
commit, Invoke-AtomicRedTeam and powershell-yaml versions, Defender `AMProductVersion` and
`AMEngineVersion`, snapshot dates for all snapshots so far; whether Defender quarantined
anything during the atomics download; whether real-time protection was still off after the
revert.

**Sitting 9 - field check, last, 1-1.5 h.** Runbook 11 sections 1 and 8, once per SIEM: revert
the victim to `S20-atomic-ready`, start only that SIEM's agent, run `whoami`, the `reg add` and
one failed `runas`, export Sysmon 1, Sysmon 13 and Security 4625 for the window. Ends with: the
victim reverted to `S20-atomic-ready` after each SIEM; SIEM VMs not reverted until the export is
on the host. Bring back: `inbox/_fieldcheck/wazuh/`, `inbox/_fieldcheck/splunk/` and
`inbox/_fieldcheck/elastic/`, each with `run.yaml` and `events.json`; say in chat which ones are
there and whether a filter had to be widened.

#### Open points for Phase 2b and Phase 3

- Amendment A5 (no file leaves the victim) and PLAN.md Phase 3 (`-ShowDetailsBrief` output in
  `inbox/atomics/showdetails.txt`) conflict; how that output reaches the host is decided with the
  owner at the start of Phase 3 (runbook 09, step 4 names the options).
- The Splunk licence type is still unknown (risk R3); runbook 07, step 8 checks it.

### Phase 2a report (2026-11-11)

```
Built: owner amendments A1-A12 in PLAN.md and CLAUDE.md; runbooks 00-11 and the versions.md skeleton; lab/ templates (Elastic compose, .env.example and standalone agent, Splunk inputs/outputs/indexes, Wazuh agent localfile and manager logall, three victim scripts, Sysmon README, 20-word Kali list, run.yaml.example); new soclab check steps (runbook lint, lab template checks, sanitizer policy); run.yaml schema; minimal sanitizer (JSON in, D18/A8 redactions with numbered pseudonyms, final residue and hygiene check, manifest, `soclab sanitize`), tested on synthetic fixtures only; hook tests for runbook command forms (no hook change was needed)
Tests added: 340 net (917 in the full suite, Phase 1 had 577): lab template checks 127, sanitizer 54, runbook lint 54, run schema 51, sanitizer policy 49, hook runbook forms 6, minus 1 CLI "not implemented" case for `sanitize`, which now exists
Real coverage: 99.94% (full gate on commit 12a330a, Windows 3.13.14 and WSL 3.14.4)
Known gaps: Phase 2 is not done; every owner lab task is pending (sittings 0-9 under "In progress": `.local/denylist.txt` does not exist yet, network, victim baseline, Sysmon, Elastic VM, Splunk incl. licence type, Wazuh, agents, Atomic and Defender lab mode, field check for wazuh, splunk and elastic) and every versions.md value; no runbook command or template has run in a real VM yet; the sanitizer has seen only synthetic exports (PNG handling is Phase 4); A5 vs the Phase 3 showdetails.txt transfer is open; `src/soclab/__main__.py` 0% (subprocess only); VERIFY markers per runbook: 00 0, 01 3, 02 0, 03 1, 04 2, 05 4, 06 5, 07 7, 08 6, 09 2, 10 2, 11 3 (35 in total; 5 lab/ templates also carry a VERIFY note)
Deviations from PLAN.md: eight, awaiting acceptance (PLAN.md changelog, "Phase 2a deviations"): wider well-known principal allowlist; numbered pseudonyms and email redaction; concrete run.yaml schema (fieldcheck kind, R-FIELDCHECK run IDs, required checklist items); sanitizer refuses over-limit or unknown input and refuses to write on residue; OS time zone UTC on the Linux VMs; powered-off snapshots and temporary working snapshots; removal of the victim's original account; three new soclab check steps
```

Deviations accepted by the owner on 2026-11-11 (PLAN.md D12, D18, D21, D26 and the Phase 2
scope updated). Phase 2 remains in progress until Phase 2b.

Gate timing (Step 0, Windows, before any Phase 2a change, `--durations 15`): default gate 14.2 s
(ruff check 0.2, ruff format 0.2, mypy linux 2.1, mypy win32 2.1, sigma check 0.5, soclab check
0.4, pytest 8.6); full gate 14.3 s (0.2, 0.2, 1.8, 2.0, 0.6, 0.4, pytest 9.2). Slowest test
0.60 s. Both are far under 60 s, so the test structure was not changed; the 13 minutes seen in
Phase 1 were not reproduced. At the end of Phase 2a: full gate 21.3 s on Windows, 10.2 s in WSL.
