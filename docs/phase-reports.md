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

Revised after the Phase 2a follow-up (owner amendments A13-A19, 2026-11-11). Sittings 1-4, 6-8
changed; 0, 5 and 9 are as before apart from the notes marked A-numbers. Lab facts the owner
reported before sitting 1 are in `docs/lab/versions.md`.

Rules for every sitting:

- Follow the runbooks in `docs/lab/`; each command block says where it runs. Nothing is run from
  Claude's session.
- Report a wrong step in chat as: runbook number and step (for example "05, step 6"), what you
  ran, the exact error text with any secret, user name or private value removed, and what worked
  instead. Never paste a password, API key, enrollment password, licence key or `.env` content.
- Values for `versions.md` are pasted in chat; Claude writes them in.
- Snapshots between sittings marked "working snapshot" are temporary safety points with a name
  of your choice starting with `tmp-`; they are not PLAN.md D12 snapshots and are deleted once
  `S10-telemetry` (victim) or `SIEM-ready` (SIEM VMs) exists. The pre-project snapshots
  `before-soc-home-lab` and `base-os-installed` stay as they are (not D12 snapshots).
- Files that must cross into or out of the victim go through the powered-on SIEM VM's `~/xfer/`
  folder (runbook 03, section B2; A17). The victim never runs a server; delete `~/xfer/` after
  every transfer.

**Sitting 0 - host only, 15 minutes (Phase 1 task, still open).** Write `.local/denylist.txt` on
the host (host account names, your real name if it is not the public one, home Wi-Fi name, home
LAN prefix, public IP), and add the old VMware display names of the five VMs (A15), the victim's
current computer name and its login account name. Bring back: nothing (never share its content);
say in chat that it exists. Run `python -m soclab check` once afterwards.

**Sitting 1 - names, ISOs, network and Kali, 1.5-2 h (A15, A18, A19).** In this order:
1. VMware display names of all five VMs to `win10-victim`, `wazuh`, `splunk`, `elastic`, `kali`
   (runbook 01, section 3).
2. Hostnames: `splunk-server` to `splunk` (runbook 07, section 2, the `hostnamectl` and
   `/etc/hosts` part only; Splunk is not installed yet) and `elastic-siem` to `elastic` (runbook
   05, step 1b only).
3. Disconnect the installer ISOs in all five VMs (runbook 10, section 4; A19).
4. Runbook 01 on the four existing VMs (victim, Wazuh, Splunk, Kali): VMnet10, two NICs, static
   addresses, host firewall profile, the no-route and ping checks. Not the SMB check yet, and
   not the Elastic VM (runbook 05, step 1c, in sitting 4).
5. Runbook 10 on Kali: 2 GB RAM, hostname, UTC, netexec (NAT window), copy the word list.
Ends with: Kali `K10-ready`; working snapshot of the other three existing VMs. Bring back:
VMware Workstation version; Kali release and netexec version; the login user names of the Wazuh
VM and of Kali (A16: Claude adds them to the sanitizer allowlist in Phase 2b); the dates of the
`before-soc-home-lab` and `base-os-installed` snapshots; `hostnamectl` first line for the Splunk
and Elastic VMs after the rename; the ping-matrix result if anything differed from the table in
runbook 01.

**Sitting 2 - victim part A, 2-2.5 h (Windows Update is the long part; A18).** Runbook 03
part A on the victim, in the new order: time sync (host), rename to `win10-victim`, create
`labadmin` and `labuser` and sign in as `labadmin` (check with `whoami`), only then remove the
original account and profile, Windows Update in a NAT window while the VM still has its original
RAM, then RAM to 4 GB and 2 vCPU, the UTC time zone (required), disconnect the installer ISO
(sitting 1 did it for the other VMs; check the victim too). Ends with: victim `S00-clean-os`.
Bring back: the Windows build (runbook 03, step A8) and the `Get-TimeZone` line showing `UTC`.

**Sitting 3 - victim part B and Sysmon, 1.5-2 h (A17).** Power on the Splunk VM for the file
transfers (it is on VMnet10 since sitting 1; check `systemctl is-active ssh`; its lab user is `hasker`).
Runbook 03 part B: B1 OpenSSH client present and no server (VERIFY), B2 move the two scripts in
through `~/xfer/` (SHA-256 hashes equal on host and victim, `~/xfer/` deleted), audit policy,
script block logging, the SMB firewall rule from Kali only, `net accounts /lockoutthreshold:0`.
Then runbook 04 (sysmon-modular commit, Sysmon install, event check). Then the SMB connect check
from Kali (runbook 01, section 5). Ends with: victim working snapshot. Bring back: B1 result
(client installed? server absent?), whether the two hashes matched and whether the first `scp`
host-key fingerprint matched; the full `net accounts` output; Sysmon version; sysmon-modular
commit, `sysmonconfig.xml` sha256 and licence name; whether `lsass` is in a ProcessAccess include;
the SMB check result.

**Sitting 4 - Elastic VM part 1, 1.5-2 h (A14, A15, A18).** Runbook 05 steps 1a, 1c, 1d, 1e and
2-4 (1b was done in sitting 1): verify the clone against the Splunk VM (machine-id, SSH host key
fingerprints, MAC addresses, `/etc/hosts`), the VMnet10 NIC with static 10.10.56.40 and the ping
rows for .40, UTC and time sync, the LVM check and, if the volume group has free space, the
documented `lvextend -r`, SSH rules for the host and the victim, Docker Engine from Docker's apt
repository (NAT window), `vm.max_map_count`, copy the templates (as `hasker`). Ends with: Elastic
working snapshot. Bring back: "equal" or "differ" for each pair in step 1a; the `df -h /` size
line before and after the extension, and the `vgs` free space before; the ping rows for .40; the
Docker Engine version and any difference from Docker's current install page.

**Sitting 5 - Elastic VM part 2, 1-1.5 h.** Runbook 05 steps 5-11: fill `.env` (VM only),
`docker compose up -d`, health, bindings, memory lock, image digests, TLS check from the host
browser, Kibana in UTC, Windows and System integration assets and prebuilt rules (NAT window),
the Agent API key into your password manager. Ends with: Elastic working snapshot. Bring back:
`STACK_VERSION`, both image digests, the `mlockall` result, the `ss` binding lines.

**Sitting 6 - Splunk install and Wazuh, 2-2.5 h (A13, A9 reduced).** Runbook 07 on the Splunk VM,
Splunk install first: download Splunk Enterprise for Linux from splunk.com in a NAT window (your
own account), verify the checksum Splunk publishes, install as the dedicated `splunk` user,
enable boot-start, set the admin password at first start, confirm the trial licence; then the
names check, the `soclab` index, receiving port, the two add-ons (Splunkbase), UTC, the licence
record, and the check that nothing besides this project's apps and the `soclab` index exists.
Then runbook 08 on the Wazuh VM (new passwords first, hostname, UTC, dashboard UTC,
`logall_json`, `jq`). Ends with: working snapshots of both. Bring back: Splunk version; whether
the checksum matched; the install date (UTC) and the trial expiry date (never the key or the
admin password); that `splunkd` runs as `splunk`, not root; both add-on versions; anything
unexpected from the "nothing else exists" check, by name only if the name is not private;
`wazuh-control info` output.

**Sitting 7 - agents, 1.5-2 h (A17).** Runbook 06 on the victim, one SIEM VM powered on at a
time, which is also the transfer host for that agent's files: Wazuh agent (five localfile
channels; `agent-localfile.xml` through `~/xfer/`), Splunk Universal Forwarder (`soclab_inputs`
app; `inputs.conf` and `outputs.conf.example` through `~/xfer/`), Elastic Agent standalone (the
template and `lab-ca.crt` through `~/xfer/`, API key); each checked in its SIEM, then set to
Manual and stopped. Ends with: victim `S10-telemetry`; `SIEM-ready` for each SIEM VM whose
ingestion works; delete the working snapshots that these replace. Bring back: the three agent
versions; the Elastic `data_stream.dataset` values seen in Discover; any channel that did not
arrive; "hashes equal" for every transferred file; that `~/xfer/` is gone on each SIEM VM.

**Sitting 8 - Atomic Red Team and Defender lab mode, 1-1.5 h (A17, A18).** Runbook 09 on the
victim, in the new order: Tamper Protection off (GUI), path exclusion for `C:\AtomicRedTeam`,
then the NAT window (modules, atomics downloaded inside the excluded folder), NAT off, the
lab-mode script carried in through `~/xfer/` from a powered-on SIEM VM, the script (real-time
protection off), then the revert check. Ends with: victim `S20-atomic-ready`. Bring back:
atomics commit, Invoke-AtomicRedTeam and powershell-yaml versions, Defender `AMProductVersion`
and `AMEngineVersion`, snapshot dates for all snapshots so far; whether Defender quarantined
anything during the atomics download even with the exclusion in place; whether real-time
protection was still off after the revert.

**Sitting 9 - field check, last, 1-1.5 h.** Runbook 11 sections 1 and 8, once per SIEM: revert
the victim to `S20-atomic-ready`, start only that SIEM's agent, run `whoami`, the `reg add` and
one failed `runas`, export Sysmon 1, Sysmon 13 and Security 4625 for the window. In the Splunk
`run.yaml`, set `siem_licence` to `enterprise-trial` (A13), or `free` if the trial has ended; it
is required for Splunk and null for the other two. Ends with: the victim reverted to
`S20-atomic-ready` after each SIEM; SIEM VMs not reverted until the export is on the host. Bring
back: `inbox/_fieldcheck/wazuh/`, `inbox/_fieldcheck/splunk/` and `inbox/_fieldcheck/elastic/`,
each with `run.yaml` and `events.json`; say in chat which ones are there and whether a filter
had to be widened.

#### Open points for Phase 2b and Phase 3

- Closed by A17: `-ShowDetailsBrief` output reaches the host through the `~/xfer/` route
  (runbook 09, step 4); no decision needed at the start of Phase 3.
- Closed by A13: the Splunk licence is the Enterprise trial from the install date, converting to
  Free (risk R3). Open consequence: the trial length is to be read in the Splunk docs (runbook
  07 marks it VERIFY); once the install date and expiry are in `versions.md`, Phases 3-5 plan the
  Splunk runs inside the trial window.
- Phase 2b: add the Wazuh VM's and Kali's login user names (reported in sitting 1) to the
  sanitizer user allowlist with tests (A16).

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

### Phase 2a follow-up report (2026-11-11)

```
Built: owner amendments A13-A19 written into PLAN.md (D5, D10, D12, D14, D16, D18, Phase 2 scope, R3, changelog) and CLAUDE.md (sections 1, 5, 7); run schema field `siem_licence` (`enterprise-trial` or `free`, required for Splunk, null or absent otherwise) with `lab/run.yaml.example` updated; `hasker` on the sanitizer user allowlist; runbooks 00-03, 05-07 and 09-11 and versions.md reworked (Splunk install section, Elastic clone verification, hostnames and VMware names, victim step order, OpenSSH client check and the `~/xfer/` transfer route, Defender order, ISOs, no VMware-window screenshots); sitting checklist 0-9 rewritten
Tests added: 19 (917 -> 936 in the full suite): run schema licence rules 15 (valid trial and free, optional outside Splunk, missing or unknown licence refused for Splunk, licence refused for Wazuh and Elastic, example carries the field), policy allowlist 3 (`hasker`, case-insensitive, near-miss refused), sanitizer 1 (a Splunk run keeps `siem_licence` through the sanitizer); the planted-value test now also covers the new field
Real coverage: 99.94% (full gate on commit 7fbfc3d, Windows 3.13.14 and WSL 3.14.4, 936 passed on both)
Known gaps: Phase 2 is still not done; every owner lab task is pending and no runbook command has run in a real VM; the new Splunk install, clone-check, LVM, OpenSSH client and `scp` transfer steps are untested (VERIFY markers per runbook now: 00 0, 01 4, 02 0, 03 3, 04 2, 05 6, 06 5, 07 11, 08 6, 09 3, 10 3, 11 3 = 46, up from 35); the Splunk trial length is not stated anywhere and must be read from the Splunk docs (07, step 1.6); the dates of `before-soc-home-lab` and `base-os-installed` are not reported, and which VMs hold `base-os-installed` is recorded only as "the new VMs"; the Wazuh VM's and Kali's login names are not yet in the sanitizer allowlist (Phase 2b); the transfer route assumes an SSH server on whichever SIEM VM is powered on, untested on the Wazuh OVA; `src/soclab/__main__.py` 0% (subprocess only)
Deviations from PLAN.md: none (A13-A19 are accepted owner amendments, changelog entry "2026-11-11: owner amendments A13-A19 from the pre-lab inspection, accepted"). Interpretation choices inside them: `siem_licence` values are `enterprise-trial` and `free` only; Splunk CLI commands in runbook 07 run as `sudo -u splunk` so no root-owned files appear under /opt/splunk; the atomics zip is downloaded and unpacked inside the excluded `C:\AtomicRedTeam\download`; the lab CA reaches the victim through the Elastic VM's `~/xfer/`
```
