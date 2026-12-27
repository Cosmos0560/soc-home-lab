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

### Phase 2b: owner lab tasks (sittings 0-9)

Phase 2 is split (owner decision, 2026-11-11): Phase 2a (this session) built everything that needs
no lab evidence; Phase 2b processes the owner's lab feedback and evidence and closes the phase.

State on 2026-12-26: sittings 0-9 are done (owner report). The owner ran runbooks 01-11 step by step with
an advisor, and gave the corrections that are now in the runbooks. The text of each sitting below is the
plan as it was written; the values are in `docs/lab/versions.md`. The time each sitting took is not
reported, except for sitting 1.

Asked for below but not reported by the owner, and therefore open by name (the owner accepted "not
reported" for closing the phase):
- [ ] Sitting 1: the boot time of the Splunk and Elastic VMs with NAT disconnected (both boot and answer
      over SSH; the time was not measured).
- [ ] Sitting 2: the `Get-TimeZone` line of the victim.
- [ ] Sitting 3: that `~/xfer/` is gone on each SIEM VM.
- [ ] Sittings 7 and 8: "hashes equal" for the files transferred there; the host-key fingerprint match for
      the Wazuh and Elastic VMs.
- [ ] Sitting 4: the Elastic VM's interface names; `sysctl vm.swappiness`; the `Prompt` line.
- [ ] Sitting 6: the results of the "nothing is left" and "nothing else exists" checks; whether 10.6.2.5
      was the newest release that day.
- [ ] Sitting 7: the `data_stream.dataset` values in Discover (the field check shows only
      `windows.sysmon_operational` and `system.security`); any channel that did not arrive.
- [ ] Sitting 9: whether an export filter had to be widened.
- [ ] Event 13 for a Run key write in a SIEM export (Phase 3, T1547.001).

Closed afterwards on 2026-12-26 from the owner's notes (owner report; the values are in
`docs/lab/versions.md`, "Values reported after the Phase 2 report"):
- [x] Sitting 3: B1; "hashes equal" for the two victim scripts; the Splunk VM's fingerprint match.
- [x] Sitting 4: the clone check (step 1a) and the `vgs` free space.
- [x] Sitting 6: the Splunk checksum; the seed file.
- [x] Sitting 8: Defender quarantined nothing during the atomics download.

#### Owner's Phase 2 lab checklist, in execution order

Revised on 2026-11-12 for the owner amendments A13-A25, which replace the A13-A19 of 2026-11-11
(PLAN.md changelog). Every sitting except 5 changed. Lab facts the owner reported before sitting 1
are in `docs/lab/versions.md`. Revised again on 2026-11-14 after the owner's report of sitting 1
(owner decisions S1-1..S1-6, PLAN.md changelog): sitting 1 is done except for the items listed
under it. Total: about 17-21 h over ten sittings (sitting 1 took about 4.5 h instead of 2-2.5 h).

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
  `before-soc-home-lab`, `splunk-free-ready` and `base-os-installed` stay as they are (not D12
  snapshots; no runbook reverts to them).
- Files that must cross into or out of the victim go through the powered-on SIEM VM's `~/xfer/`
  folder (runbook 03, section B2; A23). The victim never runs a server; delete `~/xfer/` after
  every transfer.
- NIC rules (A21, as built in sitting 1): the first adapter ("Network Adapter") is NAT with DHCP,
  connected only in an update window (VM -> Removable Devices -> Network Adapter -> Connect or
  Disconnect); the second adapter is VMnet10, static, no gateway. The Ubuntu VMs stay on 24.04.x:
  never run `do-release-upgrade` (A22).
- Small configuration files are typed as `printf '%s\n' 'line' 'line' ...` or as one-line
  flow-style YAML, never as heredocs or multi-line indented YAML (S1-6).
- On Kali, all lab work is done as the account `kali` (S1-4).
- The Splunk VM's `ufw` rules are never widened (A15): Splunk Free has no login.

**Sitting 0 - host only, 15 minutes (Phase 1 task): done.** Write `.local/denylist.txt` on
the host (host account names, your real name if it is not the public one, home Wi-Fi name, home
LAN prefix, public IP), and add any VMware display name that contains an earlier course name
(A18), the victim's current computer name and its login account name. Do not add 192.168.35.0/24:
it is VMware's NAT network, not the home LAN (A21). Bring back: nothing (never share its
content); say in chat that it exists. Run `python -m soclab check` once afterwards.

**Sitting 1 - lab network, Splunk firewall, Kali: done on 2026-11-14, about 4.5 h including
troubleshooting (A15, A18, A19, A21, A24, A25; S1-1..S1-6).** Done, as reported by the owner
(details in `docs/lab/versions.md`, "Sitting 1"):
- [x] Bring-back values of the Wazuh VM and Kali (runbook 01, section 0): `wazuh-server` /
      `wazuh-user` on Amazon Linux 2023 with systemd-networkd; Kali 2026.2 with NetworkManager.
- [x] VMnet10 created; second adapter added and static addresses set on the victim (.10), the
      Wazuh VM (.20, S1-2), the Splunk VM (.30) and Kali (.50).
- [x] The host is not reachable from the victim (S1-1); the isolation check on the victim; the
      ping rows host to .20 and .30, Kali to .20 and .30, victim to .30.
- [x] Runbook 07, section 1: the five `ufw` rules on the Splunk VM; Splunk Web answers from the
      host on 10.10.56.30 and not on the NAT address.
- [x] Kali: renamed to `kali`, lab account `kali` (S1-4), netexec 1.5.1, 6 GB kept (S1-5).
- [x] Installer ISOs disconnected on the victim and on Kali.

Open after sitting 1, answered on 2026-12-26 (values in `docs/lab/versions.md`):
- [x] Installer ISOs: "Connect at power on" is off on all five VMs (the victim, Splunk and Elastic drives
      still name an ISO image).
- [x] Snapshots: Kali `K10-ready` taken; working snapshot `tmp-sitting1-net` kept on Kali, the victim,
      Splunk and Wazuh.
- [x] Display names confirmed.
- [x] From the victim: ports 8000 and 8089 on the Splunk VM closed.
- [x] The no-route check on the four Linux VMs; the Splunk and Elastic VMs boot with NAT disconnected.
- [x] Hardware compatibility, pre-project snapshot dates and Kali's vCPU count.

**Sitting 2 - victim part A, 2-2.5 h (Windows Update is the long part; A20, A24): done.** Runbook 03
part A on the victim, in this order: time sync (host), rename to `win10-victim`, create
`labadmin` and `labuser` and sign in as `labadmin` (check with `whoami`), only then remove the
original account and profile, Windows Update in a NAT window while the VM still has its original
RAM, then RAM to exactly 6 GB (6144 MB) and 2-4 vCPU (sitting 1 already reported 6144 MB and
4 vCPU: check only), the UTC time zone (required), check that the installer ISO is disconnected.
Start with the open items of sitting 1 above. Ends with: victim `S00-clean-os`. Bring back: the Windows
build (runbook 03, step A8) and the `Get-TimeZone` line showing `UTC`.

**Sitting 3 - victim part B and Sysmon, 1.5-2 h (A23): done.** Power on the Splunk VM for the file
transfers (on VMnet10 and behind `ufw` since sitting 1; check `systemctl is-active ssh`; its lab
user is `hasker`). Runbook 03 part B: B1 OpenSSH client present and no server (VERIFY), B2 move
the two scripts in through `~/xfer/` (SHA-256 hashes equal on host and victim, `~/xfer/`
deleted), audit policy, script block logging, the SMB firewall rule from Kali only,
`net accounts /lockoutthreshold:0`. Then runbook 04 (sysmon-modular commit, Sysmon install, event
check). Then the SMB connect check from Kali (runbook 01, section 5). Ends with: victim working
snapshot. Bring back: B1 result (client installed? server absent?), whether the two hashes
matched and whether the first `scp` host-key fingerprint matched; the full `net accounts` output;
Sysmon version; sysmon-modular commit, `sysmonconfig.xml` sha256 and licence name; whether
`lsass` is in a ProcessAccess include; the SMB check result.

**Sitting 4 - Elastic VM part 1, 1.5-2 h (A17, A22, A24): done.** Runbook 05 steps 1a-1f and 2-4:
verify the clone against the Splunk VM (machine-id, SSH host key fingerprints, MAC addresses, no
old hostname in `/etc/hosts`, nothing under `/opt`, no `splunk` user or group, root LV size); the
VMnet10 NIC with static 10.10.56.40 and the ping rows for .40; UTC and time sync confirmed; the
volume-group check (extend only if `VFree` is above zero); swap kept with `vm.swappiness=1`;
`Prompt=never`; SSH rules for the host and the victim; Docker Engine from Docker's apt repository
(NAT window, with the 24.04 security updates); `vm.max_map_count`; copy the templates (as
`hasker`). Ends with: Elastic working snapshot. Bring back: "equal" or "differ" for each pair in
step 1a; the `df -h /` size line and the `vgs` free space; the ping rows for .40; `sysctl
vm.swappiness`; the `Prompt` line; the Docker Engine version and any difference from Docker's
current install page.

**Sitting 5 - Elastic VM part 2, 1-1.5 h: done.** Runbook 05 steps 5-11: fill `.env` (VM only),
`docker compose up -d`, health, bindings, memory lock, image digests, TLS check from the host
browser, Kibana in UTC, Windows and System integration assets and prebuilt rules (NAT window),
the Agent API key into your password manager. Ends with: Elastic working snapshot. Bring back:
`STACK_VERSION`, both image digests, the `mlockall` result, the `ss` binding lines.

**Sitting 6 - Splunk reinstall, then Wazuh, 2.5-3 h (A14, A15, A22): done.** Starts with the
Splunk reinstall, runbook 07 sections 2-11 on the Splunk VM (section 1 was done in sitting 1;
check `sudo ufw status verbose` first): remove Splunk 9.3.0 and check that nothing is left;
in a NAT window apply the 24.04 security updates, download the current Splunk Enterprise for
Linux from splunk.com (your own account) and verify the checksum Splunk publishes; install as
the dedicated `splunk` user; admin account through `user-seed.conf` at first start, then the
check that the seed file is gone; boot-start with systemd; NAT off; the Free licence group at
once and instrumentation off; host name check (`splunk-server`), UTC, `Prompt=never`; the
`soclab` index; receiving port 9997 and the port checks from the host and from the victim (the
victim powered on); the two add-ons (Splunkbase); Splunk Web in UTC; the check that nothing
besides this project's apps and the `soclab` index exists. If you decide to stay on 9.3.0
instead, say so in chat before this sitting. Then the Wazuh VM (its static address 10.10.56.20
exists since sitting 1, S1-2): runbook 08 (the Wazuh indexer, dashboard and API passwords first;
the operating system password was already replaced in sitting 1; UTC, dashboard UTC,
`logall_json`, `jq`). Ends with: working snapshots of both. Bring back: the Splunk version;
whether the checksum matched; "licence group: Free"; whether the seed file was gone; that
`splunkd` runs as `splunk`, not root; the six port results (True or False); both add-on versions;
anything unexpected from the "nothing is left" and "nothing else exists" checks, by name only if
the name is not private; `wazuh-control info` output. Never the admin password.

**Sitting 7 - agents, 1.5-2 h (A16, A23): done.** Runbook 06 on the victim, one SIEM VM powered on at a
time, which is also the transfer host for that agent's files: Wazuh agent (five localfile
channels; `agent-localfile.xml` through `~/xfer/`), Splunk Universal Forwarder (first choose the
version: its system requirements list Windows 10 and it is supported with the installed indexer
version, both VERIFY steps; then the `soclab_inputs` app; `inputs.conf` and
`outputs.conf.example` through `~/xfer/`), Elastic Agent standalone (the template and
`lab-ca.crt` through `~/xfer/`, API key); each checked in its SIEM, then set to Manual and
stopped. Ends with: victim `S10-telemetry`; `SIEM-ready` for each SIEM VM whose ingestion works;
delete the working snapshots that these replace. Bring back: the three agent versions and the
one-line reason for the forwarder version; the Elastic `data_stream.dataset` values seen in
Discover; any channel that did not arrive; "hashes equal" for every transferred file; that
`~/xfer/` is gone on each SIEM VM.

**Sitting 8 - Atomic Red Team and Defender lab mode, 1-1.5 h (A23, A24): done.** Runbook 09 on the
victim, in this order: Tamper Protection off (GUI), path exclusion for `C:\AtomicRedTeam`, then
the NAT window (modules, atomics downloaded inside the excluded folder), NAT off, the lab-mode
script carried in through `~/xfer/` from a powered-on SIEM VM, the script (real-time protection
off), then the revert check. Ends with: victim `S20-atomic-ready`. Bring back: atomics commit,
Invoke-AtomicRedTeam and powershell-yaml versions, Defender `AMProductVersion` and
`AMEngineVersion`, snapshot dates for all snapshots so far; whether Defender quarantined anything
during the atomics download even with the exclusion in place; whether real-time protection was
still off after the revert.

**Sitting 9 - field check, last, 1-1.5 h: done.** Runbook 11 sections 1 and 8, once per SIEM: revert
the victim to `S20-atomic-ready`, start only that SIEM's agent, run `whoami`, the `reg add` and
one failed `runas`, export Sysmon 1, Sysmon 13 and Security 4625 for the window. `run.yaml` has
no licence field (A14). No screenshot of the VMware window (A25; the field check needs no
screenshots at all). Ends with: the victim reverted to `S20-atomic-ready` after each SIEM; SIEM
VMs not reverted until the export is on the host. Bring back: `inbox/_fieldcheck/wazuh/`,
`inbox/_fieldcheck/splunk/` and `inbox/_fieldcheck/elastic/`, each with `run.yaml` and
`events.json`; say in chat which ones are there and whether a filter had to be widened.

#### Open points for Phase 2b and Phase 3

- Closed by A23: `-ShowDetailsBrief` output reaches the host through the `~/xfer/` route
  (runbook 09, step 4); no decision needed at the start of Phase 3.
- Closed by A14: Splunk runs with the Free licence for the whole project (risk R3), so no Splunk
  run has to be scheduled inside a trial window. Consequence for Phase 6: the README Limitations
  state that Splunk Free has no alerts and no authentication (T13).
- Closed in Phase 2b-1 (2026-11-14, S1-2): the Wazuh OVA's static-address recipe is in runbook
  01, section 4 (systemd-networkd), and was run in sitting 1.
- Closed in Phase 2b-1 (S1-3): `wazuh-server`, `kali` (hosts) and `wazuh-user`, `kali` (users)
  are on the sanitizer allowlist with tests; the placeholder `wazuh` is gone.
- Accepted by the owner on 2026-11-14 (PLAN.md changelog): the adapter order as built
  (first adapter NAT, second VMnet10) against A21's numbering; the placeholder for the Splunk
  VM's NAT address in runbook 07, section 1.
- Closed in Phase 2b-2 (2026-12-26): Splunk was reinstalled as 10.6.2.5, so the 9.3.0 alternative of A14
  no longer applies.
- For Phase 3: the Wazuh passwords are rotated when the Wazuh `SIEM-ready` snapshot is retaken; event 13
  for a Run key write must be shown in an export before T1547.001 relies on it; account lockout is off
  on the victim, so event 4740 never occurs.
- For the owner to note: with S1-5 the T1110.001 scenario is 20 GB of 32 GB (victim 6, SIEM 8,
  Kali 6); lower Kali to 4 GB if the host becomes slow. The other scenarios are 14 GB (PLAN.md
  D11).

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

Superseded on 2026-11-12: the A-numbers in this report are the old A13-A19; the `siem_licence` field and
its tests were removed again and the host names are kept (see the second follow-up report below).

```
Built: owner amendments A13-A19 written into PLAN.md (D5, D10, D12, D14, D16, D18, Phase 2 scope, R3, changelog) and CLAUDE.md (sections 1, 5, 7); run schema field `siem_licence` (`enterprise-trial` or `free`, required for Splunk, null or absent otherwise) with `lab/run.yaml.example` updated; `hasker` on the sanitizer user allowlist; runbooks 00-03, 05-07 and 09-11 and versions.md reworked (Splunk install section, Elastic clone verification, hostnames and VMware names, victim step order, OpenSSH client check and the `~/xfer/` transfer route, Defender order, ISOs, no VMware-window screenshots); sitting checklist 0-9 rewritten
Tests added: 19 (917 -> 936 in the full suite): run schema licence rules 15 (valid trial and free, optional outside Splunk, missing or unknown licence refused for Splunk, licence refused for Wazuh and Elastic, example carries the field), policy allowlist 3 (`hasker`, case-insensitive, near-miss refused), sanitizer 1 (a Splunk run keeps `siem_licence` through the sanitizer); the planted-value test now also covers the new field
Real coverage: 99.94% (full gate on commit 7fbfc3d, Windows 3.13.14 and WSL 3.14.4, 936 passed on both)
Known gaps: Phase 2 is still not done; every owner lab task is pending and no runbook command has run in a real VM; the new Splunk install, clone-check, LVM, OpenSSH client and `scp` transfer steps are untested (VERIFY markers per runbook now: 00 0, 01 4, 02 0, 03 3, 04 2, 05 6, 06 5, 07 11, 08 6, 09 3, 10 3, 11 3 = 46, up from 35); the Splunk trial length is not stated anywhere and must be read from the Splunk docs (07, step 1.6); the dates of `before-soc-home-lab` and `base-os-installed` are not reported, and which VMs hold `base-os-installed` is recorded only as "the new VMs"; the Wazuh VM's and Kali's login names are not yet in the sanitizer allowlist (Phase 2b); the transfer route assumes an SSH server on whichever SIEM VM is powered on, untested on the Wazuh OVA; `src/soclab/__main__.py` 0% (subprocess only)
Deviations from PLAN.md: none (A13-A19 are accepted owner amendments, changelog entry "2026-11-11: owner amendments A13-A19 from the pre-lab inspection, accepted"). Interpretation choices inside them: `siem_licence` values are `enterprise-trial` and `free` only; Splunk CLI commands in runbook 07 run as `sudo -u splunk` so no root-owned files appear under /opt/splunk; the atomics zip is downloaded and unpacked inside the excluded `C:\AtomicRedTeam\download`; the lab CA reaches the victim through the Elastic VM's `~/xfer/`
```

### Phase 2a follow-up report, second revision (2026-11-12)

```
Built: owner amendments A13-A25 written into PLAN.md (D5, D10, D11, D12, D14, D15, D16, D18, threat-model row T13, Section 3, Phase 2 scope and owner checklist, R3, changelog) and CLAUDE.md (section 5, section 7), replacing the A13-A19 of 2026-11-11 in place (owner decision in chat); `siem_licence` removed from the run schema, `lab/run.yaml.example` and the tests; sanitizer host allowlist now `splunk-server` and `elastic-siem` instead of `splunk` and `elastic`; runbook 07 rewritten (firewall first, removal of Splunk 9.3.0, reinstall with `user-seed.conf`, Free licence group, instrumentation off, port checks from host and victim, `Prompt=never`); runbook 05 step 1 rewritten (clone verification incl. `/opt` and the `splunk` account, network, disk check, swappiness, `Prompt=never`); runbook 01 (section 0 bring-back values, NIC rules, display-name check instead of renames, `optional: true` boot check, Wazuh static address deferred); runbooks 00, 02, 03, 06, 08, 09, 10, 11 and versions.md updated (6 GB victim, 3 GB Kali, UF version choice, no host renames on Wazuh and Kali, lab-fact tables); sitting checklist 0-9 and open points rewritten
Tests added: 5 new cases, 16 removed, net -11 (936 -> 925 in the full suite): added to the policy allowlist test `splunk-server` and `Elastic-SIEM` allowed, `splunk`, `elastic` and `splunk-server2` refused; removed with the `siem_licence` field (owner decision) its 15 run-schema cases and the 1 sanitizer case
Real coverage: 99.94% (full gate on commit e38fabc, Windows 3.13.14 and WSL 3.14.4, 925 passed on both)
Known gaps: Phase 2 is still not done; every owner lab task is pending and no runbook command has run in a real VM; the new steps are untested and their documentation URLs were written without network access (Splunk removal and reinstall, `user-seed.conf`, licence-group switch, `ufw` rules, `Test-NetConnection` checks, swappiness, `Prompt=never`, netplan `optional`); no automated test checks the T13 firewall rules in runbook 07 (the runbook lint checks only labels, VERIFY text, links and sources); the Wazuh OVA has no static-address recipe until its `/etc/os-release` is reported, so 10.10.56.20 does not exist before Phase 2b; the allowlist still carries the placeholder host names `wazuh` and `kali`, and the Wazuh VM's and Kali's login users are missing; with A20 the T1110.001 scenario is 17 GB, 1 GB over the 16 GB budget of the first draft; the checklist's sittings add up to about 14-19 h while PLAN.md Phase 2 still says 6-8 h of owner lab time (not changed, no amendment covers it); hardware compatibility is reported only for the Wazuh OVA, and the pre-project snapshot dates are not reported; `src/soclab/__main__.py` 0% (subprocess only); VERIFY markers per runbook: 00 0, 01 5, 02 0, 03 3, 04 2, 05 7, 06 7, 07 16, 08 6, 09 3, 10 3, 11 3 = 55, up from 46 (01 +1, 05 +1, 06 +2, 07 +5)
Deviations from PLAN.md: none (A13-A25 are accepted owner amendments, changelog entry "2026-11-12"). Two points were decided by the owner in chat because the brief collided with the committed A13-A19: the new numbers replace the old ones in place, and the `siem_licence` field is removed. Interpretation choices inside the amendments: runbook 07 section 1 (`ufw`) is done in sitting 1, before the reinstall, because the VM runs Splunk Free without a login today and is the transfer host of sitting 3; `ufw reset` precedes the rules so nothing from the earlier course stays; the `.tgz` package is the documented path (a `.deb` found in the old install is purged); the seed file is written with an editor, never on a command line; runbooks 08 and 10 no longer rename the Wazuh VM and Kali; Kali keeps 2 vCPU; the Wazuh VM gets only its adapters in sitting 1 and its address at the start of sitting 6
```

### Phase 2b-1 report (2026-11-14)

Owner lab report of sitting 1 (lab network) recorded; nothing ran in the lab from this session.
Phase 2 stays in progress.

```
Built: owner decisions S1-1..S1-6 in PLAN.md (D10, D11, D18, threat-model row T8, Section 3, Phase 2 scope, checklist and owner time, Section 5, changelog entry "2026-11-14: owner lab report, sitting 1"); sanitizer allowlist hosts `wazuh-server` and `kali` (placeholder `wazuh` removed), users `wazuh-user` and `kali`; runbook 01 rewritten to the four recipes that worked (victim `New-NetIPAddress` on `Ethernet1`, Splunk one-line netplan file, Kali `nmcli`, Wazuh OVA systemd-networkd), the host reachability check with the conditional block rule (S1-1), the isolation check, the ping table with the sitting 1 results and the TTL 127 note; runbook 07 section 1 as run (no reset, interactive `ufw enable`, host checks) and a new lint in `soclab check` that pins its five T13 rules; runbook 05 step 1b (same netplan pattern), 08 (address already set, `wazuh-server` / `wazuh-user`), 10 (6 GB, host name and lab account `kali`, netexec 1.5.1), 00 and 02; the one typed heredoc left in the runbooks (11, Elastic query file) replaced by `printf` lines (S1-6); "Network Adapter 2 (NAT)" replaced by "the NAT adapter" in runbooks 03, 04, 06, 07, 09 and `lab/victim/defender-lab-mode.ps1`; `docs/lab/versions.md` filled with the sitting 1 facts; sitting checklist revised (sitting 1 done on 2026-11-14 except its listed open items)
Tests added: 27 (925 -> 952 in the full suite): policy allowlist 10 (`Kali`, `wazuh-server`, `Wazuh-Server`, `wazuh-user`, `WAZUH-USER` allowed; `wazuh`, `wazuh-server2`, `wazuh-users`, `kali2`, `kali-user` refused); Splunk firewall lint 17 (the five rules pass, section 1 as last section, each of the five rules missing, five wider or malformed allow rules refused, default deny required, rules outside section 1 do not count, missing section 1, the set check applies it to runbook 07, and runbook 07 in this repository lists exactly the five rules)
Real coverage: 99.94% (full gate on commit 351d1ae, Windows 3.13.14 and WSL 3.14.4, 952 passed on both)
Known gaps: Phase 2 is not done; sittings 2-9 are pending and sitting 0 (`.local/denylist.txt`) is still not confirmed. Open from sitting 1: installer ISOs on the Splunk and Elastic VMs (Wazuh not reported); `K10-ready` and the working snapshots; "display names confirmed"; the victim-side check that 8000 and 8089 on the Splunk VM are closed (only the host side was reported); the boot check for `optional: true`; the no-route check on the Linux VMs; inbound-to-victim and .40 ping rows; hardware compatibility of the victim, Splunk and Elastic VMs; pre-project snapshot dates; Kali's vCPU count. Not verified as run: the command that appends `[Link]` / `RequiredForOnline=no` to the Wazuh VM's `20-eth0.network` (the report gave the resulting lines, not the command; the runbook shows the S1-6 `printf` form and says so); the exact `ufw allow` lines (the report gave the rules, the runbook keeps its `from ... to any port ... proto tcp` form); how the `kali` account was created and how `/etc/hosts` was edited on Kali (described in prose, no command); the Elastic VM's netplan line uses `NAT_IF` / `LAB_IF` until its interface names are read; the `printf` form of the runbook 11 query file has never been run. The firewall lint checks the runbook text, not the VM. `src/soclab/__main__.py` 0% (subprocess only). VERIFY markers per runbook: 00 0, 01 2, 02 0, 03 3, 04 2, 05 7, 06 7, 07 15, 08 6, 09 3, 10 2, 11 3 = 50, down from 55 (01 -3: adapter name, netplan syntax and the Wazuh OVA's operating system resolved by sitting 1, leaving the display-name menu and the `optional: true` boot effect, both not reported; 07 -1: `ufw` syntax; 10 -1: netexec package name)
Deviations from PLAN.md: two, awaiting acceptance (PLAN.md changelog, 2026-11-14): (1) adapter order as built: on every VM configured in sitting 1 the first adapter is NAT and the second is VMnet10, the reverse of A21's "NIC 1 on VMnet10, NIC 2 on NAT"; D10, Section 3, the runbooks and the Defender script's message were reworded to "the NAT adapter"; (2) runbook 07's host check against the Splunk VM's NAT address uses a placeholder instead of the address the owner typed, because A21 says NAT addresses are not recorded. S1-1..S1-6 are accepted owner decisions, not deviations. Interpretation choices inside them: the firewall test was built as a `soclab check` lint plus tests rather than a test alone; the PLAN.md owner time is "about 17-21 h" (sitting 0 at 0.25 h, sitting 1 at its real 4.5 h, sittings 2-9 as planned) and the Section 5 total became "about 30-39 h"; Kali's vCPU is recorded as "not reported"; `Set-NetIPInterface -Dhcp Disabled` was dropped from the victim recipe because it was not in the command that worked
```

Both deviations were accepted by the owner on 2026-11-14 (PLAN.md D10 and changelog updated). Phase 2
remains in progress.

### Phase 2b-2 report, Phase 2 done (2026-12-26)

Exit criteria (PLAN.md, Phase 2): the gate is green; the owner confirmed that runbooks 01-11 ran, with the
corrections in the runbooks and the deviations in the changelog; `versions.md` is complete, with "not
reported" accepted by the owner for missing values; the field checks of all three SIEMs are sanitized in
`evidence/_fieldcheck/`. Nothing ran in the lab from this session; every lab fact is owner report.

```
Built: three sanitized field checks (Wazuh 17 events, Splunk 13, Elastic 18) with MANIFEST.yaml and docs/lab/field-check.md (the real field names per SIEM); sanitizer fixes found on the first real exports (identifiers after literal JSON escapes, two allowed names redacted by mistake, a second residue check built from the input's own identifiers, more host, user and process GUID fields); an evidence step in `soclab check` (listed, sha256, size limits; brought forward from Phase 4); versions.md filled for sittings 2-9; the Elastic compose template equal to the file on the VM; runbooks 00-11 corrected from the owner's report; sitting checklist closed
Tests added: 139 (952 -> 1091 in the full suite): sanitizer, hygiene and policy 112, field-check evidence 10, evidence manifest and limits 14, compose template 3
Real coverage: 99.94% (full gate on commit 347277b, Windows 3.13.14 and WSL 3.14.4, 1091 passed on both)
Known gaps: no SIEM export proves Sysmon event 13 for a Run key write (the field checks used a key that the Sysmon configuration does not log; open for T1547.001 in Phase 3); the values the owner did not report are listed by name under "Phase 2b: owner lab tasks"; commands that the owner described in words are written by Claude and were not run in that form (07: the port loop and the user-prefs.conf path and setting name; 04 and 06: the checks for an older Sysmon or Wazuh agent and the forwarder password reset; 05: the ufw and NTP commands; 10: the NTP command); the Wazuh field check ran in an elevated window, the other two did not; S00-clean-os and earlier victim snapshots still contain an old Wazuh agent; the Wazuh passwords are rotated in Phase 3; account lockout is off on the victim, so event 4740 never occurs; `src/soclab/__main__.py` 0% (subprocess only); VERIFY markers per runbook: 00 0, 01 1, 02 0, 03 3, 04 1, 05 4, 06 2, 07 8, 08 5, 09 2, 10 2, 11 1 = 29, down from 50, plus one inside a paragraph of 11 (alerts index)
Deviations from PLAN.md: ten, awaiting acceptance (PLAN.md changelog, 2026-12-26): lab mode applied again at every run (D16); event 13 not proven for a Run key; a third victim adapter, removed before the field checks; tmp-sitting1-net kept, siem-ready in lower case, before-soc-home-lab gone on the Splunk VM; three CD/DVD drives still name an ISO image, not connected; two compose changes; NTP off on Kali and the Elastic VM; the evidence check brought forward from Phase 4; the sanitizer changes to D18; values recorded as "not reported"
```

Redactions per SIEM (type and count): Wazuh: dropped_field 17, process_guid 96, sid 4. Splunk:
process_guid 83, profile_path 12, sid 3. Elastic: dropped_field 90, ip 54, process_guid 62,
profile_path 8, sid 29. The three `run.yaml` files: none.

All ten deviations were accepted by the owner on 2026-12-26 (PLAN.md status line, D16 and changelog
updated). The owner extended deviation 7: NTP is off and VMware time sync is on for all four Linux VMs
(Kali, Elastic, Splunk and Wazuh), not only for Kali and the Elastic VM. The owner also reported some of
the missing values; the list under "Phase 2b: owner lab tasks" shows what is closed and what stays open.
The report above is kept as it was written.

### Phase 3a report (2026-12-26): detection content committed, owner lab tasks open

Phase 3 is **not** done. The content is committed; nothing has run in the lab. Every outcome in
`mapping/mapping.yaml` is `not-run`, and no rule has been loaded by a real SIEM yet.

```
Built: decisions P3-1 to P3-6; 13 Sigma rules; pipelines/splunk-lab.yml and elastic-lab.yml; `python -m soclab convert` with 25 committed queries (13 Splunk, 12 Elastic, 1 unsupported), a Splunk app of 13 saved searches, an Elastic import file of 12 disabled rules and a manifest; 13 Wazuh rules (100110-100172); the mapping of all seven techniques; seven procedures; docs/incidents/TEMPLATE.md; lab/elastic/build_query.py; runbooks 08, 09 and 11 corrected; runbook 12; five more steps in `soclab check` (references, sigma rules, conversions, wazuh rules, fields)
Tests added: 290 (1091 -> 1381 in the full suite): Sigma metadata, tags and the offline sigma check; conversion drift, version mismatch, unsupported; every converted query and every Wazuh rule condition on synthetic events; Lucene regular expressions (length, open ends, reserved characters); the Elastic export; field proof; Wazuh structure; mapping references in both directions; procedures and template; the query script; the numbers in runbook 12; the T1136.001 test account in the sanitizer
Real coverage: 99.93% (full gate on commit 5771073, Windows 3.13.14 and WSL 3.14.4, 1381 passed on both)
Known gaps: no lab run yet; nine fields or logs in Splunk and Elastic and three in Wazuh are unproven (table below); Elastic has no conversion of the burst rule, only a threshold rule made by hand; Elastic alerts of the project carry the ATT&CK ID only as a tag, without a threat block; Splunk's fixed 5-minute slots can split a burst of 10 to 18 failures; Wazuh process rules miss a program without a version resource; Elastic's prebuilt rules are disabled, so its builtin_alerts say nothing; lsass access with an unusual access mask is missed in all three SIEMs; the synthetic events and the small evaluators in tests/ show that a query says what its rule means, not that a SIEM behaves that way; `src/soclab/__main__.py` 0% (subprocess only)
Deviations from PLAN.md: eight, awaiting acceptance (PLAN.md changelog, "Phase 3a deviations"): more `soclab check` steps; listed unproven fields do not fail the check; Provider_Name mapped to Name in Splunk; several stock parents and raised levels in the Wazuh rules; Wazuh process rules match originalFileName only; 10-minute threshold window in Elastic; 20 minutes added to the alert export window; Elastic prebuilt rules stay disabled
```

**Open owner lab tasks, in this order** (runbook 12):

1. Wazuh: rotate the indexer and API passwords (section 1).
2. Wazuh: list the stock files that use the same parents; report any file beyond the four expected ones
   (section 2).
3. Wazuh: install `soc_lab_rules.xml`, run `wazuh-analysisd -t`, restart; paste the result (section 2).
4. Splunk: install the app (section 3).
5. Elastic: import and enable the 12 rules, then create the T1110.001 threshold rule by hand (section 4).
6. Retake the three `siem-ready` snapshots; report the dates (section 5).
7. Smoke run T1136.001 on Wazuh, Splunk and Elastic, with exports, screenshots and `run.yaml` in
   `inbox/t1136-001-local-account/<siem>/` (section 6).

**Converted and unsupported rules** (`conversions/manifest.yaml`):

| Sigma rule | Splunk | Elastic | Wazuh rule (by hand) |
|---|---|---|---|
| `t1110_001_failed_network_logon` | converted | converted | 100110 |
| `t1110_001_failed_network_logon_burst` | converted | unsupported: Backend does not support correlation rules. | 100111 |
| `t1059_001_powershell_encoded_command` | converted | converted | 100120 |
| `t1136_001_local_account_created` | converted | converted | 100130 |
| `t1136_001_net_user_add` | converted | converted | 100131 |
| `t1547_001_run_key_set` | converted | converted | 100140 |
| `t1053_005_schtasks_create` | converted | converted | 100150 |
| `t1053_005_task_registered` | converted | converted | 100151 |
| `t1003_001_lsass_access` | converted | converted | 100160 |
| `t1003_001_comsvcs_minidump` | converted | converted | 100161 |
| `t1685_005_security_log_cleared` | converted | converted | 100170 |
| `t1685_005_system_log_cleared` | converted | converted | 100171 |
| `t1685_005_wevtutil_clear` | converted | converted | 100172 |

**Unproven fields** (`pipelines/unproven-fields.yaml`; the field checks hold the events 1, 13 and 4625):

| SIEM | Event | Fields | Rule |
|---|---|---|---|
| Splunk | Sysmon 10 | `SourceImage`, `TargetImage`, `GrantedAccess` | `t1003_001_lsass_access` |
| Splunk | System 104 | `source=XmlWinEventLog:System` | `t1685_005_system_log_cleared` |
| Elastic | Sysmon 10 | `process.executable`, `winlog.event_data.TargetImage`, `winlog.event_data.GrantedAccess` | `t1003_001_lsass_access` |
| Elastic | System 104 | `data_stream.dataset=system.system`, `winlog.channel=System` | `t1685_005_system_log_cleared` |
| Wazuh | Sysmon 10 | `sourceImage`, `targetImage`, `grantedAccess` (under `data.win.eventdata`) | 100160 |

**What only a real run can prove:**

- Wazuh: that the manager accepts the file; that a level 0 rule is tried first and then the higher
  level, which is the reason for the parents chosen (from memory, not from documentation); that no stock
  file outside the seven known ones takes an event first; that lookaheads work in its `pcre2`; on which
  of the two paths event 1102 arrives.
- Wazuh burst: whether `frequency="10"` fires on the tenth event, and whether failures that stock rule
  60204 has already reported still count for 100111. The run makes 20 failures.
- Splunk: that `source`, `Name` and the backslashes in the saved searches behave as in the ad hoc
  searches; that the app shows its 13 searches.
- Elastic: that the import accepts the file; that keyword and wildcard fields take the regular
  expressions; that `index.max_regex_length` is at its default; that overlapping look-back times create
  no duplicate alerts; that a threshold rule accepts Lucene.
- Sysmon: that the pinned configuration logs event 10 for lsass.exe with the access mask of this test,
  event 13 for the Run key, and event 1 for each program of the tests.
- T1685.005: that the agent sends 1102 and 104 after the logs have been emptied.
- T1136.001: that the sanitizer accepts events whose command line holds the public Atomic password. If
  it refuses them, no exception is added; the owner decides.
- The execution log of Invoke-AtomicRedTeam: the name of its UTC column.

**Closeness to SigmaHQ.** No rule was copied, and none was compared with SigmaHQ, because Claude cannot
reach it. The rules were written from the events and the Atomic tests. They describe common behaviour,
so SigmaHQ very likely has similar ones, and they are not claimed as new:
`t1059_001_powershell_encoded_command.yml`, `t1136_001_local_account_created.yml`,
`t1136_001_net_user_add.yml`, `t1547_001_run_key_set.yml`, `t1053_005_schtasks_create.yml`,
`t1053_005_task_registered.yml`, `t1003_001_lsass_access.yml`, `t1003_001_comsvcs_minidump.yml`,
`t1685_005_security_log_cleared.yml`, `t1685_005_system_log_cleared.yml`,
`t1685_005_wevtutil_clear.yml` and `t1110_001_failed_network_logon.yml`. If the owner finds that one is
a copy in substance, D24 applies (`related`, original authors, DRL notice).

Also changed: a comment in `lab/victim/audit-policy.ps1` now names T1685.005, so the hash of the file
differs from the copy on the victim. The commands are the same; the copy need not be replaced.

All eight deviations were accepted by the owner on 2026-12-26 (PLAN.md status line and changelog updated).
The owner also corrected the shutdown of the Elastic VM before a snapshot: `sudo poweroff` only, without
`docker compose stop`, so that the containers start by themselves at the next boot (runbooks 05 and 12).
The report above is kept as it was written.

### Phase 3 report, Phase 3 done (2026-12-27)

Exit criteria (PLAN.md, Phase 3): the gate is green; the Wazuh manager accepts the 13 rules; the Splunk app
and the Elastic rules are installed; the T1136.001 smoke run is exported from all three SIEMs. This session
changed documentation only. The lab facts are owner report; the smoke-run counts were also confirmed from
the exports.

```
Built: 13 Sigma rules, conversions (25 converted, 1 unsupported), 13 Wazuh rules, mapping for 7 techniques; all of it installed in the three SIEMs, siem-ready snapshots retaken, T1136.001 smoke run exported from Wazuh, Splunk and Elastic; runbooks 11 and 12, the T1110.001 procedure and versions.md corrected from the owner's report
Tests added: 0 in this session, 290 in Phase 3 (1091 -> 1381 in the full suite; drift, Sigma metadata, Wazuh structure, mapping, field presence)
Real coverage: 99.93% (full gate on commit 323c22f, Windows 3.13.14 and WSL 3.14.4, 1381 passed on both)
Known gaps: LSASS rule 100160 and the Splunk search "LSASS Process Opened with Memory Read Rights" also match the Wazuh agent itself (tuned at the start of Phase 5, before T1003.001 runs); the smoke run is exported but not yet committed as evidence, so every outcome in the mapping is still not-run; three stock Wazuh files (0330, 0910, 0999) that refer to the same parents are not checked: they are copied from the Wazuh VM into inbox/wazuh/ruleset/ during the Wazuh batch of Phase 4, and runbook 12 section 2 is corrected then; two code findings for Phase 4, not fixed (below); 6 of the 12 unproven field entries stay open even after this evidence (below); T1110.001 in Elastic is a threshold rule made by hand, enabled but not yet tested by a run
Deviations from PLAN.md: one new, accepted by the owner: D12, the victim was not reverted to S20-atomic-ready between the Wazuh and the Splunk smoke run (its run.yaml says so); the eight of Phase 3a were accepted on 2026-12-26
```

**Smoke run T1136.001**, `detected` in all three SIEMs. The exports (without the PNG files) were sanitized
in a temporary directory outside the repository, which is deleted; `inbox/` and `evidence/` are unchanged.

| SIEM | Confirmed from the exports | Events | Alerts | Redactions in events | Redactions in alerts |
|---|---|---|---|---|---|
| Wazuh | 100130 once, 100131 twice | 28 | 12 (9 from stock rules) | dropped_field 28, name 22, process_guid 68, profile_path 12, sid 72 | dropped_field 12, name 12, process_guid 18, profile_path 6, sid 28 |
| Splunk | one event 4720, two process events | 44 | 3 | name 29, process_guid 65, profile_path 12, sid 161 | name 8, process_guid 22, profile_path 8, sid 7 |
| Elastic | one alert and two alerts; 3 different pairs of rule and event, no duplicate | 3 | 3 | dropped_field 15, ip 9, process_guid 12, profile_path 4, sid 6 | dropped_field 15, ip 9, process_guid 12, profile_path 4, sid 6 |

The three `run.yaml` files: no redaction. The LSASS matches lie outside the export windows, so they are
owner report and could not be confirmed from these files.

**Input for Phase 4: entries of `pipelines/unproven-fields.yaml` that these events would prove** (the Wazuh
and Splunk exports hold one Sysmon 10 event each; its target is not lsass.exe, so it proves the field names
only):

- Splunk, Sysmon 10, `t1003_001_lsass_access`: `SourceImage`, `TargetImage`, `GrantedAccess`.
- Wazuh, Sysmon 10, rule 100160: `data.win.eventdata.sourceImage`, `data.win.eventdata.targetImage`,
  `data.win.eventdata.grantedAccess`.
- Still open: the three Sysmon 10 entries of Elastic (its export holds only the three events that the rules
  matched) and the three entries for the System log (event 104) in Splunk and Elastic.

The check reads only `evidence/_fieldcheck/` today (`EVIDENCE` in `src/soclab/fields.py`), so evidence of a
technique proves nothing until it reads that too.

**Input for Phase 4: two findings in the code, not fixed in this session:**

1. `src/soclab/fields.py`, `Proof.__init__`: it unwraps `record["result"]` as if it were the wrapper of a
   Splunk export. Six of the 44 Splunk events have a plain text field with the name `result`, so the
   function would stop with an `AttributeError` when it reads them.
2. `src/soclab/sanitize.py`, `Redactor.discover`: events 4728 and 4732 hold a group name in
   `TargetUserName` (`None` and `Users`), and the function registers it as a user name. It is then replaced
   everywhere: `C:\Users\` in the current directory of a process becomes `C:\REDACTED_USER_<n>\`. Seen in
   Wazuh and in Splunk. Nothing leaks, but the evidence is harder to read.

## Phase 4: evidence and write-ups, part A (done, 2026-12-27)

The reports from here on were written by the owner's advisor, not in a Claude Code session.

```
Built: evidence for 4 techniques x 3 SIEMs (T1136.001, T1059.001, T1547.001, T1053.005), 4 write-ups, parity matrix, PNG handling, write-up and parity checks, docs/evidence-handling.md
Tests added: 50 (1381 -> 1431 in the full suite; PNG, write-ups, parity, field proof from technique runs, built-in groups)
Real coverage: 99.87% (full gate on commit 7dff28d, Windows 3.13.14 and Linux; CI run 10 green)
Known gaps: none of the 12 cells is not-detected; the limits of each rule are in the write-ups
Deviations from PLAN.md: eight (changelog, 2026-12-27, Phase 4); all accepted by the owner
```

## Phase 5: evidence and write-ups, part B (done, 2026-12-27)

```
Built: evidence for 3 techniques x 3 SIEMs + the Defender-on run, 3 write-ups, gap summary in docs/parity.md
Tests added: 3 (folder of the Defender-on run)
Real coverage: see Phase 6; both phases are in one commit
Known gaps: T1110.001 in Elastic is partial, because the threshold rule was made by hand (pySigma cannot convert the correlation to Lucene); no cell is not-detected or unsupported; missing rules: success after a burst of failures, and Defender's own detections (docs/parity.md, "Detection gaps")
Deviations from PLAN.md: five (changelog, 2026-12-27, Phase 5), all accepted by the owner
```

| Technique | Wazuh | Splunk | Elastic |
|---|---|---|---|
| T1110.001 | detected | detected | partial |
| T1003.001 | detected | detected | detected; with Defender on: prevented |
| T1685.005 | detected | detected | detected |

The tuned LSASS rule was installed in the three SIEMs before the T1003.001 runs. All 21 cells have an outcome
from a real run, and `pipelines/unproven-fields.yaml` is empty.

## Phase 6: README, Navigator layer, v1.0.0 (done, 2026-12-27)

```
Built: Navigator layer with its command and drift check, README with the generated parity matrix and a checked claim table, CHANGELOG 1.0.0
Tests added: 6, and 1 removed (navigator, README claims); the parity tests cover the README too
Real coverage: 99.87% (full gate on commit bb17235, Windows 3.13.14: 1431 passed, 8 skipped because no `sh` is on the PATH; Linux: 1439 passed; CI run 11 green)
Known gaps: the list in docs/parity.md and the README's Limitations
Deviations from PLAN.md: two (changelog, 2026-12-27, Phase 6), both accepted by the owner
```

`pip-audit` on the pinned dependencies: no known vulnerabilities (2026-12-27).

The owner loaded the layer in the ATT&CK Navigator: seven techniques, six green and T1110.001 yellow. A last
check before the release found no private term, address or email in the files or in the whole Git history, and
no broken link; the counts in the matrix were recomputed from the evidence and agree.
