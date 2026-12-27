# T1110.001 Brute Force: Password Guessing over SMB

netexec on Kali tries 20 generic words and then the real password of the local account `labuser`
against the victim over SMB. The victim logs 20 failed network logons (Security 4625, logon type 3)
and one success. In all three runs it logged one more failure without a user name, about five seconds
before the first guess: 21 in total. This is the only manual procedure: the Windows tests of Atomic Red Team for this
technique run on the target itself or need Active Directory (PLAN.md D7).

| | |
|---|---|
| Mapping key | `t1110-001-smb-password-guessing` |
| Atomic test | none (manual procedure) |
| Runs | on Kali, against `10.10.56.10` only |
| Sigma rules | `t1110_001_failed_network_logon`, `t1110_001_failed_network_logon_burst` |
| Wazuh rules | 100110, 100111 |
| Stock Wazuh rules they take over | 60122; 60204 from the tenth failure on |

Everything below is run by the owner, once per SIEM. Account lockout is off on the victim (runbook
[03](../03-victim-baseline.md), section B6).

## 1. How each SIEM counts the burst

The Sigma rule says: at least 10 failures from one address within 5 minutes. The three SIEMs do not
count in the same way, and the write-up names the difference:

- **Splunk**: the converted search sorts events into fixed 5-minute slots (`bin _time span=5m`). A
  burst across the border of two slots is counted in two parts. With 20 failures one part always has
  at least 10, so this run is found; a burst of 10 to 18 failures can be missed.
- **Elastic**: pySigma cannot convert the correlation to Lucene (`Backend does not support
  correlation rules.`, recorded in `conversions/manifest.yaml`). A threshold rule is made by hand in
  section 2, so the outcome for Elastic can be `partial` at best (PLAN.md D9).
- **Wazuh**: rule 100111 counts matches of rule 100110 in a sliding window of 300 seconds. The stock
  rule 60204 counts the same events with a lower limit. Failures that 60204 has already reported may
  not count for 100111, so it may need more than 10.

## 2. Elastic only: the threshold rule

Do this once, in the Elastic batch, before the run. In Kibana: Security -> Rules -> Detection rules
(SIEM) -> Create new rule -> Threshold, with these values:

| Setting | Value |
|---|---|
| Index patterns | `logs-*` |
| Query language | Lucene: the three-dot menu left of the query field -> Language -> Lucene. Choose it before you paste the query |
| Custom query | the content of `conversions/elastic/t1110_001_failed_network_logon.lucene` |
| Group by | `source.ip` |
| Threshold | `>= 10` |
| Name | `soc-home-lab: Burst of Failed Network Logons from One Address` |
| Description (required, in the step "About rule") | `Ten or more failed network logons from one address.` |
| Severity and risk score | High, 73 |
| Tags | `soc-home-lab`, `attack.credential-access`, `attack.t1110.001` |
| Runs every | 5 minutes |
| Additional look-back time | 5 minutes |

The rule then looks at 10 minutes in each run, not 5, because events arrive late. It is therefore a
little wider than the Sigma rule: 10 failures in 10 minutes are enough. Enable it.

A threshold rule accepts Lucene: the owner created and enabled this one on 9.5.6 (2026-12-26). Whether it
finds the burst is shown by the run.

## 3. Before the run

1. Follow runbook [11](../11-run-and-export.md), sections 1 and 2, up to step 6: victim reverted to
   `S20-atomic-ready`, NAT disconnected, lab mode on, only this SIEM's agent running, 5 minutes
   after the boot.
2. Revert Kali to `K10-ready`, power it on, log in as `kali`, NAT disconnected.
3. Append the password of `labuser` to the word list on Kali. It is typed at a prompt and stands
   neither in the shell history nor in this repository:

Runs on: Kali
```bash
bash -c 'cp ~/soclab/wordlist.txt ~/wordlist.txt; read -r -s -p "labuser password (not echoed): " pw; echo; printf "%s\n" "$pw" >> ~/wordlist.txt; wc -l ~/wordlist.txt'
```

(`bash -c`, because Kali's default shell is zsh, where `read -p` means something else. The word list of the
snapshot lies in `~/soclab/`.)

Expected: `21`.

## 4. Run

Runs on: Kali
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
netexec smb 10.10.56.10 -u labuser -p ~/wordlist.txt --local-auth
date -u +%Y-%m-%dT%H:%M:%SZ
```

The two `date` lines are `start_utc` and `end_utc`. Count the lines that netexec marks as failed
(expected: 20) for `failed_attempts`. The output shows the real password in its last line: never
copy it, photograph it or paste it anywhere.

VERIFY: `--local-auth` and how netexec reads a password file in `netexec smb --help` for the
installed version.

## 5. Export

Wait 1-3 minutes (Elastic: until the threshold rule has run, up to 5 minutes more), then export events
and alerts for the window with runbook [11](../11-run-and-export.md), sections 4 and 5, into
`inbox/t1110-001-smb-password-guessing/<siem>/`. For Splunk, `alerts.json` is the result of
`conversions/splunk/t1110_001_failed_network_logon_burst.spl`. These values of `run.yaml` are the same
for every SIEM:

Runs on: host (in run.yaml)
```yaml
technique_key: t1110-001-smb-password-guessing
technique: T1110.001
procedure:
  kind: manual
  atomic_guid: null
  runs_on: kali
time_source: kali-clock
```

## 6. Clean up

Revert Kali to `K10-ready`: that removes the appended password. Power the victim off. The next run
starts from `S20-atomic-ready` again.

## Sources to check

- ATT&CK T1110.001: https://attack.mitre.org/techniques/T1110/001/
- netexec documentation: https://www.netexec.wiki/
- Elastic Security, create a detection rule: https://www.elastic.co/docs/solutions/security/detect-and-alert/create-detection-rule
- Wazuh rules syntax (`frequency`, `timeframe`, `same_field`): https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Microsoft, event 4625: https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
