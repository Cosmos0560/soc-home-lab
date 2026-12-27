# 12 Install the detections and do the smoke run

The project's rules are installed in the three SIEMs, the SIEM snapshots are retaken, and one
technique (T1136.001) is run against each SIEM from start to export. The smoke run shows that the
whole path works before Phase 4 starts. Its outcome may be anything: a detection that fails is
reported as failed and diagnosed, not repaired by hand.

What is installed:

| SIEM | File in the repository | Content |
|---|---|---|
| Wazuh | `wazuh/rules/soc_lab_rules.xml` | 13 rules, IDs 100110-100172 |
| Splunk | `conversions/splunk/app.conf`, `conversions/splunk/savedsearches.conf` | the app `soc_home_lab` with 13 saved searches |
| Elastic | `conversions/elastic/soc-home-lab-rules.ndjson` | 12 detection rules, imported disabled |

Before you start: the commit of this runbook is checked out on the host, and `python -m soclab check`
passes. The victim stays off until section 6. For each SIEM VM: revert it to `siem-ready` if it has
been used since that snapshot, then power it on with NAT disconnected. One SIEM VM at a time.

## 1. Wazuh: rotate the passwords

The snapshot is retaken in section 5, so the passwords are changed first; an old snapshot would bring
old passwords back. Follow runbook [08](08-wazuh.md), section 1, step 2: change the passwords of the
Wazuh indexer and API users with the Wazuh passwords tool, and copy them straight into your password
manager. The tool prints them once: clear the screen, take no screenshot, and paste nothing in chat.

Check afterwards that the parts still talk to each other, and log in to the dashboard with the new
password:

Runs on: Wazuh VM
```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo filebeat test output
```

Expected: `active` four times, and `filebeat test output` ends without an error.

VERIFY: the tool's option that changes all passwords at once, and which services it restarts, against
the Wazuh "Password management" page for version 4.14.7.

## 2. Wazuh: install the rules

First look for stock rules that could compete with the project's rules and that Claude has not seen.
This lists every stock file that refers to the same parents:

Runs on: Wazuh VM
```bash
sudo grep -rlE 'sysmon_event1<|sysmon_event_10<|sysmon_event_13<|<if_sid>[^<]*(61603|61612|61615|60109|60117|60122|60228|63103|63104)' /var/ossec/ruleset/rules/
```

Expected: `0595-win-sysmon_rules.xml`, `0800-sysmon_id_1.xml`, `0860-sysmon_id_13.xml`,
`0945-sysmon_id_10.xml`, and three files that were read later, from a copy of the 4.14.7 ruleset. They
do not take an event of the project's tests:

- `0330-sysmon_rules.xml`: its rules ask for the old field names `sysmon.image` and `sysmon.parentImage`,
  which the agent's events do not have.
- `0910-ms-exchange-proxylogon_rules.xml`: 91000 needs the parent process `UMWorkerProcess.exe`, 91006 and
  91007 need an Exchange snap-in or a TCP client in the PowerShell command line.
- `0999-malicious-ioc-rules.xml`: 99919 needs a failed logon from an address on a list of malicious ones.

Report the name of any other file.

Copy the rule file to the VM:

Runs on: Wazuh VM
```bash
mkdir -p ~/xfer
sudo ls -l /var/ossec/etc/rules/
```

Runs on: host (PowerShell, in the repository folder)
```powershell
(Get-FileHash -Algorithm SHA256 wazuh/rules/soc_lab_rules.xml).Hash.ToLower()
scp wazuh/rules/soc_lab_rules.xml wazuh-user@10.10.56.20:xfer/
```

Runs on: Wazuh VM
```bash
sha256sum ~/xfer/soc_lab_rules.xml
sudo cp ~/xfer/soc_lab_rules.xml /var/ossec/etc/rules/soc_lab_rules.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/soc_lab_rules.xml
sudo chmod 660 /var/ossec/etc/rules/soc_lab_rules.xml
rm -r ~/xfer
sudo /var/ossec/bin/wazuh-analysisd -t
```

Expected: the two hashes are equal, and `wazuh-analysisd -t` prints no error and no warning that names a
rule from 100110 to 100172. **Do not restart the manager if it does**: paste the lines in chat. If it is
clean, restart and look at the log:

Runs on: Wazuh VM
```bash
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
sudo tail -n 200 /var/ossec/logs/ossec.log | grep -E 'ERROR|WARNING|CRITICAL' | tail -n 20
```

VERIFY: the owner and group of the files that are already in `/var/ossec/etc/rules/` (first command
above); if they differ from `wazuh:wazuh`, use the same as those files.

## 3. Splunk: install the app

The app `soc_home_lab` exists since runbook 07: its `local/` folder holds `indexes.conf`. The two
generated files go into `default/`:

Runs on: host (PowerShell, in the repository folder)
```powershell
scp conversions/splunk/app.conf conversions/splunk/savedsearches.conf hasker@10.10.56.30:
```

Runs on: Splunk VM
```bash
sudo mkdir -p /opt/splunk/etc/apps/soc_home_lab/default
sudo mv ~/app.conf ~/savedsearches.conf /opt/splunk/etc/apps/soc_home_lab/default/
sudo chown -R splunk:splunk /opt/splunk/etc/apps/soc_home_lab
sudo -u splunk /opt/splunk/bin/splunk btool check
sudo -u splunk grep -c '^\[' /opt/splunk/etc/apps/soc_home_lab/default/savedsearches.conf
sudo systemctl restart Splunkd
```

Expected: `btool check` prints nothing about `soc_home_lab`, and the count is `14` (13 searches and
`[default]`). In Splunk Web: Settings -> Searches, reports, and alerts. The page opens with App "Home"
and Owner "Administrator" and shows 0 searches. Change both filters: App: soc-home-lab, Owner: All
-> 13 entries, none of them scheduled. Splunk Free runs no alerts, so each search is started by hand for
the run window (PLAN.md A14, D5). Open one and check that it runs without a parse error; no result is
expected.

The same check on the command line, which does not depend on the two filters. It prints the 13 titles:

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk search '| rest /servicesNS/-/soc_home_lab/saved/searches splunk_server=local | search eai:acl.app="soc_home_lab" | table title' -app soc_home_lab
```

VERIFY: `splunk btool check` against the page "Use btool to troubleshoot configurations" for your
version.

## 4. Elastic: import the rules

The containers start by themselves when the VM boots. Check it:

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose ps
```

Only if this shows them stopped, start them with `sudo docker compose up -d` in the same folder. Log in to
Kibana from the host browser, then:

1. Security -> Rules -> Detection rules (SIEM) -> Import rules -> choose
   `conversions/elastic/soc-home-lab-rules.ndjson` on the host. Do not tick an option that overwrites
   rules, except when you import a newer version of this file.
2. Expected: 12 rules imported, no failure, all disabled, all with the tag `soc-home-lab`.
3. Click the filter "Custom rules" above the rule table first. It hides Elastic's prebuilt rules, so
   only the 12 imported rules are left. Then select all, Bulk actions -> Enable. Never select all rules
   without that filter: the prebuilt rules would be enabled too.
4. Create the threshold rule of T1110.001 by hand, as written in
   [its procedure](procedures/t1110-001-smb-password-guessing.md), section 2, and enable it. pySigma
   cannot convert that correlation, so it is not in the file.
5. Leave Elastic's prebuilt rules disabled, as in runbook [05](05-elastic-vm.md), section 10.

VERIFY: the menu names and the import dialog against the Elastic Security page "Manage detection rules"
for your STACK_VERSION.

VERIFY: the default of `index.max_regex_length` (1000) against the Elasticsearch index settings page. The
longest regular expression in the project's queries is far below it (a test keeps it under 400), but a
lower limit in the index settings would make a query fail.

**Interval and look-back.** Each imported rule runs every 5 minutes and searches the last 15 minutes: an
additional look-back time of 10 minutes. An event that arrives up to 10 minutes late is still found. So
an alert appears up to 5 minutes after its event has arrived: wait for that before you export.

Neighbouring runs of a rule search overlapping times, so each event is searched up to three times. That
must not create duplicate alerts: Elastic Security recognises an event for which the same rule has
already written an alert. The smoke run checks it (section 6, step 5).

The imported rules carry their ATT&CK technique as a tag only (`attack.t1136.001`). The "MITRE ATT&CK"
field of the rule and the ATT&CK coverage page stay empty for them: filling it needs data that the
converter would download, and this project converts offline (PLAN.md P3-4).

**Changing one rule later.** Importing the file again needs the overwrite option and touches all rules. For the
tuning of `t1003_001_lsass_access` the owner changed only the query of that rule through Kibana's detection
engine API (a PATCH with the content of the `.lucene` file). The rule stayed enabled.

## 5. Retake the three `siem-ready` snapshots

With the rules installed and before any attack has run, shut each SIEM VM down and take the snapshot
again (powered off, runbook [02](02-snapshots.md)). Keep the old one until the new one has booted once,
then delete the old one.

Runs on: Wazuh VM
```bash
sudo poweroff
```

Runs on: Splunk VM
```bash
sudo systemctl stop Splunkd
sudo poweroff
```

Runs on: Elastic VM
```bash
sudo poweroff
```

Do not run `docker compose stop` on the Elastic VM first: with `restart: unless-stopped` the containers
start by themselves at the next boot only if they were not stopped by hand.

After the next start of the Elastic VM, check once that the project's rules are still enabled. Paste the
three snapshot dates in chat for `versions.md`.

## 6. Smoke run: T1136.001 on all three SIEMs

Do this three times: Wazuh, then Splunk, then Elastic. Each time:

1. Runbook [11](11-run-and-export.md), section 1 (UTC and clocks) for this SIEM.
2. The procedure [T1136.001](procedures/t1136-001-local-account.md), sections 1 and 2: revert the victim
   to `S20-atomic-ready`, NAT disconnected, lab mode on, only this SIEM's agent running, 5 minutes after
   the boot, then the test. Do not run the cleanup yet.
3. Wait 3 minutes (Elastic: 10 minutes, so that every rule has run at least once more).
4. Look for the project's rules. If they behave as written, one run gives:

   | SIEM | Where | Expected |
   |---|---|---|
   | Wazuh | `alerts.json`, or the dashboard filtered by `rule.id` | 100130 once, 100131 twice |
   | Splunk | the saved searches "Local Account Created" and "User Account Added with net.exe", for the run window | 1 event, 2 events |
   | Elastic | Security -> Alerts, for the last hour | "SIGMA - Local Account Created" once, "SIGMA - User Account Added with net.exe" twice |

   The second rule matches twice because `net.exe` starts `net1.exe` with the same arguments. Another
   number is a finding: write it into `notes`, change nothing, and export as usual.
5. Export with runbook 11, section 4, into `inbox/t1136-001-local-account/<siem>/`: `events.json` and
   `alerts.json`. For Wazuh, `events.json` comes from `archives.json`. For Splunk, `alerts.json` is the
   result of the two project searches joined with OR. Add `earliest` and `latest` of the run (runbook 11,
   section 4):

Runs on: Splunk VM (Splunk Web search in the host browser)
```text
(index="soclab" source="XmlWinEventLog:Security" EventCode=4720) OR (index="soclab" source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 (Image IN ("*\\net.exe", "*\\net1.exe") OR OriginalFileName IN ("net.exe", "net1.exe")) CommandLine="* user *" CommandLine="* /add*" NOT CommandLine="* /domain*")
```

   For Elastic, wait 15 minutes after the run, export `alerts.json` again, and look for duplicates. The
   command prints every pair of rule and event with more than one alert, and `duplicates: 0` when all is
   well:

Runs on: Elastic VM (in ~/elastic)
```bash
python3 -c 'import collections, json; hits = json.load(open("alerts.json"))["hits"]["hits"]; pairs = collections.Counter((h["_source"]["kibana.alert.rule.name"], a["id"]) for h in hits for a in h["_source"]["kibana.alert.ancestors"]); twice = [p for p in pairs.items() if p[1] > 1]; print(*twice, sep="\n"); print("alerts:", len(hits), "duplicates:", len(twice))'
```

6. Take the screenshots `01-alert.png` and `02-query.png` (runbook 11, section 5).
7. Write `run.yaml` on the host from [lab/run.yaml.example](../../lab/run.yaml.example): the fixed values
   are in the procedure, section 3; `siem` and `agent` are in the table below; the run ID is
   `R-T1136.001-<siem>-<YYYYMMDDTHHMMZ>` with the minute of `start_utc`; every item of the checklist is
   `true`; `outcome_observed` is what you saw.

   | SIEM | `siem` | `agent` | Service on the victim |
   |---|---|---|---|
   | Wazuh | `wazuh` | `wazuh-agent` | `WazuhSvc` |
   | Splunk | `splunk` | `splunk-uf` | `SplunkForwarder` |
   | Elastic | `elastic` | `elastic-agent` | `Elastic Agent` |

8. Run the cleanup of the procedure (section 4) only now, after the export, then power the victim off.

**Results.** The owner ran it once per SIEM on 2026-12-26 (UTC), all three with `detected`:

| SIEM | Run ID | Result |
|---|---|---|
| Wazuh | `R-T1136.001-wazuh-20261226T1455Z` | 100130 once, 100131 twice |
| Splunk | `R-T1136.001-splunk-20261226T1750Z` | "Local Account Created": 1 event; "User Account Added with net.exe": 2 events |
| Elastic | `R-T1136.001-elastic-20261226T1923Z` | "SIGMA - Local Account Created": 1 alert; "SIGMA - User Account Added with net.exe": 2 alerts; 3 different pairs of rule and event, so no duplicate |

Before the Splunk run the victim was not reverted to `S20-atomic-ready` (accepted by the owner, PLAN.md
changelog). The runs are not committed as evidence yet: that is Phase 4, and until then every outcome in
`mapping/mapping.yaml` stays `not-run`.

VERIFY: the field names `kibana.alert.rule.name` and `kibana.alert.ancestors` against the Elastic Security
page "Alert schema" for your STACK_VERSION.

## 7. What to report

- the output of the first command of section 2 (file names only) and of `wazuh-analysisd -t`;
- the number of rules or searches in Splunk and Elastic, and any import error;
- the three new snapshot dates;
- per SIEM: the numbers seen in section 6, step 4, and for Elastic the duplicates line;
- that the three folders under `inbox/t1136-001-local-account/` are complete.

Never paste event contents, passwords or keys in chat. Claude then sanitizes the exports, compares the
result with the rules, and closes the entries of `pipelines/unproven-fields.yaml` that the evidence
proves.

## Sources to check

- Wazuh custom rules: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html
- Wazuh password management: https://documentation.wazuh.com/current/user-manual/user-administration/password-management.html
- Splunk `savedsearches.conf`: https://docs.splunk.com/Documentation/Splunk/latest/Admin/Savedsearchesconf
- Splunk `app.conf`: https://docs.splunk.com/Documentation/Splunk/latest/Admin/Appconf
- Splunk btool: https://docs.splunk.com/Documentation/Splunk/latest/Troubleshooting/Usebtooltotroubleshootconfigurations
- Elastic Security, manage detection rules: https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-rules
- Elastic Security, alert schema: https://www.elastic.co/docs/reference/security/fields-and-object-schemas/alert-schema
- Elasticsearch, `index.max_regex_length`: https://www.elastic.co/docs/reference/elasticsearch/index-settings/index-modules
