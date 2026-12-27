# 11 Run and export

How a run is done and how its evidence reaches the host: the per-run checklist, UTC times, the
export recipe for each SIEM, screenshots, the `inbox/` layout and `run.yaml` (template:
[lab/run.yaml.example](../../lab/run.yaml.example)). Section 8 is the Phase 2 field check.

Two rules hold for every run:

- No file leaves the victim directly (amendments A5, A23). Evidence comes from the SIEM: exported
  in the host browser, or with `scp` from the SIEM VM to the host. You write `run.yaml` on the
  host. The victim runs no server; the few files that must cross (such as `showdetails.txt` in
  Phase 3) go through the SIEM VM's `~/xfer/` folder as in runbook
  [03](03-victim-baseline.md), section B2, and that folder is deleted afterwards.
- Export before revert: a SIEM VM is reverted only after its evidence is in `inbox/`.
- The actions of a run are typed on the victim (T1110.001: on Kali), never on the host. Look at the
  host name in the prompt before the first one.

## 1. Before each SIEM batch: time (amendment A10, D26)

- VMware: "Synchronize guest time with host" is on for the victim, the SIEM VM and (for
  T1110.001) Kali (VM -> Settings -> Options -> VMware Tools).
- The SIEM UI shows UTC: Kibana `dateFormat:tz` = UTC (runbook 05), Splunk user time zone UTC
  (runbook 07), Wazuh dashboard `dateFormat:tz` = UTC (runbook 08).
- The clocks agree. Compare the host's UTC time with each VM's; a difference of more than a few
  seconds is reported before the batch:

Runs on: host (PowerShell)
```powershell
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
```

Runs on: victim (PowerShell)
```powershell
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
```

Runs on: Wazuh VM
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

Runs on: Splunk VM
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

Runs on: Elastic VM
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

Runs on: Kali
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

Tick `checklist.ui_timezone_utc` and `checklist.time_synced` in `run.yaml` only when both hold.

## 2. The per-run checklist

1. SIEM VM powered on (revert it to `SIEM-ready` only if an earlier batch left data you do not
   want).
2. Revert the victim to `S20-atomic-ready` and power it on, before each SIEM and each technique. Check
   that the revert really happened before you turn lab mode on: the victim holds no account creation
   (Security 4720) of an earlier run. Put the day of the batch into the command. The window must be
   elevated: without the right to read the Security log the command hides the error and prints 0 too.

Runs on: victim (elevated PowerShell)
```powershell
@(Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4720; StartTime=[datetime]"2026-12-26"} -ErrorAction SilentlyContinue).Count
```

   Expected: `0`. Any other number means that the victim was not reverted: revert it now.
3. NAT disconnected on the victim (and on Kali): `Get-NetRoute -DestinationPrefix "0.0.0.0/0"`
   prints nothing.
4. Defender lab mode: real-time protection comes back at every boot, so run the script at the start
   of every run and confirm that `RealTimeProtectionEnabled` is `False` (not for the Defender-on
   run):

Runs on: victim (elevated PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File C:\soclab\defender-lab-mode.ps1
Get-MpComputerStatus | Format-List RealTimeProtectionEnabled, IsTamperProtected
```

5. Confirm that all three agents are `Stopped`, then start only this SIEM's agent and check it
   (runbook 06, section 4); confirm in the SIEM that the victim is connected (Wazuh: agent active;
   Splunk: recent events in `index=soclab`; Elastic: recent documents with `host.name:
   win10-victim`).
6. Wait about 5 minutes after the boot, until the start-up activity is over. Note the UTC time
   before the first action, run the procedure, note the UTC end (section 3). Keep the window at
   about 2 minutes: in the field check a 15-minute Splunk window held 509 events, over the limit of
   100.
7. Wait for ingestion (usually 1-3 minutes), then check the project's rule in the SIEM.
8. Export events and alerts (section 4), take screenshots (section 5).
9. Write `run.yaml` on the host (section 7).
10. Power the victim off (and revert Kali). Next technique.

## 3. UTC start and end times

- Before `Import-Module` in a new PowerShell window: `Set-ExecutionPolicy -Scope Process
  -ExecutionPolicy Bypass -Force` (runbook 09, section 4).
- Atomic runs: the procedure runs `Invoke-AtomicTest` with `-ExecutionLogPath
  C:\soclab\runs\<run-id>.csv`. After the run, display the log on the victim's screen and copy
  the UTC times by hand into `run.yaml` (`time_source: atomic-execution-log`):

Runs on: victim (PowerShell)
```powershell
Import-Csv "C:\soclab\runs\<run-id>.csv" | Format-List
```

VERIFY: the execution log's default format and its UTC time column name against the
Invoke-AtomicRedTeam wiki page "Execution Logging" for the installed module version.

- Kali runs (T1110.001): the `date -u` lines before and after netexec (runbook 10,
  `time_source: kali-clock`).
- Field check: the victim's clock before and after (section 8, `time_source: victim-clock`).

Section 4 says which window to export; cross-check that the SIEM's event timestamps fall inside it.
`run_id` ends with the start minute, for example `R-T1059.001-splunk-20261112T0930Z`.

## 4. Export recipes

Limits the sanitizer enforces: at most 100 events and 256 KiB per exported file. If an export is
larger, narrow the time window or the filter; never trim a file by hand.

In the commands below, `FROM` and `TO` are the export window in UTC. It starts at the second of the
execution log (`start_utc`) and ends at the second printed time (`end_utc`), rounded up to the next full
minute. A window of whole minutes around the run is too large. In the smoke run of T1136.001 it gave 107
events and 561 KB in Wazuh and 52 events and 277 KB in Splunk; the narrow window gave 28 events (109 KB)
and 44 events (234 KB).

### Splunk

In Splunk Web (user time zone UTC), search with the run window and only `index=soclab`:

Runs on: Splunk VM (Splunk Web search in the host browser)
```text
index=soclab host=win10-victim earliest="11/11/2026:12:00:17" latest="11/11/2026:12:02:00"
```

For a technique run, add the project's search from `conversions/splunk/<rule>.spl` (Phase 3). Set
the search mode to Verbose, so every field is exported. Then use the download icon of the results
(not the browser's print to PDF) -> Format: JSON -> file name `events.json`, and save it into
`inbox/<technique-key>/splunk/`. Splunk runs with the Free licence for the whole project (amendment
A14), which has no alerts: `alerts.json` is the result of the project's committed search, run ad hoc
or as a saved search, for the same window (PLAN.md D5). That search needs `earliest` and `latest` of the
run too: without them it also returns the hits of earlier runs.

From Phase 4 on the same search was exported on the Splunk VM with the REST endpoint
`services/search/jobs/export` (`output_mode=json`) instead of the browser. The search then has to end with
`| fields *`: without it the endpoint left out most fields. For the T1547.001 run both ways gave the same
36 events with the same fields.

### Elastic

The search bodies are written by a small script,
[lab/elastic/build_query.py](../../lab/elastic/build_query.py), from the committed `.lucene` files and
the run window, so no query is typed or escaped by hand (PLAN.md P3-6). It uses only the standard
library of the VM's `python3`, sends nothing and asks for no password. Copy it and the queries to the
VM once per batch:

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/elastic/build_query.py hasker@10.10.56.40:elastic/
scp @(Get-ChildItem conversions/elastic/*.lucene | ForEach-Object { "conversions/elastic/$($_.Name)" }) hasker@10.10.56.40:elastic/
```

(PowerShell does not expand `*.lucene` for `scp`, so the second line builds the list of files. It
asks for the password once.)

Then give it the window (UTC) and the rules of the technique; the example is T1136.001. It writes
`query.json` and `query-alerts.json` and prints both: compare the times and the rule text before you go
on. `curl` then asks for the password of the `elastic` user:

Runs on: Elastic VM (in ~/elastic)
```bash
python3 build_query.py 2026-11-11T12:00:17Z 2026-11-11T12:02:00Z t1136_001_*.lucene
curl -s --cacert lab-ca.crt -u elastic -H "Content-Type: application/json" "https://10.10.56.40:9200/logs-*/_search" -d @query.json -o events.json -w 'HTTP %{http_code}\n'
curl -s --cacert lab-ca.crt -u elastic -H "Content-Type: application/json" "https://10.10.56.40:9200/.alerts-security.alerts-default/_search" -d @query-alerts.json -o alerts.json -w 'HTTP %{http_code}\n'
```

Without a rule file the script asks for every event of the window: use that when a rule found
nothing, so the write-up can say whether the events were there.

Expected: `HTTP 200` for each request, before anything is copied with `scp`. A wrong password
returns `HTTP 401`, and the error text is then inside the output file.

`query-alerts.json` has no host and no rule filter (alerts carry the rule's name in
`kibana.alert.rule.name`), and its window ends 20 minutes later than the run: an alert has the time at
which the rule ran, not the time of the event. Search for alerts only after the rules have run once
more (they run every 5 minutes, runbook 12). VERIFY: the alerts index name
against the Elastic Security "Alerts" documentation for your STACK_VERSION.

Runs on: host (PowerShell, in the repository folder)
```powershell
scp hasker@10.10.56.40:elastic/events.json inbox/<technique-key>/elastic/events.json
scp hasker@10.10.56.40:elastic/alerts.json inbox/<technique-key>/elastic/alerts.json
```

### Wazuh

Filter `archives.json` (all events) and `alerts.json` (rule hits) for the window, as in runbook
[08](08-wazuh.md), section 6, then copy them to the host:

Runs on: Wazuh VM
```bash
FROM="2026-11-11T12:00:17"; TO="2026-11-11T12:02:00"
sudo jq -R -c --arg from "$FROM" --arg to "$TO" 'fromjson? | select(.agent.name == "win10-victim" and .timestamp >= $from and .timestamp < $to)' /var/ossec/logs/archives/archives.json > ~/events.json
sudo jq -R -c --arg from "$FROM" --arg to "$TO" 'fromjson? | select(.agent.name == "win10-victim" and .timestamp >= $from and .timestamp < $to)' /var/ossec/logs/alerts/alerts.json > ~/alerts.json
```

Runs on: host (PowerShell, in the repository folder)
```powershell
scp wazuh-user@10.10.56.20:events.json inbox/<technique-key>/wazuh/events.json
scp wazuh-user@10.10.56.20:alerts.json inbox/<technique-key>/wazuh/alerts.json
```

For any `not-detected` run, the unfiltered `events.json` of the window is what lets the write-up
say whether telemetry existed (Phase 4).

## 5. Screenshots

- Crop to the SIEM's own content area: no browser tabs, address bar, bookmarks, profile picture,
  taskbar, clock, notifications or other windows.
- Never a login page, a settings page that shows a secret, or `.env`.
- Never a screenshot of the VMware window or any VMware dialog (amendment A25): it shows host
  paths, VM display names and settings. Evidence screenshots show the SIEM's own content area only.
- Only `index=soclab` in Splunk searches.
- PNG only: `01-alert.png` is the list of the rule hits, `02-query.png` the query with its time range,
  `03-event.png` (optional) one opened event.
- T1136.001: do not open a single event. Its command line shows the password of the Atomic test.
- Put them next to the exports in `inbox/<technique-key>/<siem>/`. Claude opens each one and lists
  what is visible before it is committed; anything outside the SIEM's content area means a new
  crop. (Screenshots are processed from Phase 4; the Phase 2 field check has none.)

## 6. The `inbox/` layout

`inbox/` is git-ignored; nothing in it is ever committed. Claude sanitizes it into `evidence/`.

- `inbox/_fieldcheck/<siem>/run.yaml` and `inbox/_fieldcheck/<siem>/events.json` (Phase 2)
- `inbox/<technique-key>/<siem>/run.yaml`, `events.json`, `alerts.json`, `01-alert.png`,
  `02-query.png`, optional `03-event.png` (Phases 3-5)

`<siem>` is `wazuh`, `splunk` or `elastic`.

## 7. `run.yaml`

Copy [lab/run.yaml.example](../../lab/run.yaml.example) to `inbox/<technique-key>/<siem>/run.yaml`
on the host and fill it in; the comments in the example explain each field. Times are UTC with
`Z`, in quotes. `failed_attempts` is the number of failed logons netexec made (T1110.001 only,
A2). The four checklist items `nat_disconnected`, `only_this_agent_running`, `ui_timezone_utc`
and `time_synced` must be true, or the run is not valid and is repeated. `notes` never contains a
password, a key, or a user or host name from outside the lab.

The sanitizer refuses a `run.yaml` that does not pass the run schema and says which field is
wrong (never its value).

## 8. Field check (one per SIEM)

The field check proves which field names each SIEM really uses for the events the rules need
(PLAN.md D6), so a later "not detected" cannot be a field-mapping bug. The three Phase 2 field
checks are done; the names they proved are in [field-check.md](field-check.md). They used the key
`HKCU\Software\soclab-fieldcheck`, for which the Sysmon configuration logs no event 13. The steps
below use a value under the Run key instead, so a repeated field check can prove event 13. For each
SIEM:

1. Power on the SIEM VM; revert the victim to `S20-atomic-ready`; power it on; start only this
   SIEM's agent (section 2, steps 2-5).
2. On the victim (never on the host), wait about 5 minutes after the boot, note the UTC time, then
   run the actions; the `runas` prompt gets a wrong password on purpose (one failed logon, Security
   4625):

Runs on: victim (PowerShell, as labadmin, not elevated)
```powershell
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
whoami
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v soclab-fieldcheck /d 1 /f
runas /user:labuser cmd
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v soclab-fieldcheck /f
[DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
```

3. Wait 2-3 minutes, then export the events of the window for Sysmon event 1 (`whoami`), Sysmon
   event 13 (the registry value) and Security event 4625 (the failed `runas`) as
   `inbox/_fieldcheck/<siem>/events.json`, using the recipe of section 4 with these filters:

Runs on: Splunk VM (Splunk Web search in the host browser)
```text
index=soclab host=win10-victim earliest="<FROM>" latest="<TO>" ((source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=1 OR EventCode=13)) OR (source="XmlWinEventLog:Security" EventCode=4625))
```

Runs on: Elastic VM (saved as fieldcheck.lucene, for build_query.py)
```text
(data_stream.dataset:"windows.sysmon_operational" AND event.code:("1" OR "13")) OR (data_stream.dataset:"system.security" AND event.code:"4625")
```

Runs on: Wazuh VM (the jq filter, in place of the one in section 4)
```bash
sudo jq -R -c --arg from "$FROM" --arg to "$TO" 'fromjson? | select(.agent.name == "win10-victim" and .timestamp >= $from and .timestamp < $to and ((.data.win.system.channel == "Microsoft-Windows-Sysmon/Operational" and (.data.win.system.eventID == "1" or .data.win.system.eventID == "13")) or (.data.win.system.channel == "Security" and .data.win.system.eventID == "4625")))' /var/ossec/logs/archives/archives.json > ~/events.json
```

These filters worked in the Phase 2 field checks. If one returns nothing, widen it (drop the field
conditions, keep the time window and the host), export that instead, and say so in `notes`.

4. Write `inbox/_fieldcheck/<siem>/run.yaml` from the example (it is already a field check; set
   `siem`, `agent`, `run_id`, the two times, and the checklist).
5. Power the victim off. Next SIEM.

Then tell Claude in chat which SIEMs are in `inbox/_fieldcheck/`. Claude runs the sanitizer
(`python -m soclab sanitize inbox/_fieldcheck/<siem> --out evidence/_fieldcheck/<siem>`) and
reports what it redacted, by type and count only.

## Sources to check

- Invoke-AtomicRedTeam execution logging: https://github.com/redcanaryco/invoke-atomicredteam/wiki
- Splunk Search Reference (time modifiers): https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/SearchTimeModifiers
- Splunk "Export search results": https://docs.splunk.com/Documentation/Splunk/latest/Search/Exportsearchresults
- Elasticsearch search API and `query_string`: https://www.elastic.co/docs/reference/query-languages/query-dsl/query-dsl-query-string-query
- Elastic Security alerts: https://www.elastic.co/docs/solutions/security/detect-and-alert/manage-detection-alerts
- Wazuh alerts and archives: https://documentation.wazuh.com/current/user-manual/manager/event-logging.html
- VMware Tools time synchronisation: https://techdocs.broadcom.com/
