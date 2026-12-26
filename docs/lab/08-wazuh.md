# 08 Wazuh VM

The Wazuh VM is the all-in-one OVA (manager, indexer, dashboard; version in `versions.md`). This
runbook replaces its default passwords, sets UTC, turns on `logall_json`, and shows where the
project's custom rules go and how to read `alerts.json` and `archives.json`.

Template: [lab/wazuh/manager-logall.xml](../../lab/wazuh/manager-logall.xml).

Before you start: runbook [01](01-network.md) is done for this VM. Its static address
10.10.56.20 on `eth1` was set in sitting 1 (2026-11-14, owner decision S1-2); nothing about the
network is left for this runbook. The VM runs Amazon Linux 2023, host name `wazuh-server`,
login user `wazuh-user`.

## 1. Replace the default passwords first

The OVA ships with the documented default credentials for the operating system account and for
the Wazuh indexer, dashboard and API users. Change all of them before anything else, and keep the
new ones in your password manager:

1. The operating system account `wazuh-user`: the owner replaced its documented default
   password in sitting 1. If that has not been done, log in on the VM console and set a new
   password with `passwd` before anything else.
2. Change the Wazuh indexer and API user passwords with the Wazuh passwords tool, as described in
   "Password management" for your Wazuh version. The tool prints the new passwords once; copy them
   straight into your password manager and clear the screen.

VERIFY: the passwords tool path and options against the Wazuh "Password management" page for the
OVA version in `versions.md`.

Never paste any of these passwords in chat or into a file in the repository.

## 2. Host name, time zone, time sync

The host name is not changed (amendment A18): it is `wazuh-server`, as shipped, and is on the
sanitizer allowlist together with the login user `wazuh-user` (owner decision S1-3). Check that
`eth1` still has 10.10.56.20:

Runs on: Wazuh VM
```bash
hostname
ip -br addr
sudo timedatectl set-timezone UTC
timedatectl
```

With the manager in UTC, the `timestamp` field in `alerts.json` and `archives.json` ends in
`+0000`, so the run-window filters in step 6 compare correctly. Enable "Synchronize guest time
with host" for this VM in VMware (VM -> Settings -> Options -> VMware Tools).

NTP is off on this VM, so the time comes from VMware Tools only: `timedatectl` must show
`NTP service: inactive`. The owner reported this state, not the command; runbook 05, step 1b, uses
`sudo timedatectl set-ntp false`.

## 3. Dashboard in UTC (amendment A10)

Wazuh dashboard (`https://10.10.56.20` from the host browser) -> menu -> Dashboards management ->
Advanced settings -> search for `Timezone` -> `UTC` -> Save. It was `Browser`, which shows the host's
local time.

## 4. `logall_json` (PLAN.md D15)

Open `/var/ossec/etc/ossec.conf`, find the existing `<global>` section, and add the line from the
template inside it (one `<global>` section only):

Runs on: Wazuh VM
```bash
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.before-soclab
sudo nano /var/ossec/etc/ossec.conf
sudo grep -n "logall" /var/ossec/etc/ossec.conf
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
```

Expected: `<logall_json>yes</logall_json>` inside `<global>`; `wazuh-analysisd -t` prints no error.
From now on `/var/ossec/logs/archives/archives.json` keeps every received event, also those that
raised no alert. It grows: check the free disk space before each batch with `df -h /var`.

VERIFY: `wazuh-analysisd -t` and the service name `wazuh-manager` against the Wazuh documentation
for your version.

## 5. Where the project's rules go (Phase 3)

Custom rules live in `/var/ossec/etc/rules/`; an upgrade of the manager does not touch that folder. The
project's file `wazuh/rules/soc_lab_rules.xml` is installed there in Phase 3, together with the
checks after it.

The project's rules build on stock rules. This lists the stock rules for the events of this project,
each with its whole definition:

Runs on: Wazuh VM
```bash
mkdir -p ~/xfer
sudo find /var/ossec/ruleset/rules -name '*.xml' \( -name '*win*' -o -name '*sysmon*' \) -exec awk -v RS='</rule>' '/rule id="(6000[0-9]|6010[0-9]|61600)"/ || /eventID">[^<]*\^(4625|4720|4698|1102|104)\$/ || (FILENAME ~ /sysmon/ && /eventID">[^<]*\^(1|10|13)\$/) { print "== " FILENAME; print $0 "</rule>" }' {} + > ~/xfer/stock-rule-ids.txt
wc -l ~/xfer/stock-rule-ids.txt
```

The first version of this step searched for `^4625$` as the whole pattern. It missed 4625, 4720 and
104, because those IDs stand inside longer patterns such as `^529$|^4625$`, or in another file. This
command reads whole `<rule>` blocks and finds the ID anywhere in the pattern; the owner ran it on the
manager.

Copy the list to the host and delete the transfer folder. Stock rules are Wazuh's work: they stay in
the git-ignored `inbox/`, and the repository only names their IDs:

Runs on: host (PowerShell, in the repository folder)
```powershell
New-Item -ItemType Directory -Force inbox/wazuh | Out-Null
scp wazuh-user@10.10.56.20:xfer/stock-rule-ids.txt inbox/wazuh/stock-rule-ids.txt
```

Runs on: Wazuh VM
```bash
rm -r ~/xfer
```

VERIFY: after an upgrade of the manager, run the list again and compare it: the IDs in `if_sid` of
`wazuh/rules/soc_lab_rules.xml` belong to version 4.14.7.

## 6. Reading `alerts.json` and `archives.json`

`jq` filters the JSON lines by agent and run window. Install it during a NAT window if `jq
--version` fails (the OVA's package manager is `dnf` or `yum`):

Runs on: Wazuh VM
```bash
jq --version || sudo dnf install -y jq
```

VERIFY: the OVA's package manager against the Wazuh virtual machine documentation for your
version.

Filter a run window (UTC; `timestamp` strings compare correctly because the manager runs in UTC):

Runs on: Wazuh VM
```bash
FROM="2026-11-11T12:00:00"; TO="2026-11-11T12:02:00"
sudo jq -R -c --arg from "$FROM" --arg to "$TO" 'fromjson? | select(.agent.name == "win10-victim" and .timestamp >= $from and .timestamp < $to)' /var/ossec/logs/alerts/alerts.json > ~/alerts.json
sudo jq -R -c --arg from "$FROM" --arg to "$TO" 'fromjson? | select(.agent.name == "win10-victim" and .timestamp >= $from and .timestamp < $to)' /var/ossec/logs/archives/archives.json > ~/events.json
wc -l ~/alerts.json ~/events.json
```

`archives.json` is written while you read it, so it can end in a half-written line. `-R` with
`fromjson?` reads line by line and skips a line that is not complete JSON, where plain `jq` stops with
an error.

If the window spans midnight UTC, the earlier part is in the rotated files under
`/var/ossec/logs/alerts/<year>/<Mon>/` and `/var/ossec/logs/archives/<year>/<Mon>/`; run the same
filter on those too. Runbook 11 describes the full export.

## 7. Snapshot

When the victim's Wazuh agent shows as active and its events appear in `archives.json`
(runbook 06), shut the Wazuh VM down and take `SIEM-ready` (runbook [02](02-snapshots.md)).
Phase 3 retakes it after the project's rules are installed.

Paste in chat for `versions.md`:

Runs on: Wazuh VM
```bash
sudo /var/ossec/bin/wazuh-control info
```

## Sources to check

- Wazuh virtual machine (OVA): https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html
- Password management: https://documentation.wazuh.com/current/user-manual/user-administration/password-management.html
- `ossec.conf` global section (`logall_json`): https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/global.html
- Custom rules: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html
- Alerts and archives: https://documentation.wazuh.com/current/user-manual/manager/event-logging.html
- jq manual: https://jqlang.org/manual/
