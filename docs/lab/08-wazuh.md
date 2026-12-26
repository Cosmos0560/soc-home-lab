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

Custom rules live in `/var/ossec/etc/rules/`. In Phase 3 the project's file
`wazuh/rules/soc_lab_rules.xml` is copied there as `/var/ossec/etc/rules/soc_lab_rules.xml`, then:

Runs on: Wazuh VM
```bash
sudo chown wazuh:wazuh /var/ossec/etc/rules/soc_lab_rules.xml
sudo chmod 660 /var/ossec/etc/rules/soc_lab_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

VERIFY: the owner and group of the files already in `/var/ossec/etc/rules/` (`ls -l`); use the
same.

Phase 3 also needs the IDs of the stock rules the project's rules build on. This lists the stock
rules for the Security and System events used in this project:

Runs on: Wazuh VM
```bash
for id in 4625 4720 4698 1102 104; do echo "== event $id"; sudo grep -rn -B8 "eventID\">^$id\$<" /var/ossec/ruleset/rules/ | grep -E "<rule id=|<description>|<if_sid>|<if_group>|eventID"; done
```

and for the Sysmon events 1, 10 and 13:

Runs on: Wazuh VM
```bash
sudo grep -rln -i "sysmon" /var/ossec/ruleset/rules/
for id in 1 10 13; do echo "== sysmon event $id"; sudo grep -rn -i -B8 "eventID\">^$id\$<" /var/ossec/ruleset/rules/*sysmon* | grep -E "<rule id=|<description>|<if_sid>|<if_group>|eventID"; done
```

VERIFY: the field name `win.system.eventID` and the regular-expression form `^4625$` used in the
stock Windows rules (open one file from the first command and compare); adjust the pattern if the
stock rules write it differently.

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
