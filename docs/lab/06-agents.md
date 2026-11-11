# 06 Agents on the victim

All three agents are installed on the victim and collect the same five event channels (PLAN.md
D15, amendment A4): Security, System, `Microsoft-Windows-Sysmon/Operational`,
`Microsoft-Windows-PowerShell/Operational` and `Microsoft-Windows-Windows Defender/Operational`.
Each agent's service is set to Manual and stopped; a run starts exactly one of them. The snapshot
`S10-telemetry` is taken at the end of this runbook.

Before you start: runbooks 03 (part B) and 04 are done on the victim; the Wazuh VM (runbook 08),
the Splunk VM (runbook [07](07-splunk.md)) and the Elastic VM (runbook
[05](05-elastic-vm.md)) are ready to receive. Power on one SIEM VM at a time while you install
and test its agent.

Downloads happen inside the victim during a NAT window (connect Network Adapter 2, download,
disconnect). Configuration text travels from the host into the victim by copy and paste into
Notepad, never the other way (A5).

## 1. Wazuh agent

Templates: [lab/wazuh/agent-localfile.xml](../../lab/wazuh/agent-localfile.xml).

The agent version equals the manager version in `versions.md` (D15). Download the MSI for that
version from the Wazuh "Deploying Wazuh agents on Windows endpoints" page and install it pointed
at the manager:

Runs on: victim (elevated PowerShell, in the folder with the MSI)
```powershell
msiexec.exe /i wazuh-agent-<version>-1.msi /q WAZUH_MANAGER="10.10.56.20" WAZUH_AGENT_NAME="win10-victim"
```

VERIFY: the MSI file name and the `WAZUH_MANAGER` and `WAZUH_AGENT_NAME` properties against the
Wazuh Windows agent installation page for the manager's version. If the manager requires an
enrollment password (runbook 08), the same page gives the extra property; type the password only
into that command and never into a file in the repository.

Open `C:\Program Files (x86)\ossec-agent\ossec.conf` in Notepad (as administrator). Inside
`<ossec_config>`, remove the existing `<localfile>` blocks whose `<log_format>` is
`eventchannel` (Application, Security, System), and paste the five `<localfile>` blocks from the
template in their place (the blocks only, not the comment or the outer `<ossec_config>` lines).
Keep the `<server>` section with address `10.10.56.20`.

Runs on: victim (elevated PowerShell)
```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc | Format-Table Name, Status, StartType
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```

On the manager, check that the agent is active:

Runs on: Wazuh VM
```bash
sudo /var/ossec/bin/agent_control -l
```

Expected: `win10-victim`, status `Active`. Then set the service to Manual and stop it:

Runs on: victim (elevated PowerShell)
```powershell
Set-Service -Name WazuhSvc -StartupType Manual
Stop-Service -Name WazuhSvc
```

The enrollment key file (`client.keys`) stays on the victim and the manager; never copy it out.

## 2. Splunk Universal Forwarder

Templates: [lab/splunk/inputs.conf](../../lab/splunk/inputs.conf) and
[lab/splunk/outputs.conf.example](../../lab/splunk/outputs.conf.example).

Download the Universal Forwarder MSI for Windows x64 from splunk.com (your Splunk account; on the
host, then into the victim during the NAT window, or directly in the victim's browser). Run the
installer interactively:

- accept the licence;
- choose the on-premises Splunk Enterprise option;
- run the forwarder as Local System (it must read the Security and Sysmon channels);
- create the forwarder's own admin credentials when asked (password manager);
- leave the deployment server empty; enter `10.10.56.30` port `9997` as the receiving indexer.

VERIFY: installer pages and the Local System option against the Universal Forwarder Windows
installation page for your forwarder version.

Create an app folder for the lab configuration and paste the two templates into it (save
`outputs.conf.example` as `outputs.conf`):

Runs on: victim (elevated PowerShell)
```powershell
New-Item -ItemType Directory -Force "C:\Program Files\SplunkUniversalForwarder\etc\apps\soclab_inputs\local" | Out-Null
notepad "C:\Program Files\SplunkUniversalForwarder\etc\apps\soclab_inputs\local\inputs.conf"
notepad "C:\Program Files\SplunkUniversalForwarder\etc\apps\soclab_inputs\local\outputs.conf"
```

Then restart and check:

Runs on: victim (elevated PowerShell)
```powershell
Restart-Service -Name SplunkForwarder
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" btool inputs list --debug | Select-String "soclab_inputs"
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

VERIFY: the service name `SplunkForwarder` and the `btool` and `list forward-server` commands
against the Universal Forwarder documentation for your version (`list forward-server` asks for
the forwarder's admin credentials).

Expected: the five `WinEventLog://...` stanzas come from `soclab_inputs`, and
`10.10.56.30:9997` is an active forward. On the Splunk VM, in Splunk Web (time range "Last 15
minutes"):

Runs on: Splunk VM (Splunk Web search in the host browser)
```text
index=soclab host=win10-victim | stats count by source
```

Expected: a row per channel that has had events (Security, System, Sysmon and PowerShell at
least). Then:

Runs on: victim (elevated PowerShell)
```powershell
Set-Service -Name SplunkForwarder -StartupType Manual
Stop-Service -Name SplunkForwarder
```

## 3. Elastic Agent (standalone)

Template: [lab/elastic/elastic-agent.yml.example](../../lab/elastic/elastic-agent.yml.example).

Download the Elastic Agent Windows zip for exactly the `STACK_VERSION` of the Elastic VM from
https://www.elastic.co/downloads/elastic-agent and extract it to `C:\soclab\`.

Put the lab CA on the victim: on the host, open `lab-ca.crt` (from runbook 05, step 8) in a text
editor, copy the PEM text, and save it in Notepad inside the victim as `C:\soclab\lab-ca.crt`.

Paste the template into Notepad inside the victim and save it as `elastic-agent.yml` in the
extracted folder (replace the file that ships there). Replace `CHANGE_ME` with the `id:api_key`
value from runbook 05, step 11, typed or pasted from your password manager. Never copy the filled
file out of the victim and never screenshot it.

Runs on: victim (elevated PowerShell, in the extracted Elastic Agent folder)
```powershell
.\elastic-agent.exe install
Get-Service -Name "Elastic Agent" | Format-Table Name, Status, StartType
& "C:\Program Files\Elastic\Agent\elastic-agent.exe" status
```

VERIFY: the `install` command for a standalone agent (it must not ask to enroll into Fleet), the
installed path and the service name against "Install standalone Elastic Agents" for your
STACK_VERSION. If the installer insists on Fleet, stop and report the prompt.

Check in Kibana -> Discover (data view `logs-*`, last 15 minutes) that documents with
`host.name: win10-victim` arrive with `data_stream.dataset` values `system.security`,
`system.system`, `windows.sysmon_operational` and `windows.powershell_operational`. Report any
dataset that is missing or named differently: the template's dataset names are then corrected.

Runs on: victim (elevated PowerShell)
```powershell
Set-Service -Name "Elastic Agent" -StartupType Manual
Stop-Service -Name "Elastic Agent"
```

## 4. Starting exactly one agent

Each run starts only the agent of the SIEM under test (D12), right after reverting the victim to
`S20-atomic-ready`:

Runs on: victim (elevated PowerShell)
```powershell
Get-Service -Name WazuhSvc, SplunkForwarder, "Elastic Agent" | Format-Table Name, Status, StartType
Start-Service -Name WazuhSvc
```

Replace `WazuhSvc` with `SplunkForwarder` or `"Elastic Agent"` for the other SIEMs. Expected
before the start: all three `Stopped`, start type `Manual`. After the start: exactly one
`Running`.

## 5. Snapshot `S10-telemetry`

All three services Manual and stopped, Sysmon running, NAT disconnected: shut the victim down and
take `S10-telemetry` (runbook [02](02-snapshots.md)). For each SIEM whose ingestion now works,
take that SIEM VM's `SIEM-ready` snapshot as its runbook says.

Paste in chat for `versions.md`: the Wazuh agent version, the Universal Forwarder version and the
Elastic Agent version:

Runs on: victim (PowerShell)
```powershell
(Get-Item "C:\Program Files (x86)\ossec-agent\wazuh-agent.exe").VersionInfo.ProductVersion
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" version
& "C:\Program Files\Elastic\Agent\elastic-agent.exe" version
```

VERIFY: the executable paths against each vendor's Windows installation page.

## Sources to check

- Wazuh agent on Windows: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
- Wazuh `localfile` and Windows event channels: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html
- Splunk Universal Forwarder on Windows: https://docs.splunk.com/Documentation/Forwarder
- Splunk Windows event log inputs (`inputs.conf`): https://docs.splunk.com/Documentation/Splunk/latest/Admin/Inputsconf
- Install standalone Elastic Agents: https://www.elastic.co/docs/reference/fleet/install-standalone-elastic-agent
- Elastic Agent standalone configuration: https://www.elastic.co/docs/reference/fleet/elastic-agent-reference-yaml
