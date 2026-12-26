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

Downloads happen inside the victim during a NAT window (connect the NAT adapter, download,
disconnect). Configuration files and the lab CA reach the victim through the SIEM-VM route of
runbook [03](03-victim-baseline.md), section B2 (amendment A23): host `scp` to the `~/xfer/` folder
of the SIEM VM that is powered on, victim `scp` from it into `C:\soclab\`, SHA-256 hashes compared,
then, only when they are equal, `rm -rf ~/xfer`. No file goes the other way in this runbook. Create
`~/xfer` on the SIEM VM first (`mkdir -p ~/xfer`), and have its SSH fingerprint ready.

Script block logging is on (runbook 03, B4), so everything typed into PowerShell on the victim is
recorded in event 4104 and shipped to a SIEM. Never type or paste a password or key there: secrets
go into files through an editor.

## 1. Wazuh agent

Templates: [lab/wazuh/agent-localfile.xml](../../lab/wazuh/agent-localfile.xml).

First check for an older Wazuh agent. The owner found one from an earlier course:

Runs on: victim (elevated PowerShell)
```powershell
Get-Service -Name WazuhSvc, OssecSvc -ErrorAction SilentlyContinue | Format-Table Name, Status
Get-Package -Name "*wazuh*" -ErrorAction SilentlyContinue | Format-Table Name, Version
```

Expected: no output. If an agent is listed, stop its service, uninstall it (Settings -> Apps),
delete what is left in `C:\Program Files (x86)\ossec-agent`, and run the check again.

The agent version equals the manager version in `versions.md` (D15). Download the MSI for 4.14.7
from the Wazuh "Deploying Wazuh agents on Windows endpoints" page and install it pointed at the
manager:

Runs on: victim (elevated PowerShell, in the folder with the MSI)
```powershell
msiexec.exe /i wazuh-agent-4.14.7-1.msi /q WAZUH_MANAGER="10.10.56.20" WAZUH_AGENT_NAME="win10-victim"
```

If the manager requires an enrollment password (runbook 08), the Wazuh Windows agent page gives the
extra property. The command line is recorded in events 1 and 4104, so change that password on the
manager afterwards.

Bring the template into the victim (runbook 03, section B2; only the file name changes):

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/wazuh/agent-localfile.xml wazuh-user@10.10.56.20:xfer/
Get-FileHash -Algorithm SHA256 lab\wazuh\agent-localfile.xml | Format-Table Hash
```

Runs on: victim (PowerShell)
```powershell
scp "wazuh-user@10.10.56.20:xfer/agent-localfile.xml" C:\soclab\
Get-FileHash -Algorithm SHA256 C:\soclab\agent-localfile.xml | Format-Table Hash
```

Back up the agent's configuration before changing it:

Runs on: victim (elevated PowerShell)
```powershell
Copy-Item "C:\Program Files (x86)\ossec-agent\ossec.conf" "C:\Program Files (x86)\ossec-agent\ossec.conf.before-soclab"
```

Then change `ossec.conf` as follows. The owner did it with a PowerShell script of their own, which
was not reported; editing the file in Notepad as administrator gives the same result. Inside
`<ossec_config>`, remove the existing `<localfile>` blocks whose `<log_format>` is `eventchannel`
(Application, Security, System), and paste the five `<localfile>` blocks from the template in their
place (the blocks only, not the comment or the outer `<ossec_config>` lines). Keep the `<server>`
section with address `10.10.56.20`.

Runs on: victim (elevated PowerShell)
```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc | Format-Table Name, Status, StartType
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.conf" -Pattern "<location>"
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

Choose the forwarder version first (amendment A16). The newest forwarder is not automatically the
right one: the victim is Windows 10, and the forwarder must be supported with the Splunk
Enterprise version that runbook 07 installed. Pick a Universal Forwarder version that passes
both checks:

- its system requirements list Windows 10 (x64);
- it is supported with the installed indexer version, by Splunk's forwarder-to-indexer compatibility
  table.

This lab uses 10.6.2.5: its requirements list Windows 10 x64 and it equals the indexer version,
although the download page offered 10.9.0.3 (`versions.md`).

Download that Universal Forwarder MSI for Windows x64 from splunk.com (your Splunk account; on
the host, then into the victim during the NAT window, or directly in the victim's browser). Run
the installer interactively:

- accept the licence;
- choose the on-premises Splunk Enterprise option;
- run the forwarder as Local System (it must read the Security and Sysmon channels);
- create the forwarder's own admin credentials when asked (password manager);
- leave the deployment server empty; enter `10.10.56.30` port `9997` as the receiving indexer.

VERIFY: the Local System option against the Universal Forwarder Windows installation page for your
forwarder version.

In the owner's install the credentials entered in the installer were not kept. Reset them with a
seed file (described by the owner): stop the `SplunkForwarder` service, delete `C:\Program
Files\SplunkUniversalForwarder\etc\passwd`, create `C:\Program
Files\SplunkUniversalForwarder\etc\system\local\user-seed.conf` in Notepad (as administrator) with
the three lines of runbook 07, section 3, step 4, and start the service again.

The installer also writes `etc\system\local\outputs.conf` with a group named `default-autolb-group`.
That file overrides the group of the lab app below. It is harmless here, because both point to
`10.10.56.30:9997`.

Bring the two templates into the victim (runbook 03, section B2):

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/splunk/inputs.conf lab/splunk/outputs.conf.example hasker@10.10.56.30:xfer/
Get-FileHash -Algorithm SHA256 lab\splunk\inputs.conf, lab\splunk\outputs.conf.example | Format-Table Hash, Path
```

Create an app folder for the lab configuration and copy the two templates into it, saving
`outputs.conf.example` as `outputs.conf`. The forwarder's own folder is not writable by a normal
user, so fetch to `C:\soclab` first and then copy:

Runs on: victim (elevated PowerShell)
```powershell
scp "hasker@10.10.56.30:xfer/inputs.conf" "hasker@10.10.56.30:xfer/outputs.conf.example" C:\soclab\
Get-FileHash -Algorithm SHA256 C:\soclab\inputs.conf, C:\soclab\outputs.conf.example | Format-Table Hash, Path
$app = "C:\Program Files\SplunkUniversalForwarder\etc\apps\soclab_inputs\local"
New-Item -ItemType Directory -Force $app | Out-Null
Copy-Item C:\soclab\inputs.conf "$app\inputs.conf"
Copy-Item C:\soclab\outputs.conf.example "$app\outputs.conf"
```

Delete `~/xfer` on the Splunk VM when both hashes are equal on the two sides.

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

Expected: a row per channel that has had events (Security, System, Sysmon and PowerShell at least).
The forwarder also reads the log history that already exists on the victim, so the index holds
events from before the lab: every search and export must use the run window. Then:

Runs on: victim (elevated PowerShell)
```powershell
Set-Service -Name SplunkForwarder -StartupType Manual
Stop-Service -Name SplunkForwarder
```

## 3. Elastic Agent (standalone)

Template: [lab/elastic/elastic-agent.yml.example](../../lab/elastic/elastic-agent.yml.example).

Download the Elastic Agent Windows zip 9.5.6, exactly the `STACK_VERSION` of the Elastic VM, from
https://www.elastic.co/downloads/elastic-agent and extract it to `C:\soclab\`.

Put the lab CA and the template on the victim (runbook 03, section B2; through the Elastic
VM). The CA is a public certificate; copy
it into the transfer folder on the VM, and bring the template from the host:

Runs on: Elastic VM
```bash
mkdir -p ~/xfer
cp ~/elastic/lab-ca.crt ~/xfer/
sha256sum ~/xfer/lab-ca.crt
```

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/elastic/elastic-agent.yml.example hasker@10.10.56.40:xfer/
Get-FileHash -Algorithm SHA256 lab\elastic\elastic-agent.yml.example | Format-Table Hash
```

Runs on: victim (PowerShell)
```powershell
scp "hasker@10.10.56.40:xfer/lab-ca.crt" "hasker@10.10.56.40:xfer/elastic-agent.yml.example" C:\soclab\
Get-FileHash -Algorithm SHA256 C:\soclab\lab-ca.crt, C:\soclab\elastic-agent.yml.example | Format-Table Hash, Path
```

The hash of `lab-ca.crt` must equal the `sha256sum` printed on the VM, and the template's must equal
the host's. Only then delete `~/xfer` on the Elastic VM. Copy `C:\soclab\elastic-agent.yml.example`
over `elastic-agent.yml` in the extracted folder (replace the file that ships there) and open it in
Notepad. Replace `CHANGE_ME` with the `id:api_key` value from runbook 05, step 11, in the file
itself, never in a PowerShell window (event 4104 would record it). Never copy the filled file out of
the victim and never screenshot it.

Runs on: victim (elevated PowerShell, in the extracted Elastic Agent folder)
```powershell
.\elastic-agent.exe install
Get-Service -Name "Elastic Agent" | Format-Table Name, Status, StartType
& "C:\Program Files\Elastic\Agent\elastic-agent.exe" status
```

The installer asks whether to enroll the agent into Fleet: answer `n`. The agent is then installed
standalone and uses the `elastic-agent.yml` prepared above.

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

## Sources to check

- Wazuh agent on Windows: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
- Wazuh `localfile` and Windows event channels: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html
- Splunk Universal Forwarder on Windows: https://docs.splunk.com/Documentation/Forwarder
- Universal Forwarder system requirements: https://docs.splunk.com/Documentation/Forwarder/latest/Forwarder/Systemrequirements
- Compatibility between forwarders and Splunk Enterprise indexers: https://docs.splunk.com/Documentation/Forwarder/latest/Forwarder/Compatibilitybetweenforwardersandindexers
- Splunk Windows event log inputs (`inputs.conf`): https://docs.splunk.com/Documentation/Splunk/latest/Admin/Inputsconf
- Install standalone Elastic Agents: https://www.elastic.co/docs/reference/fleet/install-standalone-elastic-agent
- Elastic Agent standalone configuration: https://www.elastic.co/docs/reference/fleet/elastic-agent-reference-yaml
