# 07 Splunk VM

The Splunk VM already exists from an earlier course (PLAN.md D10, amendment A9). It is renamed,
cleaned of what this project does not need, and given the `soclab` index, a receiving port, the
two add-ons, UTC display, and a recorded licence type (risk R3).

Template: [lab/splunk/indexes.conf](../../lab/splunk/indexes.conf).

Before you start: runbook [01](01-network.md) is done for this VM (static 10.10.56.30). The
commands assume Splunk Enterprise in `/opt/splunk` on Linux; if yours is elsewhere, use your path
and tell Claude.

## 1. Rename the VM and the host (amendment A9)

1. VMware Workstation: rename the VM's display name to `splunk` (VM -> Settings -> Options ->
   General -> Virtual machine name).
2. Add the VM's old display name and old hostname to `.local/denylist.txt` on the host. Never
   write them anywhere in the repository or in chat.
3. Inside the VM:

Runs on: Splunk VM
```bash
hostnamectl
sudo hostnamectl set-hostname splunk
grep -n "127.0.1.1" /etc/hosts
```

If `/etc/hosts` still maps `127.0.1.1` to the old name, change that name to `splunk` with
`sudo nano /etc/hosts`. Then rename Splunk's own server and default host names:

Runs on: Splunk VM
```bash
sudo /opt/splunk/bin/splunk set servername splunk
sudo /opt/splunk/bin/splunk set default-hostname splunk
sudo /opt/splunk/bin/splunk restart
```

VERIFY: `set servername` and `set default-hostname` against the Splunk CLI reference for your
version (both ask for the Splunk admin credentials).

Set the time zone of the OS to UTC as well:

Runs on: Splunk VM
```bash
sudo timedatectl set-timezone UTC
```

## 2. Credentials

If the Splunk admin account still has a password from the course, change it now (Splunk Web ->
Settings -> Users -> admin -> Edit) and keep the new one in your password manager. The same for
the Linux account you log in with (`passwd`).

## 3. List, then disable or remove, what the project does not need (A9)

Runs on: Splunk VM
```bash
sudo /opt/splunk/bin/splunk display app
sudo /opt/splunk/bin/splunk list index
```

For each app or index that came from the course and is not a default Splunk app, decide:

- disable an app: `sudo /opt/splunk/bin/splunk disable app <app_name>`;
- remove an index and its data: `sudo /opt/splunk/bin/splunk remove index <index_name>`
  (irreversible; only for indexes you are sure about).

Then restart Splunk. Report in chat which apps and indexes you disabled or removed, by name only
if the name says nothing private. From now on, every search and every screenshot uses only
`index=soclab`.

VERIFY: `display app`, `disable app`, `list index` and `remove index` against the Splunk CLI
reference for your version.

## 4. The `soclab` index

The index lives in an app named `soc_home_lab` (the same app that receives the project's saved
searches in Phase 3). Copy the template from the host:

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/splunk/indexes.conf <splunk-user>@10.10.56.30:
```

Runs on: Splunk VM
```bash
sudo mkdir -p /opt/splunk/etc/apps/soc_home_lab/local
sudo mv ~/indexes.conf /opt/splunk/etc/apps/soc_home_lab/local/indexes.conf
sudo chown -R splunk:splunk /opt/splunk/etc/apps/soc_home_lab
sudo /opt/splunk/bin/splunk restart
sudo /opt/splunk/bin/splunk list index soclab
```

VERIFY: the user that owns `/opt/splunk` (`ls -ld /opt/splunk`); use that user in the `chown`
line if it is not `splunk`.

## 5. Receiving port 9997

Runs on: Splunk VM
```bash
sudo /opt/splunk/bin/splunk enable listen 9997
sudo /opt/splunk/bin/splunk display listen
sudo ss -tlnp | grep -E ':(8000|9997) '
sudo ufw status
```

VERIFY: `enable listen` and `display listen` against the Splunk documentation "Enable a receiver"
for your version.

If `ufw` is active, allow 9997 from the victim and 8000 from the host only:

Runs on: Splunk VM
```bash
sudo ufw allow from 10.10.56.10 to any port 9997 proto tcp
sudo ufw allow from 10.10.56.1 to any port 8000 proto tcp
```

## 6. The two add-ons

On the host, download from Splunkbase (your account): "Splunk Add-on for Microsoft Windows" and
"Splunk Add-on for Sysmon". Copy the two `.tgz` files to the VM with `scp` as in step 4, then:

Runs on: Splunk VM
```bash
sudo /opt/splunk/bin/splunk install app ~/<windows-addon-file>.tgz
sudo /opt/splunk/bin/splunk install app ~/<sysmon-addon-file>.tgz
sudo /opt/splunk/bin/splunk restart
sudo /opt/splunk/bin/splunk display app
```

VERIFY: `install app` against the Splunk CLI reference, and each add-on's Splunkbase page for
where it must be installed (search head and indexer: here both are this VM).

Paste in chat the two add-on versions for `versions.md`.

## 7. Splunk Web in UTC (amendment A10)

Splunk Web (`http://10.10.56.30:8000` from the host browser) -> your user name (top bar) ->
Preferences -> Global -> Time zone -> `(GMT) Coordinated Universal Time` -> Apply.

VERIFY: the menu path against the Splunk documentation "Set user preferences" for your version.

## 8. Licence type (risk R3)

Splunk Web -> Settings -> Licensing. Note the licence group (for example Enterprise Trial, Free,
Enterprise or Developer) and, if shown, the expiry date. Paste only these two facts in chat,
never a licence key or file. Or from the CLI:

Runs on: Splunk VM
```bash
sudo /opt/splunk/bin/splunk list licenser-groups
sudo /opt/splunk/bin/splunk version
```

VERIFY: `list licenser-groups` against the Splunk CLI reference for your version.

With a Free licence there are no scheduled searches or alerts, so "detected" in Splunk will mean
"the committed search returns the attack events for the run window" (PLAN.md D5), and the
write-ups say so.

## 9. Snapshot

When the victim's forwarder delivers events to `index=soclab` (runbook 06), shut the Splunk VM
down (`sudo /opt/splunk/bin/splunk stop`, then `sudo poweroff`) and take `SIEM-ready` (runbook
[02](02-snapshots.md)). Phase 3 retakes it after the saved searches are installed.

## Sources to check

- Splunk Enterprise admin and CLI reference: https://docs.splunk.com/Documentation/Splunk/latest/Admin/CLIadmincommands
- Create and manage indexes (`indexes.conf`): https://docs.splunk.com/Documentation/Splunk/latest/Indexer/Setupmultipleindexes
- Enable a receiver: https://docs.splunk.com/Documentation/Forwarder/latest/Forwarder/Enableareceiver
- Splunk licence types: https://docs.splunk.com/Documentation/Splunk/latest/Admin/TypesofSplunklicenses
- Splunk Add-on for Microsoft Windows: https://docs.splunk.com/Documentation/AddOns/released/Windows/About
- Splunk Add-on for Sysmon: https://docs.splunk.com/Documentation/AddOns/released/MSSysmon/About
- Splunkbase: https://splunkbase.splunk.com/
