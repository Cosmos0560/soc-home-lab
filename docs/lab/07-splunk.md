# 07 Splunk VM

The Splunk VM already exists from an earlier course, with Ubuntu Server 24.04.4 and the hostname
`splunk-server`, and without Splunk (PLAN.md D5, D10, amendments A9, A13, A15). It gets a neutral
name, a fresh install of Splunk Enterprise under the trial licence, the `soclab` index, a
receiving port, the two add-ons, UTC display, and a recorded licence install date and expiry
(risk R3).

Template: [lab/splunk/indexes.conf](../../lab/splunk/indexes.conf).

Before you start: runbook [01](01-network.md) is done for this VM (static 10.10.56.30). The lab
Linux user is `hasker`. The commands below run Splunk as the dedicated user `splunk` that step 1
creates: every `splunk` command is therefore written `sudo -u splunk /opt/splunk/bin/splunk ...`,
because a command run as root would leave root-owned files under `/opt/splunk` that the service
user cannot write.

## 1. Install Splunk Enterprise (amendment A13)

The download and the install happen in a NAT window of the Splunk VM. Everything is done with
your own splunk.com account; no licence key or password is written in this repository or pasted in
chat.

1. On the host, sign in at splunk.com, open the Splunk Enterprise download page, choose Linux and
   the `.tgz` package, and copy the "Command Line (wget)" link. Note the version number and the
   checksum that the page publishes beside the download (paste the version in chat for
   `versions.md`).
2. Connect Network Adapter 2 (NAT) on the Splunk VM and check that a default route exists, then
   download and verify the file:

Runs on: Splunk VM
```bash
ip route
cd ~
wget -O splunk.tgz "<the wget link from the download page>"
sha512sum splunk.tgz
```

Compare the hash with the checksum on the download page, character by character. If they differ,
delete `splunk.tgz` and stop: report it.

VERIFY: the checksum algorithm the download page publishes (the command above assumes SHA-512;
use `sha256sum` or `md5sum` if the page lists that instead) and the wget link form.

3. Create the dedicated non-root user, unpack, and hand over ownership:

Runs on: Splunk VM
```bash
sudo useradd --create-home --shell /usr/sbin/nologin splunk
sudo tar -xzf ~/splunk.tgz -C /opt
sudo chown -R splunk:splunk /opt/splunk
rm ~/splunk.tgz
ls -ld /opt/splunk
```

Expected: `/opt/splunk` owned by `splunk splunk`.

VERIFY: the unpack and ownership steps against the Splunk documentation "Install Splunk
Enterprise on Linux" (tarball method) for the version you downloaded.

4. First start, as the `splunk` user. Splunk asks for the licence acceptance and for the admin
   user name and its password. Use the user name `admin` and a long random value from your
   password manager, which keeps it (it is never written here and never pasted in chat):

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk start --accept-license
```

VERIFY: the first-run prompts (or the `user-seed.conf` alternative) against the same install page.

5. Enable start at boot, with Splunk still running as `splunk`:

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
sudo systemctl start Splunkd
systemctl is-enabled Splunkd
systemctl is-active Splunkd
ps -eo user,pid,comm | grep splunkd
```

Expected: `enabled`, `active`, and every `splunkd` line owned by `splunk`, not `root`.

VERIFY: the `enable boot-start` flags and the systemd unit name (`Splunkd`) against "Run Splunk
Enterprise as a systemd service" for your version. From here on, restart with `sudo systemctl
restart Splunkd`; the `sudo -u splunk .../splunk restart` form is used below only if the unit
name differs.

6. Splunk Web: from the host browser open `http://10.10.56.30:8000` and sign in as `admin`. The
   VM starts under the Splunk Enterprise trial licence (Settings -> Licensing: licence group
   "Enterprise Trial" or the name your version shows). Note the install date now, and the expiry
   date that Licensing shows; paste both in chat (never a licence key or file). The trial length is
   stated in the Splunk documentation, not here.

Runs on: Splunk VM
```bash
date -u +%Y-%m-%d
```

VERIFY: trial length and what the licence becomes at expiry (Splunk Free) against "Splunk
Enterprise Trial" and "About Splunk Free" in the Splunk documentation.

7. Disconnect Network Adapter 2 (NAT) and check that no default route is left:

Runs on: Splunk VM
```bash
ip route
```

Expected: only `10.10.56.0/24`.

## 2. Names and time zone (amendment A15)

The hostname is renamed in sitting 1 (before Splunk exists); this step is the check and the
repair. In VMware the display name of the VM is `splunk` (runbook 01, section 3); the old
display name and the old hostname go into `.local/denylist.txt` on the host (never anywhere in
the repository or in chat).

Runs on: Splunk VM
```bash
hostnamectl
sudo hostnamectl set-hostname splunk
grep -n "127.0.1.1" /etc/hosts
```

If `/etc/hosts` still maps `127.0.1.1` to `splunk-server`, change that name to `splunk` with
`sudo nano /etc/hosts`. Then check Splunk's own server and default host names, and change them
if they differ (Splunk reads the hostname at its first start, so after a correct rename they
already match):

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk show servername
sudo -u splunk /opt/splunk/bin/splunk show default-hostname
sudo -u splunk /opt/splunk/bin/splunk set servername splunk
sudo -u splunk /opt/splunk/bin/splunk set default-hostname splunk
sudo systemctl restart Splunkd
```

VERIFY: `show` and `set servername` / `set default-hostname` against the Splunk CLI reference for
your version (each asks for the Splunk admin credentials).

Set the time zone of the OS to UTC as well, and enable "Synchronize guest time with host" for the
VM (VM -> Settings -> Options -> VMware Tools):

Runs on: Splunk VM
```bash
sudo timedatectl set-timezone UTC
timedatectl
```

## 3. The `soclab` index

The index lives in an app named `soc_home_lab` (the same app that receives the project's saved
searches in Phase 3). Copy the template from the host:

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/splunk/indexes.conf hasker@10.10.56.30:
```

Runs on: Splunk VM
```bash
sudo mkdir -p /opt/splunk/etc/apps/soc_home_lab/local
sudo mv ~/indexes.conf /opt/splunk/etc/apps/soc_home_lab/local/indexes.conf
sudo chown -R splunk:splunk /opt/splunk/etc/apps/soc_home_lab
sudo systemctl restart Splunkd
sudo -u splunk /opt/splunk/bin/splunk list index soclab
```

## 4. Receiving port 9997, and the firewall

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk enable listen 9997
sudo -u splunk /opt/splunk/bin/splunk display listen
sudo ss -tlnp | grep -E ':(8000|9997) '
sudo ufw status
```

VERIFY: `enable listen` and `display listen` against the Splunk documentation "Enable a receiver"
for your version.

If `ufw` is active, allow 9997 from the victim, 8000 from the host only, and SSH (port 22) from
the host and the victim for the file transfers of runbook 03, section B2:

Runs on: Splunk VM
```bash
sudo ufw allow from 10.10.56.10 to any port 9997 proto tcp
sudo ufw allow from 10.10.56.1 to any port 8000 proto tcp
sudo ufw allow from 10.10.56.1 to any port 22 proto tcp
sudo ufw allow from 10.10.56.10 to any port 22 proto tcp
```

## 5. The two add-ons

On the host, download from Splunkbase (your account): "Splunk Add-on for Microsoft Windows" and
"Splunk Add-on for Sysmon". Copy the two `.tgz` files to the VM's `/tmp` (the `splunk` user
cannot read your home directory), install them, and remove the copies:

Runs on: host (PowerShell, in the folder with the downloads)
```powershell
scp <windows-addon-file>.tgz <sysmon-addon-file>.tgz hasker@10.10.56.30:/tmp/
```

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk install app /tmp/<windows-addon-file>.tgz
sudo -u splunk /opt/splunk/bin/splunk install app /tmp/<sysmon-addon-file>.tgz
sudo systemctl restart Splunkd
sudo -u splunk /opt/splunk/bin/splunk display app
rm /tmp/<windows-addon-file>.tgz /tmp/<sysmon-addon-file>.tgz
```

VERIFY: `install app` against the Splunk CLI reference, and each add-on's Splunkbase page for
where it must be installed (search head and indexer: here both are this VM).

Paste in chat the two add-on versions for `versions.md`.

## 6. Splunk Web in UTC (amendment A10)

Splunk Web (`http://10.10.56.30:8000` from the host browser) -> your user name (top bar) ->
Preferences -> Global -> Time zone -> `(GMT) Coordinated Universal Time` -> Apply.

VERIFY: the menu path against the Splunk documentation "Set user preferences" for your version.

## 7. Licence record (risk R3, amendment A13)

Splunk Web -> Settings -> Licensing. Confirm the licence group is the Enterprise trial and note
the expiry date again; or from the CLI:

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk list licenser-groups
sudo -u splunk /opt/splunk/bin/splunk version
```

VERIFY: `list licenser-groups` against the Splunk CLI reference for your version.

Paste in chat: the install date from step 1, the expiry date, and the Splunk version. They go
into `versions.md`. The plan (PLAN.md D5, A13): the Splunk runs of Phases 3-5 are scheduled
inside the trial; after expiry the VM runs as Splunk Free, which has no scheduled searches or
alerts, so a run made then uses the D5 definition of "detected" (the committed search returns the
attack events for the run window) and its `run.yaml` says `siem_licence: free`. Every Splunk
write-up states which licence its run had.

## 8. Check that nothing else exists (amendment A9, reduced by A13)

Because Splunk was installed fresh, there is nothing to clean up. Check that the VM holds only
Splunk's default apps and indexes plus this project's:

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk display app
sudo -u splunk /opt/splunk/bin/splunk list index
```

Expected: Splunk's own default apps, `soc_home_lab` and the two add-ons; Splunk's default
indexes and `soclab`. Report anything else in chat before touching it. Every search and every
screenshot uses only `index=soclab`.

VERIFY: `display app` and `list index` against the Splunk CLI reference for your version.

## 9. Snapshot

When the victim's forwarder delivers events to `index=soclab` (runbook 06), shut the Splunk VM
down (`sudo systemctl stop Splunkd`, then `sudo poweroff`) and take `SIEM-ready` (runbook
[02](02-snapshots.md)). Phase 3 retakes it after the saved searches are installed.

## Sources to check

- Install Splunk Enterprise on Linux: https://docs.splunk.com/Documentation/Splunk/latest/Installation/InstallonLinux
- Splunk Enterprise download page and published checksums: https://www.splunk.com/en_us/download/splunk-enterprise.html
- Run Splunk Enterprise as a systemd service: https://docs.splunk.com/Documentation/Splunk/latest/Admin/RunSplunkassystemdservice
- Splunk Enterprise trial and Splunk Free: https://docs.splunk.com/Documentation/Splunk/latest/Admin/MoreaboutSplunkFree
- Splunk Enterprise admin and CLI reference: https://docs.splunk.com/Documentation/Splunk/latest/Admin/CLIadmincommands
- Create and manage indexes (`indexes.conf`): https://docs.splunk.com/Documentation/Splunk/latest/Indexer/Setupmultipleindexes
- Enable a receiver: https://docs.splunk.com/Documentation/Forwarder/latest/Forwarder/Enableareceiver
- Splunk licence types: https://docs.splunk.com/Documentation/Splunk/latest/Admin/TypesofSplunklicenses
- Splunk Add-on for Microsoft Windows: https://docs.splunk.com/Documentation/AddOns/released/Windows/About
- Splunk Add-on for Sysmon: https://docs.splunk.com/Documentation/AddOns/released/MSSysmon/About
- Splunkbase: https://splunkbase.splunk.com/
