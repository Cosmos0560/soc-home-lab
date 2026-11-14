# 07 Splunk VM

The Splunk VM already exists from an earlier course: Ubuntu Server 24.04.5, hostname
`splunk-server` (kept, amendment A18), lab user `hasker`, and Splunk Enterprise 9.3.0 in
`/opt/splunk` with boot-start, already in the Free licence group, instrumentation off, no indexed
data (PLAN.md D5, D10, amendments A9, A13, A14). The owner reports that the 9.3 line reached end
of support on 2026-07-24 and that 9.3.0 is its first, unpatched release. Because the VM holds no
data, this runbook removes that install and installs the current Splunk Enterprise release, with
the Free licence for the whole project (risk R3 resolved), behind a firewall that replaces the
authentication Splunk Free does not have (amendment A15, threat T13).

If you decide to stay on 9.3.0 instead: say so in chat before this sitting. Sections 2 and 3 are
then skipped, this runbook is rewritten to document the existing install, and the README
Limitations state that the Splunk version is past end of support. Section 1 (firewall) applies
either way.

Template: [lab/splunk/indexes.conf](../../lab/splunk/indexes.conf).

Before you start: runbook [01](01-network.md) is done for this VM (static 10.10.56.30 on `ens37`;
`ens33` is NAT). The
commands below run Splunk as the dedicated user `splunk`: every `splunk` command is written
`sudo -u splunk /opt/splunk/bin/splunk ...`, because a command run as root would leave root-owned
files under `/opt/splunk` that the service user cannot write. Work at the VM console or over SSH
from the host's lab address (10.10.56.1), not over the NAT address, so that section 1 does not
cut your own session.

## 1. Firewall first: Splunk Free has no authentication (amendment A15)

With the Free licence there is no login: anyone who can reach port 8000 (Splunk Web) or 8089
(management) is an administrator, and during a run that would include a compromised victim. The
firewall is therefore set before Splunk is reinstalled, and never loosened. `ufw` is effective
here because Splunk does not run in Docker (Docker's published ports bypass `ufw`; that is the
Elastic VM's case, not this one).

Done in sitting 1 (2026-11-14), while the VM still ran Splunk 9.3.0; these are the steps as
run. Look at what the earlier course left:

Runs on: Splunk VM
```bash
sudo ufw status numbered
```

In sitting 1 `ufw` was inactive with no rules, so nothing had to be reset. (If rules from
somewhere else are listed, stop and report them instead of building on top of them.) Then:

Runs on: Splunk VM
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 10.10.56.10 to any port 9997 proto tcp
sudo ufw allow from 10.10.56.1 to any port 8000 proto tcp
sudo ufw allow from 10.10.56.1 to any port 8089 proto tcp
sudo ufw allow from 10.10.56.1 to any port 22 proto tcp
sudo ufw allow from 10.10.56.10 to any port 22 proto tcp
sudo ufw enable
sudo ufw status numbered
```

`sudo ufw enable` asks "Command may disrupt existing ssh connections. Proceed with operation
(y|n)?": answer `y`. The interactive form is the runbook form (a mistyped `--force` cost two
attempts in sitting 1).

Expected, and seen in sitting 1: `Status: active` and exactly five rules: 9997/tcp from
10.10.56.10 (the forwarder); 8000/tcp and 8089/tcp from 10.10.56.1 (the host); 22/tcp from
10.10.56.1 and from 10.10.56.10 (the file transfers of runbook 03, section B2, amendment A23).
Nothing is allowed from Kali (10.10.56.50), from the NAT network or from "Anywhere". The gate
checks that this section lists exactly these five rules (`python -m soclab check`, runbooks).

Check from the host that Splunk Web answers on the lab address and not on the VM's NAT address
(read the NAT address with `ip -br addr` on the VM while NAT is connected; it is never written
down):

Runs on: host (PowerShell)
```powershell
Test-NetConnection 10.10.56.30 -Port 8000
Test-NetConnection <NAT address of the Splunk VM> -Port 8000
```

Expected, and seen in sitting 1: `TcpTestSucceeded : True` for 10.10.56.30 and `False` for the
NAT address. The checks from the victim (8000 and 8089 must be `False`) are in section 7; they
were not reported from sitting 1 and are still open.

## 2. Remove the old Splunk 9.3.0 install (amendment A14)

Find out how the old install starts and who owns it, then stop it and turn boot-start off:

Runs on: Splunk VM
```bash
ls -ld /opt/splunk
systemctl list-unit-files | grep -i splunk
ls /etc/init.d | grep -i splunk
dpkg -l | grep -i splunk
id splunk
sudo /opt/splunk/bin/splunk stop
sudo /opt/splunk/bin/splunk disable boot-start
```

Lines that print nothing are fine (no systemd unit, no init script, no package, or no `splunk`
user). Then remove the files and whatever start-up entry the listing showed. If `dpkg -l` listed
a `splunk` package, the old install came from a `.deb`: remove it with the first line; otherwise
leave that line out.

Runs on: Splunk VM
```bash
sudo apt-get purge splunk
sudo rm -rf /opt/splunk
sudo rm -f /etc/systemd/system/Splunkd.service /etc/init.d/splunk
sudo systemctl daemon-reload
```

Check that nothing is left:

Runs on: Splunk VM
```bash
ls -la /opt
systemctl list-unit-files | grep -i splunk
ls /etc/init.d | grep -i splunk
dpkg -l | grep -i splunk
ps -eo user,pid,comm | grep -i splunk
sudo ss -tlnp | grep -E ':(8000|8089|9997) '
id splunk
```

Expected: `/opt` is empty; the `grep` lines print nothing (the `ps` line may show only the `grep`
itself); no listener on 8000, 8089 or 9997. `id splunk` may still show the old service user: keep
it and skip the `useradd` in section 3. Report anything else in chat before going on.

VERIFY: `splunk stop`, `splunk disable boot-start` and the list of what an uninstall must remove
against "Uninstall Splunk Enterprise" for the version being removed (9.3); the unit and init
script names above are the defaults and yours may differ: use the names the first block printed.

## 3. Install the current Splunk Enterprise release (amendment A14)

The download and the install happen in a NAT window of the Splunk VM, with your own splunk.com
account. No licence key or password is written in this repository or pasted in chat.

1. On the host, sign in at splunk.com, open the Splunk Enterprise download page, choose Linux and
   the `.tgz` package, and copy the "Command Line (wget)" link. Note the version number and the
   checksum that the page publishes beside the download (paste the version in chat for
   `versions.md`).

VERIFY: that the version offered is a supported release (not past its end-of-support date)
against the Splunk software support policy page, and that Ubuntu 24.04 on x86-64 is in its system
requirements.

2. Connect the NAT adapter (Network Adapter, the first one) on the Splunk VM and check that a default route exists. Apply
   the pending 24.04 security updates while the window is open, then download and verify the
   file:

Runs on: Splunk VM
```bash
ip route
sudo apt-get update
sudo apt-get upgrade
cd ~
wget -O splunk.tgz "<the wget link from the download page>"
sha512sum splunk.tgz
```

Compare the hash with the checksum on the download page, character by character. If they differ,
delete `splunk.tgz` and stop: report it.

VERIFY: the checksum algorithm the download page publishes (the command above assumes SHA-512;
use `sha256sum` or `md5sum` if the page lists that instead) and the wget link form.

3. Create the dedicated non-root user (skip the first line if `id splunk` in section 2 showed
   that it exists), unpack, and hand over ownership:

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

4. The admin account is created at first start from a seed file, so no password is typed on a
   command line or lands in the shell history. Create the file with an editor:

Runs on: Splunk VM
```bash
sudo -u splunk nano /opt/splunk/etc/system/local/user-seed.conf
```

   Type three lines: the stanza header `[user_info]`, then the `USERNAME` setting with the value
   `admin`, then the `PASSWORD` setting with a long random value from your password manager. The
   value is never written in this repository and never pasted in chat. Save and close.

VERIFY: the stanza and setting names of `user-seed.conf` against the "user-seed.conf" page of the
Splunk Admin Manual for your version.

5. First start as the `splunk` user, then check that the seed file is gone, or at least holds no
   plaintext password:

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk start --accept-license --answer-yes --no-prompt
sudo ls -l /opt/splunk/etc/system/local/user-seed.conf
sudo grep -ciE '^[[:space:]]*PASSWORD' /opt/splunk/etc/system/local/user-seed.conf
```

Expected: `ls` says "No such file or directory" (Splunk deletes the seed after it has created the
account). If the file still exists, the `grep` count must be `0`; if it is not, delete the file
(`sudo rm /opt/splunk/etc/system/local/user-seed.conf`) and report it. The count never shows the
value.

VERIFY: the `start` flags (`--accept-license --answer-yes --no-prompt`) and what Splunk does with
the seed file after first start against "Create secure administrator credentials" and the install
page for your version.

6. Enable start at boot under systemd, with Splunk still running as `splunk`:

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
restart Splunkd`.

7. Disconnect the NAT adapter and check that no default route is left:

Runs on: Splunk VM
```bash
ip route
```

Expected: only `10.10.56.0/24`.

## 4. Free licence group at once, and instrumentation off (amendment A14)

Do this immediately after the install, before anything else is configured, so the VM never
indexes under a licence the project does not use.

From the host browser open `http://10.10.56.30:8000` and sign in as `admin` (this is the only
time the admin password is used). Settings -> Licensing -> Change license group -> Free license
-> Save -> Restart now. After the restart Splunk Web opens without a login page: that is Splunk
Free, and the reason for section 1.

Then Settings -> Instrumentation: turn off every data-sharing switch the page offers (usage data
and support data), so the VM never tries to send anything out during a NAT window.

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk list licenser-groups
sudo -u splunk /opt/splunk/bin/splunk version
```

Expected: the `Free` group with `is_active:1`, every other group `is_active:0`. Paste in chat the
Splunk version and "licence group: Free"; `versions.md` records the licence type once, and no
`run.yaml` carries a licence field.

What Free means for this project (PLAN.md D5): no scheduled searches and no alerts, so in every
Splunk write-up "detected" means that the committed search, run ad hoc or as a saved search,
returns the attack events for the run window; and a daily indexing limit that one victim's logs
do not approach.

VERIFY: the menu path "Change license group", the `list licenser-groups` output form, the Free
licence limits and the Instrumentation switches against "About Splunk Free" and "Share data in
Splunk Enterprise" for your version.

## 5. Host name, time zone, no release upgrade (amendments A18, A22)

The host name stays `splunk-server`; nothing is renamed. Check that the OS and Splunk agree:

Runs on: Splunk VM
```bash
hostnamectl
grep -n "127.0.1.1" /etc/hosts
sudo -u splunk /opt/splunk/bin/splunk show servername
sudo -u splunk /opt/splunk/bin/splunk show default-hostname
```

Expected: `splunk-server` four times. Report a difference in chat instead of changing it. The VM's
display name in VMware must contain no earlier course name (runbook 01, section 3); an old
display name goes into `.local/denylist.txt` on the host, never into the repository or chat.

VERIFY: `show servername` and `show default-hostname` against the Splunk CLI reference for your
version.

Set the time zone of the OS to UTC, and enable "Synchronize guest time with host" for the VM
(VM -> Settings -> Options -> VMware Tools):

Runs on: Splunk VM
```bash
sudo timedatectl set-timezone UTC
timedatectl
```

The VM stays on Ubuntu 24.04.x. `do-release-upgrade` is never run in this project; turn the
upgrade prompt off so no login banner or tool offers it:

Runs on: Splunk VM
```bash
grep -n '^Prompt' /etc/update-manager/release-upgrades
sudo sed -i 's/^Prompt=.*/Prompt=never/' /etc/update-manager/release-upgrades
grep -n '^Prompt' /etc/update-manager/release-upgrades
lsb_release -ds
```

Expected: `Prompt=never` and `Ubuntu 24.04.x LTS`. Security updates of 24.04 are still applied
with `sudo apt-get update` and `sudo apt-get upgrade` in NAT windows.

VERIFY: the file `/etc/update-manager/release-upgrades` and the value `Prompt=never` against the
Ubuntu Server documentation on release upgrades.

## 6. The `soclab` index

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

## 7. Receiving port 9997, and the firewall checks (amendment A15)

Runs on: Splunk VM
```bash
sudo -u splunk /opt/splunk/bin/splunk enable listen 9997
sudo -u splunk /opt/splunk/bin/splunk display listen
sudo ss -tlnp | grep -E ':(8000|8089|9997) '
sudo ufw status verbose
```

VERIFY: `enable listen` and `display listen` against the Splunk documentation "Enable a receiver"
for your version.

Now prove the rules of section 1 from both sides. From the host, Splunk Web and the management
port answer:

Runs on: host (PowerShell)
```powershell
Test-NetConnection 10.10.56.30 -Port 8000
Test-NetConnection 10.10.56.30 -Port 8089
```

Expected: `TcpTestSucceeded : True` twice.

From the victim (powered on, NAT disconnected), only the forwarder port and SSH answer:

Runs on: victim (PowerShell)
```powershell
Test-NetConnection 10.10.56.30 -Port 8000
Test-NetConnection 10.10.56.30 -Port 8089
Test-NetConnection 10.10.56.30 -Port 9997
Test-NetConnection 10.10.56.30 -Port 22
```

Expected: `False` for 8000 and 8089, `True` for 9997 and 22. If 8000 or 8089 answers from the
victim, stop: the Splunk VM must not be used for a run until `sudo ufw status verbose` shows the
rules of section 1 and this check passes. Paste the four results in chat (True or False only).
The check is repeated after every change to the Splunk VM's network or firewall.

VERIFY: `Test-NetConnection -Port` on the victim's Windows 10 build (it is part of the built-in
NetTCPIP module).

## 8. The two add-ons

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

## 9. Splunk Web in UTC (amendment A10)

Splunk Web (`http://10.10.56.30:8000` from the host browser) -> the user menu (top bar) ->
Preferences -> Global -> Time zone -> `(GMT) Coordinated Universal Time` -> Apply.

VERIFY: the menu path against the Splunk documentation "Set user preferences" for your version.

## 10. Check that nothing else exists (amendment A9, reduced by A14)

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

## 11. Snapshot

When the victim's forwarder delivers events to `index=soclab` (runbook 06), shut the Splunk VM
down (`sudo systemctl stop Splunkd`, then `sudo poweroff`) and take `SIEM-ready` (runbook
[02](02-snapshots.md)). Phase 3 retakes it after the saved searches are installed. The
pre-project snapshots `before-soc-home-lab` and `splunk-free-ready` stay as they are; no runbook
reverts to them.

## Sources to check

- Install Splunk Enterprise on Linux: https://docs.splunk.com/Documentation/Splunk/latest/Installation/InstallonLinux
- Uninstall Splunk Enterprise: https://docs.splunk.com/Documentation/Splunk/latest/Installation/UninstallSplunkEnterprise
- Splunk Enterprise download page and published checksums: https://www.splunk.com/en_us/download/splunk-enterprise.html
- Splunk software support policy (supported versions and end-of-support dates): https://www.splunk.com/en_us/legal/splunk-software-support-policy.html
- System requirements for Splunk Enterprise: https://docs.splunk.com/Documentation/Splunk/latest/Installation/Systemrequirements
- user-seed.conf: https://docs.splunk.com/Documentation/Splunk/latest/Admin/User-seedconf
- Create secure administrator credentials: https://docs.splunk.com/Documentation/Splunk/latest/Security/Secureyouradminaccount
- Run Splunk Enterprise as a systemd service: https://docs.splunk.com/Documentation/Splunk/latest/Admin/RunSplunkassystemdservice
- About Splunk Free: https://docs.splunk.com/Documentation/Splunk/latest/Admin/MoreaboutSplunkFree
- Splunk licence types: https://docs.splunk.com/Documentation/Splunk/latest/Admin/TypesofSplunklicenses
- Share data in Splunk Enterprise (instrumentation): https://docs.splunk.com/Documentation/Splunk/latest/Admin/Shareperformancedata
- Splunk Enterprise admin and CLI reference: https://docs.splunk.com/Documentation/Splunk/latest/Admin/CLIadmincommands
- Create and manage indexes (`indexes.conf`): https://docs.splunk.com/Documentation/Splunk/latest/Indexer/Setupmultipleindexes
- Enable a receiver: https://docs.splunk.com/Documentation/Forwarder/latest/Forwarder/Enableareceiver
- Splunk Add-on for Microsoft Windows: https://docs.splunk.com/Documentation/AddOns/released/Windows/About
- Splunk Add-on for Sysmon: https://docs.splunk.com/Documentation/AddOns/released/MSSysmon/About
- Splunkbase: https://splunkbase.splunk.com/
- Ubuntu Server, firewall (`ufw`): https://documentation.ubuntu.com/server/how-to/security/firewalls/
- Ubuntu Server, release upgrades: https://documentation.ubuntu.com/server/how-to/software/upgrade-your-release/
- Test-NetConnection: https://learn.microsoft.com/en-us/powershell/module/nettcpip/test-netconnection
