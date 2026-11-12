# 10 Kali

Kali is powered on only for T1110.001 (password guessing over SMB, PLAN.md D7 #1). It needs 3 GB
of RAM for those runs (amendment A20), netexec, and the word list [lab/kali/wordlist.txt](../../lab/kali/wordlist.txt).

Before you start: runbook [01](01-network.md) is done for Kali (static 10.10.56.50).

## 1. Hardware, name, time (host and Kali)

In VM -> Settings (VM powered off): Memory 3072 MB (down from 8 GB, amendment A20), Processors 2;
Options -> VMware Tools -> "Synchronize guest time with host" on. The host name is not changed
(amendment A18): it is the one reported in sitting 1 (runbook 01, section 0). Then in Kali:

Runs on: Kali
```bash
hostname
sudo timedatectl set-timezone UTC
timedatectl
```

If the Kali account still uses the documented default credentials, change the password now
(`passwd`) and keep it in your password manager.

## 2. netexec

Runs on: Kali
```bash
netexec --version
```

If the command is missing, install it during a NAT window:

Runs on: Kali
```bash
sudo apt update
sudo apt install -y netexec
netexec --version
```

VERIFY: the package name against the Kali tools page for netexec.

Paste the netexec version in chat for `versions.md`, together with the Kali release:

Runs on: Kali
```bash
grep -E "^(VERSION|VERSION_ID)=" /etc/os-release
```

## 3. The word list (amendment A2)

The burst rule needs at least 10 failed logons per source address within 5 minutes. A list of 20
generic words plus the real password as its last line gives 20 failures before the one success.
The committed list never contains the lab password.

Copy the list to Kali. Kali needs its SSH server running for this (`sudo systemctl start ssh`;
stop it again afterwards with `sudo systemctl stop ssh`):

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/kali/wordlist.txt <kali-user>@10.10.56.50:
```

Runs on: Kali
```bash
mkdir -p ~/soclab
mv ~/wordlist.txt ~/soclab/wordlist.txt
wc -l ~/soclab/wordlist.txt
```

Expected: `20`.

## 4. Disconnect the installer ISOs on every VM (amendment A25)

An installer ISO left in a VM's virtual CD/DVD drive stores a host path in the VM's settings,
can be booted by mistake, and may show up in a window you later crop. Do this for all five VMs
(victim, Wazuh, Splunk, Elastic, Kali), each powered off:

1. VM -> Settings -> CD/DVD (SATA or IDE).
2. Untick "Connected" and "Connect at power on".
3. Under "Connection", choose "Use physical drive" (auto detect) instead of "Use ISO image file",
   so no ISO path remains in the settings; or select the drive and click Remove.

Check each VM's Settings summary: the CD/DVD line must not name an `.iso` file. Do this before
the VM's snapshots (`S00-clean-os` is the first one for the victim, `K10-ready` for Kali; the
SIEM VMs' `SIEM-ready` come later), so the setting is part of them. If a VM already has a later
snapshot, runbook 02 rule 6 applies.

VERIFY: the names "Use physical drive" and "Connect at power on" against the VMware Workstation
Pro documentation for your Workstation version.

## 5. Snapshot `K10-ready`

Shut Kali down and take `K10-ready` (powered off, runbook [02](02-snapshots.md)). The snapshot
has the 20-word list without the password and no ISO attached.

## 6. At run time (Phase 5): append the password, run, revert

This section is used in Phase 5; the exact netexec command is in the T1110.001 procedure written
in Phase 3. Append the password of `labuser` as the last line without it entering the shell
history:

Runs on: Kali
```bash
read -r -s -p "labuser password (not echoed): " pw; echo
printf '%s\n' "$pw" >> ~/soclab/wordlist.txt
unset pw
wc -l ~/soclab/wordlist.txt
```

Expected: `21`. The guessing run uses netexec's SMB module with local-account authentication
against the victim, for example:

Runs on: Kali
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
netexec smb 10.10.56.10 -u labuser -p ~/soclab/wordlist.txt --local-auth
date -u +%Y-%m-%dT%H:%M:%SZ
```

VERIFY: the `--local-auth` option and how netexec reads a password file in `netexec smb --help`
for your netexec version.

Count the failed attempts (lines marked as failures in netexec's output, expected 20) and write
the number into `run.yaml` as `failed_attempts`; the two `date` lines give `start_utc` and
`end_utc` (`time_source: kali-clock`). netexec's output is never copied into the repository.

After the run, revert Kali to `K10-ready`; that also removes the appended password.

## Sources to check

- netexec documentation: https://www.netexec.wiki/
- Kali netexec package: https://www.kali.org/tools/netexec/
- Kali documentation: https://www.kali.org/docs/
