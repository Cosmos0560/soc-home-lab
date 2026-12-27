# 10 Kali

Kali is powered on only for T1110.001 (password guessing over SMB, PLAN.md D7 #1). It needs
netexec and the word list [lab/kali/wordlist.txt](../../lab/kali/wordlist.txt).

Before you start: runbook [01](01-network.md) is done for Kali (static 10.10.56.50 on `eth1`;
`eth0` is NAT). Do all work in this runbook signed in as `kali`.

## 1. Hardware, name, account, time (host and Kali)

Memory (owner decision S1-5): Kali keeps 6 GB, because the owner also uses it outside the lab.
The T1110.001 scenario is then victim 6 + SIEM 8 + Kali 6 = 20 GB of the host's 32 GB. Lower Kali
to 4 GB (VM -> Settings -> Memory, VM powered off) if the host becomes slow. In VM -> Settings ->
Options -> VMware Tools: "Synchronize guest time with host" on.

Host name: the owner renamed Kali to `kali` in sitting 1 (2026-11-14); it is on the sanitizer
allowlist (owner decision S1-3):

Runs on: Kali
```bash
sudo hostnamectl set-hostname kali
```

and the `127.0.1.1` line of `/etc/hosts` was changed to the new name with an editor.

Account (owner decision S1-4): Kali keeps the owner's personal account for work outside the lab.
All lab work on Kali is done as the separate account `kali`, which the owner created with the same
groups. Log in as `kali` for everything in these runbooks; the personal account is never named in
the repository, in chat or in `run.yaml`, and it is not on the allowlist, so the sanitizer would
redact it. Check, then set the time zone:

Runs on: Kali
```bash
whoami
hostname
sudo timedatectl set-timezone UTC
sudo timedatectl set-ntp false
timedatectl
```

Expected: `kali` twice, `Time zone: Etc/UTC` (or `UTC`), and NTP off: the time comes from VMware
Tools only. The password of `kali` lives only in
your password manager.

## 2. netexec

Reported in sitting 1: Kali 2026.2 (rolling) with netexec 1.5.1, installed with apt; the binary
is `/usr/bin/nxc`, and `netexec` is the same program.

Runs on: Kali
```bash
netexec --version
grep -E "^(VERSION|VERSION_ID)=" /etc/os-release
```

If the command is missing (after a reinstall of Kali), install it during a NAT window:

Runs on: Kali
```bash
sudo apt update
sudo apt install -y netexec
netexec --version
```

Paste the netexec version and the Kali release in chat for `versions.md` if they differ from the
values above.

## 3. The word list (amendment A2)

The burst rule needs at least 10 failed logons per source address within 5 minutes. A list of 20
generic words plus the real password as its last line gives 20 failures before the one success.
The committed list never contains the lab password.

Copy the list to the home folder of `kali`. Kali's SSH server is enabled at boot
(`sudo systemctl enable --now ssh`):

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/kali/wordlist.txt kali@10.10.56.50:
```

Runs on: Kali
```bash
whoami
wc -l ~/wordlist.txt
```

Expected: `kali` and `20`.

## 4. Disconnect the installer ISOs on every VM (amendment A25)

An installer ISO left in a VM's virtual CD/DVD drive stores a host path in the VM's settings,
can be booted by mistake, and may show up in a window you later crop. Do this for all five VMs
(victim, Wazuh, Splunk, Elastic, Kali), each powered off. State on 2026-12-26, read by the owner from
the VMs' settings files: "Connect at power on" is off on all five. Kali uses the physical drive; the
victim, Splunk and Elastic VMs still name an ISO image, which is not connected (step 3 not done):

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

This section is used in Phase 5; the whole run is in the
[T1110.001 procedure](procedures/t1110-001-smb-password-guessing.md). Append the password of `labuser` as the last line without it entering the shell
history:

Runs on: Kali
```bash
bash -c 'cp ~/soclab/wordlist.txt ~/wordlist.txt; read -r -s -p "labuser password (not echoed): " pw; echo; printf "%s\n" "$pw" >> ~/wordlist.txt; wc -l ~/wordlist.txt'
```

Expected: `21`. The guessing run uses netexec's SMB module with local-account authentication
against the victim, for example:

Runs on: Kali
```bash
date -u +%Y-%m-%dT%H:%M:%SZ
netexec smb 10.10.56.10 -u labuser -p ~/wordlist.txt --local-auth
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
