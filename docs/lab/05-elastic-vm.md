# 05 Elastic VM

An Ubuntu Server VM runs Elasticsearch and Kibana as a single node in Docker, with security
and TLS on, ports bound only to the VMnet10 address, and secrets only in a VM-local `.env`
(PLAN.md D14). Docker Desktop on the host is never used: Docker Engine runs inside this VM.

The VM already exists (amendment A17): a VMware full clone of the Splunk VM with Splunk fully
removed (`/opt` empty, no `splunk` user or group), hostname `elastic-siem` (kept, amendment A18),
Ubuntu Server 24.04.5, 8 GB RAM, 4 vCPU, 80 GB disk with a root LV of about 77 GB, 4 GB swap, UTC
with NTP synchronised, lab user `hasker`; the owner gave it a new machine-id, new SSH host keys and
a new MAC address. Docker and Elastic were not installed before this runbook. This runbook verifies
the clone instead of creating a VM. Its pre-project snapshot `base-os-installed` stays as it is.

Templates: [lab/elastic/docker-compose.yml](../../lab/elastic/docker-compose.yml) and
[lab/elastic/.env.example](../../lab/elastic/.env.example).

Use SSH from the host (`ssh hasker@10.10.56.40`) instead of the VM console as soon as step 1b is
done: long lines can then be pasted instead of typed.

## 1. Verify the clone, network it, check disk and swap

### 1a. Verify the clone (amendment A17)

A full clone starts as a copy of the Splunk VM, so the identifiers that must be unique are checked.
Print the same values on each of the two VMs and compare them by eye (paste nothing in chat except
"equal" or "differ"):

Runs on: Splunk VM
```bash
cut -c1-8 /etc/machine-id
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
sudo ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub
sudo ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub
ip -br link
```

Runs on: Elastic VM
```bash
cut -c1-8 /etc/machine-id
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
sudo ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub
sudo ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub
ip -br link
```

Expected: the first eight characters of the machine-id differ; every SSH host key fingerprint
differs (a key type that does not exist on either VM prints "No such file", which is fine); the
MAC address of each interface differs between the two VMs. Never write a MAC address or
machine-id into the repository. If any pair is equal, stop and report it: the clone is not yet
independent.

Nothing of the Splunk VM may be left inside the clone:

Runs on: Elastic VM
```bash
hostnamectl
cat /etc/hosts
grep -n "splunk" /etc/hosts
ls -la /opt
getent passwd splunk
getent group splunk
df -h /
sudo lvs
```

Expected: the host name is `elastic-siem` and `/etc/hosts` maps `127.0.1.1` to it; the `grep`
prints nothing (no old hostname); `/opt` is empty; the two `getent` lines print nothing; the root
filesystem is about 77 GB. The host name is kept: nothing is renamed. Paste in chat "equal" or
"differ" for each pair above, and the `df -h /` size line.

### 1b. VMnet10 NIC and the static address 10.10.56.40 (amendment A24)

The Elastic VM is not covered by runbook 01 (that runbook handles the other four VMs). The VM is
on NAT only today. In VM -> Settings, as on the other VMs in sitting 1: the existing Network
Adapter stays on NAT; add Network Adapter 2 as Custom `VMnet10` with "Connect at power on" on.
Boot the VM and read the interface names first:

Runs on: Elastic VM
```bash
ip -br link
```

Then use the pattern that worked on the Splunk VM (runbook 01, section 4): a separate netplan
file, so cloud-init's `/etc/netplan/50-cloud-init.yaml` stays untouched, written as one line of
flow-style YAML (owner decision S1-6; an indented multi-line file lost its indentation when typed
on the Splunk VM). Replace `NAT_IF` and `LAB_IF` with the names from `ip -br link`; on the Splunk
VM, of which this VM is a clone, they are `ens33` (NAT) and `ens37` (VMnet10), but read them here:

Runs on: Elastic VM
```bash
echo 'network: {version: 2, ethernets: {NAT_IF: {optional: true}, LAB_IF: {dhcp4: false, addresses: [10.10.56.40/24]}}}' | sudo tee /etc/netplan/60-vmnet10.yaml
sudo chmod 600 /etc/netplan/60-vmnet10.yaml
sudo netplan generate
sudo netplan apply
```

No gateway and no DNS on the VMnet10 interface. Disconnect NAT afterwards (VM -> Removable
Devices -> Network Adapter -> Disconnect).

Then run the ping-matrix rows for 10.10.56.40 (the table in runbook 01, section 5, says which
targets answer):

Runs on: Elastic VM
```bash
ip -br addr
ip route
for ip in 10.10.56.1 10.10.56.10 10.10.56.20 10.10.56.30 10.10.56.50; do ping -c 1 -W 2 "$ip" > /dev/null && echo "$ip up" || echo "$ip no reply"; done
```

Expected: `10.10.56.40/24` on the VMnet10 interface; `ip route` shows only `10.10.56.0/24` while NAT
is disconnected; replies only from Linux VMs that are powered on. From another powered-on Linux VM,
`ping -c 1 10.10.56.40` now answers.

Time comes from one source only: enable "Synchronize guest time with host" for this VM (VM ->
Settings -> Options -> VMware Tools) and turn NTP off (described by the owner):

Runs on: Elastic VM
```bash
sudo timedatectl set-ntp false
timedatectl
systemctl status open-vm-tools --no-pager
```

Expected: `Time zone: Etc/UTC` (or `UTC`) and `NTP service: inactive`. If the zone is different,
`sudo timedatectl set-timezone UTC`.

### 1c. Disk: the whole volume group in the root volume (amendment A17)

The disk target is about 80 GB, all of it allocated to the root logical volume. The owner reports
a root LV of about 77 GB with about 66 GB free; check that the volume group has nothing left
over:

Runs on: Elastic VM
```bash
df -h /
sudo vgs
sudo lvs
```

Expected: `df -h /` shows about 77 GB and `VFree` is `0`. Only if `vgs` shows free space (`VFree`
above zero), extend the root logical volume and its filesystem in one step. The path comes from
`lvs` (the example is the installer's usual name):

Runs on: Elastic VM
```bash
sudo lvextend -r -l +100%FREE /dev/mapper/ubuntu--vg-ubuntu--lv
df -h /
sudo vgs
```

VERIFY: the logical volume path (`lvs` prints the real name), and `lvextend -r -l +100%FREE`
(which resizes the filesystem as well) against the Ubuntu Server documentation "Logical Volume
Manager" and the `lvextend` manual page.

### 1d. Swap stays, swappiness 1 (amendment A17)

The 4 GB swap is kept. Elasticsearch must not be swapped out, so the kernel is told to swap only
to avoid running out of memory, and the compose template locks the Elasticsearch heap in RAM
(`bootstrap.memory_lock=true` with the `memlock` ulimits, amendment A12; heap 2 GB):

Runs on: Elastic VM
```bash
swapon --show
echo "vm.swappiness=1" | sudo tee /etc/sysctl.d/98-swappiness.conf
sudo sysctl --system
sysctl vm.swappiness
```

Expected: one swap area of about 4 GB; `vm.swappiness = 1`, also after a reboot. The memory lock
itself is checked in step 6 (`mlockall`).

VERIFY: `vm.swappiness=1` together with `bootstrap.memory_lock` against Elastic's "Disable
swapping" guidance in the Elasticsearch documentation for your `STACK_VERSION` (it lists
disabling swap, swappiness 1 and memory lock as alternatives; this lab uses the last two).

### 1e. Stay on Ubuntu 24.04.x (amendment A22)

`do-release-upgrade` is never run in this project. Turn the upgrade prompt off:

Runs on: Elastic VM
```bash
grep -n '^Prompt' /etc/update-manager/release-upgrades
sudo sed -i 's/^Prompt=.*/Prompt=never/' /etc/update-manager/release-upgrades
grep -n '^Prompt' /etc/update-manager/release-upgrades
lsb_release -ds
```

Expected: `Prompt=never` and `Ubuntu 24.04.x LTS`. Security updates of 24.04 are still applied in
NAT windows (`sudo apt-get update`, `sudo apt-get upgrade`), for example at the start of step 2.

VERIFY: the file `/etc/update-manager/release-upgrades` and the value `Prompt=never` against the
Ubuntu Server documentation on release upgrades.

### 1f. SSH from the host and the victim

The host copies templates in and exports out with `scp` as `hasker`, and the victim later fetches
files from this VM (runbook 03, section B2). Check the SSH server, then enable `ufw` with SSH from
the host and the victim only:

Runs on: Elastic VM
```bash
systemctl is-active ssh
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 10.10.56.1 to any port 22 proto tcp
sudo ufw allow from 10.10.56.10 to any port 22 proto tcp
sudo ufw enable
sudo ufw status numbered
```

Expected: `Status: active` and exactly these two rules.

`ufw` does not protect the Elastic ports: Docker's published ports bypass it, which is why the
compose template binds them to 10.10.56.40 only (PLAN.md D14).

## 2. Docker Engine from Docker's apt repository (NAT window)

These commands follow Docker's "Install Docker Engine on Ubuntu" page (apt repository method). The
versions they installed are in `versions.md`.

Runs on: Elastic VM
```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo docker version
sudo docker compose version
```

The runbooks use `sudo docker`; the user is not added to the `docker` group (that group is
equivalent to root).

## 3. Kernel setting for Elasticsearch

Runs on: Elastic VM
```bash
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf
sudo sysctl --system
sysctl vm.max_map_count
```

Expected: `vm.max_map_count = 262144`.

## 4. Copy the templates to the VM

From the repository folder on the host (VMnet10 only, outbound from the host):

Runs on: host (PowerShell, in the repository folder)
```powershell
scp lab/elastic/docker-compose.yml lab/elastic/.env.example hasker@10.10.56.40:
```

## 5. Fill `.env` (VM only)

Runs on: Elastic VM
```bash
mkdir -p ~/elastic && cd ~/elastic
mv ~/docker-compose.yml ~/.env.example .
cp .env.example .env
chmod 600 .env
openssl rand -hex 16
openssl rand -hex 16
openssl rand -hex 32
```

Edit `.env` with `nano .env`: put the first random value in `ELASTIC_PASSWORD`, the second in
`KIBANA_PASSWORD`, the third (longer) one in `ENCRYPTION_KEY`, and `9.5.6` in `STACK_VERSION` (the
version this lab runs, `versions.md`). The passwords are hexadecimal on purpose: they contain no
character that `.env` or the shell would interpret. Keep `LAB_IP=10.10.56.40`.
Store the two passwords and the key in your password manager. Then check that no `CHANGE_ME` is
left and that the file is private:

Runs on: Elastic VM
```bash
grep -c CHANGE_ME .env
ls -l .env
```

Expected: `0`, and `-rw-------`.

## 6. Start the stack

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose up -d
sudo docker compose ps
```

The first start pulls the images, which took about 15 minutes (NAT window). The `setup` container
creates the CA and certificates, waits for Elasticsearch and sets the
`kibana_system` password, then exits. After a few minutes `es01` and `kibana` show `healthy`.
If one does not, read its log and report the last lines (remove any value from `.env` first):

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose logs --tail 50 es01
```

To recreate one service after a change in the compose file or in `.env`, name it and leave its
dependencies alone. Without `--no-deps` the chain kibana -> es01 -> setup starts again:

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose up -d --no-deps kibana
```

Never run `docker compose down -v`: `-v` deletes the volumes with the certificates and all data.
`es01` and `kibana` have `restart: unless-stopped`, so they come back after a reboot of the VM.

Check the bindings: both ports must listen on 10.10.56.40 only, never on `0.0.0.0`:

Runs on: Elastic VM
```bash
sudo ss -tlnp | grep -E ':(9200|5601) '
```

Check memory locking and the heap (enter the `elastic` password when curl asks):

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose cp es01:/usr/share/elasticsearch/config/certs/ca/ca.crt ./lab-ca.crt
curl --cacert lab-ca.crt -u elastic -w '\nHTTP %{http_code}\n' "https://10.10.56.40:9200/_nodes?filter_path=**.mlockall,**.heap_max_in_bytes&pretty"
free -h
sudo docker stats --no-stream
```

Expected: `HTTP 200` (a wrong `elastic` password gives `HTTP 401`), `"mlockall" : true`, a heap of
about 2 GB, and the two containers within 4 GB and 2 GB.

## 7. Record versions and image digests

Runs on: Elastic VM (in ~/elastic)
```bash
. ./.env && sudo docker image inspect --format '{{index .RepoDigests 0}}' "docker.elastic.co/elasticsearch/elasticsearch:${STACK_VERSION}" "docker.elastic.co/kibana/kibana:${STACK_VERSION}"
sudo docker version --format '{{.Server.Version}}'
```

Paste in chat: `STACK_VERSION`, both digests, the Docker Engine version. Never paste `.env`.

## 8. TLS from the host browser

Copy the lab CA certificate to the host (a public certificate, not a secret) and print its
fingerprint on the VM:

Runs on: Elastic VM (in ~/elastic)
```bash
openssl x509 -in lab-ca.crt -noout -fingerprint -sha256 -subject
```

Runs on: host (PowerShell, in a folder outside the repository)
```powershell
scp hasker@10.10.56.40:elastic/lab-ca.crt .
```

Open `https://10.10.56.40:5601` in the host browser. The browser warns because it does not know
the lab CA. Open the certificate viewer, check that the issuing CA's SHA-256 fingerprint equals
the one printed above, then continue. The lab CA is not imported into the host's trust store. Log in
as `elastic`.

## 9. Kibana in UTC (amendment A10)

Kibana -> Stack Management -> Advanced Settings -> "Timezone for date formatting"
(`dateFormat:tz`) -> `UTC` -> Save.

VERIFY: the setting's label and place match the Kibana advanced settings page for your
STACK_VERSION.

Then turn usage collection off: Advanced Settings -> Global Settings -> usage collection -> off ->
Save.

## 10. Integration assets and prebuilt rules (NAT window)

Kibana fetches these from Elastic's package registry, so do this while NAT is connected
(PLAN.md D14, R6):

1. Kibana -> Integrations -> search "Windows" -> Windows -> Settings -> Install Windows assets.
2. Same for "System".
3. Security -> Rules -> Detection rules -> "Add Elastic rules" -> install all prebuilt rules
   (Phase 3 decides which built-in rules to enable).
4. Filter the rule list by "Enabled rules" and disable what it shows: two prebuilt rules were
   enabled by default.

The installed versions are in `versions.md`.

Disconnect NAT afterwards, and check that there is no default route (`ip route`).

## 11. API key for the standalone Elastic Agent

Kibana -> Dev Tools -> Console, run:

Runs on: Elastic VM (Kibana Dev Tools in the host browser)
```text
POST /_security/api_key
{
  "name": "soclab-standalone-agent",
  "role_descriptors": {
    "standalone_agent": {
      "cluster": ["monitor"],
      "indices": [
        {
          "names": ["logs-*-*", "metrics-*-*", "traces-*-*", "synthetics-*-*"],
          "privileges": ["auto_configure", "create_doc"]
        }
      ]
    }
  }
}
```

The agent's events arrived in the Phase 2 field check with a key made in this step.

The response contains `id` and `api_key`. The agent needs them joined as `id:api_key`. Put that
value straight into your password manager; do not screenshot the response and do not paste it in
chat. Runbook 06 places it in the agent's configuration on the victim.

## 12. Snapshot

When the victim's Elastic Agent ingests events (runbook 06), shut the Elastic VM down
with `sudo poweroff` only and take `SIEM-ready` (runbook [02](02-snapshots.md)). Phase 3 retakes it after
the project's rules are installed. Do not run `docker compose stop` first: containers that were stopped
by hand stay stopped at the next boot (`unless-stopped`), the others start by themselves. The owner's
snapshot was made this way.

## Sources to check

- Install Docker Engine on Ubuntu: https://docs.docker.com/engine/install/ubuntu/
- Elasticsearch with Docker Compose (security, certificates, memory lock):
  https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose
- `vm.max_map_count`: https://www.elastic.co/docs/deploy-manage/deploy/self-managed/vm-max-map-count
- Kibana advanced settings: https://www.elastic.co/docs/reference/kibana/advanced-settings
- Standalone Elastic Agent and its API key:
  https://www.elastic.co/docs/reference/fleet/grant-access-to-elasticsearch
- Elastic Security prebuilt rules: https://www.elastic.co/docs/solutions/security/detect-and-alert
- Elasticsearch, disable swapping (swappiness, memory lock):
  https://www.elastic.co/docs/deploy-manage/deploy/self-managed/setup-configuration-memory
- Ubuntu Server: https://ubuntu.com/server/docs
- Ubuntu Server, release upgrades: https://documentation.ubuntu.com/server/how-to/software/upgrade-your-release/
- Netplan reference: https://netplan.readthedocs.io/
