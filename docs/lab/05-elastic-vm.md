# 05 Elastic VM

An Ubuntu Server VM runs Elasticsearch and Kibana as a single node in Docker, with security
and TLS on, ports bound only to the VMnet10 address, and secrets only in a VM-local `.env`
(PLAN.md D14). Docker Desktop on the host is never used: Docker Engine runs inside this VM.

The VM already exists (amendment A14): a VMware full clone of the Splunk VM's base operating
system, hostname `elastic-siem`, 8 GB RAM, LVM of about 78 GB, lab user `hasker`; the owner
regenerated its machine-id and SSH host keys. This runbook verifies the clone instead of creating
a VM. Its VMware display name is renamed to `elastic` in runbook [01](01-network.md), section 3.

Templates: [lab/elastic/docker-compose.yml](../../lab/elastic/docker-compose.yml) and
[lab/elastic/.env.example](../../lab/elastic/.env.example).

## 1. Verify the clone, name it, network it, size the disk

### 1a. The clone really is a different machine (amendment A14)

A full clone starts as a copy of the Splunk VM's base system, so the identifiers that must be
unique are checked. Print the same values on both VMs and compare them by eye (paste nothing in
chat except "equal" or "differ"):

Runs on: Splunk VM, Elastic VM
```bash
cut -c1-8 /etc/machine-id
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
ip -br link
```

Expected: the first eight characters of the machine-id differ; the SSH host key fingerprints
differ; the MAC address of the VMnet10 interface differs between the two VMs (and between the
VMnet10 and NAT interfaces of each). Never write a MAC address or machine-id into the repository.
If any pair is equal, stop and report it: the clone is not yet independent.

`/etc/hosts` must not carry the old hostname of the Splunk VM or the pre-rename name of this VM:

Runs on: Elastic VM
```bash
cat /etc/hosts
grep -nE "splunk|elastic-siem" /etc/hosts
```

Expected: the `grep` prints nothing once the rename of step 1b is done.

### 1b. Hostname `elastic` (amendment A15)

Runs on: Elastic VM
```bash
hostnamectl
sudo hostnamectl set-hostname elastic
grep -n "127.0.1.1" /etc/hosts
```

If `/etc/hosts` still maps `127.0.1.1` to `elastic-siem` (or to the Splunk VM's name), change that
name to `elastic` with `sudo nano /etc/hosts`, then run `hostnamectl` and the `grep -nE` of step
1a again.

VERIFY: `hostnamectl set-hostname` and the `/etc/hosts` convention against the Ubuntu Server
documentation for 24.04 (the 127.0.1.1 line is Ubuntu's convention, not a standard).

### 1c. VMnet10 NIC and the static address 10.10.56.40 (amendment A18)

The Elastic VM is not covered by runbook 01 (that runbook handles the four VMs that existed before
the project). In VM -> Settings: Network Adapter (the first one) Custom `VMnet10`, "Connect at
power on" on; Network Adapter 2 NAT, "Connected" and "Connect at power on" off (add the adapter if
the clone has only one). Boot the VM, then configure the static address as in runbook 01, section
4 ("Elastic VM and Splunk VM"), with `10.10.56.40/24`: find the interface names with `ip -br
link`, write `/etc/netplan/60-vmnet10.yaml`, remove the VMnet10 interface from any other netplan
file, then `sudo chmod 600`, `sudo netplan try`, `sudo netplan apply`.

Then run the ping matrix of runbook 01, section 5, again, so the rows for 10.10.56.40 exist (the
victim, Splunk, Wazuh and Kali rows, when powered on, must now answer or not exactly as the table
there says):

Runs on: Elastic VM
```bash
ip -br addr
ip route
for ip in 10.10.56.1 10.10.56.10 10.10.56.20 10.10.56.30 10.10.56.50; do ping -c 1 -W 2 "$ip" > /dev/null && echo "$ip up" || echo "$ip no reply"; done
```

Expected: `10.10.56.40/24` on the VMnet10 interface; `ip route` shows only `10.10.56.0/24` while NAT
is disconnected; replies only from Linux VMs that are powered on.

Set the time zone to UTC, so logs and `date` read like the SIEM, and enable "Synchronize guest
time with host" for this VM (VM -> Settings -> Options -> VMware Tools):

Runs on: Elastic VM
```bash
sudo timedatectl set-timezone UTC
timedatectl
systemctl status open-vm-tools --no-pager
```

### 1d. Disk: use the whole volume group for the root volume (amendment A14)

The disk target is about 80 GB, all of it allocated to the root logical volume. Ubuntu's installer
often leaves part of the volume group unallocated, so check:

Runs on: Elastic VM
```bash
df -h /
sudo vgs
sudo lvs
```

If `vgs` shows free space (`VFree` above zero), extend the root logical volume and its filesystem
in one step. The path comes from `lvs` (the example is the installer's usual name):

Runs on: Elastic VM
```bash
sudo lvextend -r -l +100%FREE /dev/mapper/ubuntu--vg-ubuntu--lv
df -h /
sudo vgs
```

Expected: `df -h /` shows about 78 GB, `VFree` is `0`. Paste the before and after `df -h /` size
lines in chat.

VERIFY: the logical volume path (`lvs` prints the real name), and `lvextend -r -l +100%FREE`
(which resizes the filesystem as well) against the Ubuntu Server documentation "Logical Volume
Manager" and the `lvextend` manual page.

### 1e. SSH from the host and the victim

The host copies templates in and exports out with `scp` as `hasker`, and the victim later fetches
files from this VM (runbook 03, section B2). Check the SSH server, and if `ufw` is active allow
SSH from the host and the victim only:

Runs on: Elastic VM
```bash
systemctl is-active ssh
sudo ufw status
sudo ufw allow from 10.10.56.1 to any port 22 proto tcp
sudo ufw allow from 10.10.56.10 to any port 22 proto tcp
```

## 2. Docker Engine from Docker's apt repository (NAT window)

VERIFY: compare every command in this step with Docker's "Install Docker Engine on Ubuntu" page
(apt repository method) on the day you install.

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
openssl rand -base64 24
openssl rand -base64 24
openssl rand -hex 32
```

Edit `.env` with `nano .env`: put the first random value in `ELASTIC_PASSWORD`, the second in
`KIBANA_PASSWORD`, the hex value in `ENCRYPTION_KEY`, and the newest 9.x GA version from
https://www.elastic.co/downloads/elasticsearch in `STACK_VERSION`. Keep `LAB_IP=10.10.56.40`.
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

The `setup` container creates the CA and certificates, waits for Elasticsearch and sets the
`kibana_system` password, then exits. After a few minutes `es01` and `kibana` show `healthy`.
If one does not, read its log and report the last lines (remove any value from `.env` first):

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose logs --tail 50 es01
```

Check the bindings: both ports must listen on 10.10.56.40 only, never on `0.0.0.0`:

Runs on: Elastic VM
```bash
sudo ss -tlnp | grep -E ':(9200|5601) '
```

Check memory locking and the heap (enter the `elastic` password when curl asks):

Runs on: Elastic VM (in ~/elastic)
```bash
sudo docker compose cp es01:/usr/share/elasticsearch/config/certs/ca/ca.crt ./lab-ca.crt
curl --cacert lab-ca.crt -u elastic "https://10.10.56.40:9200/_nodes?filter_path=**.mlockall,**.heap_max_in_bytes&pretty"
free -h
sudo docker stats --no-stream
```

Expected: `"mlockall" : true`, a heap of about 2 GB, and the two containers within 4 GB and 2 GB.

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
the one printed above, then continue. Importing the lab CA into the host's trust store is
optional and your decision; Claude does not change host settings. Log in as `elastic`.

## 9. Kibana in UTC (amendment A10)

Kibana -> Stack Management -> Advanced Settings -> "Timezone for date formatting"
(`dateFormat:tz`) -> `UTC` -> Save.

VERIFY: the setting's label and place match the Kibana advanced settings page for your
STACK_VERSION.

## 10. Integration assets and prebuilt rules (NAT window)

Kibana fetches these from Elastic's package registry, so do this while NAT is connected
(PLAN.md D14, R6):

1. Kibana -> Integrations -> search "Windows" -> Windows -> Settings -> Install Windows assets.
2. Same for "System".
3. Security -> Rules -> Detection rules -> "Add Elastic rules" -> install all prebuilt rules
   (they are installed disabled; Phase 3 decides which built-in rules to enable).

VERIFY: menu names against the Elastic Security and Fleet/Integrations documentation for your
STACK_VERSION.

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

VERIFY: the privileges match Elastic's "Grant standalone Elastic Agents access to
Elasticsearch" page for your STACK_VERSION.

The response contains `id` and `api_key`. The agent needs them joined as `id:api_key`. Put that
value straight into your password manager; do not screenshot the response and do not paste it in
chat. Runbook 06 places it in the agent's configuration on the victim.

## 12. Snapshot

When the victim's Elastic Agent ingests events (runbook 06), shut the Elastic VM down
(`sudo docker compose stop`, then `sudo poweroff`) and take `SIEM-ready` (runbook
[02](02-snapshots.md)). Phase 3 retakes it after the project's rules are installed.

## Sources to check

- Install Docker Engine on Ubuntu: https://docs.docker.com/engine/install/ubuntu/
- Elasticsearch with Docker Compose (security, certificates, memory lock):
  https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose
- `vm.max_map_count`: https://www.elastic.co/docs/deploy-manage/deploy/self-managed/vm-max-map-count
- Kibana advanced settings: https://www.elastic.co/docs/reference/kibana/advanced-settings
- Standalone Elastic Agent and its API key:
  https://www.elastic.co/docs/reference/fleet/grant-access-to-elasticsearch
- Elastic Security prebuilt rules: https://www.elastic.co/docs/solutions/security/detect-and-alert
- Ubuntu Server: https://ubuntu.com/server/docs
