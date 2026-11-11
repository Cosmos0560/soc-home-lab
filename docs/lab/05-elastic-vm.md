# 05 Elastic VM

A new Ubuntu Server VM runs Elasticsearch and Kibana as a single node in Docker, with security
and TLS on, ports bound only to the VMnet10 address, and secrets only in a VM-local `.env`
(PLAN.md D14). Docker Desktop on the host is never used: Docker Engine runs inside this VM.

Templates: [lab/elastic/docker-compose.yml](../../lab/elastic/docker-compose.yml) and
[lab/elastic/.env.example](../../lab/elastic/.env.example).

## 1. Create the VM (host)

- Ubuntu Server 24.04 LTS ISO from https://ubuntu.com/download/server; check its sha256 against
  the `SHA256SUMS` file on the same page.
- New VM: 8 GB RAM, 4 vCPU, 80 GB disk. NIC 1 on VMnet10, NIC 2 on NAT, connected for the
  installation (runbook [01](01-network.md)).
- Installer: hostname `elastic`; user name `labadmin` (not your own name); install OpenSSH server
  (so the host can `scp` templates in and exports out); no extra snaps.

After the first boot, set the static address 10.10.56.40 as in runbook 01, section 4, and set
the time zone to UTC, so logs and `date` read like the SIEM:

Runs on: Elastic VM
```bash
sudo timedatectl set-timezone UTC
timedatectl
```

Enable "Synchronize guest time with host" for this VM (VM -> Settings -> Options -> VMware Tools)
and check that `open-vm-tools` is installed:

Runs on: Elastic VM
```bash
systemctl status open-vm-tools --no-pager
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
scp lab/elastic/docker-compose.yml lab/elastic/.env.example labadmin@10.10.56.40:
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
scp labadmin@10.10.56.40:elastic/lab-ca.crt .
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
