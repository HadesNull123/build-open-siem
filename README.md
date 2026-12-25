# Build Open SIEM

**English** | [Tiếng Việt](README_vi.md) | [简体中文](README_zh-CN.md) | [日本語](README_ja.md) | [한국어](README_ko.md)

**Deploy a complete open-source SIEM, XDR and SOC stack (Wazuh, Kafka, Vector, SeaweedFS, Suricata, Zeek, MISP, Shuffle, DFIR-IRIS, Velociraptor, Keycloak, OpenBao, Falco, Kyverno and 30+ more) on plain VMs, from one temporary bootstrap server: a staged setup wizard, Minimal / Full / Custom packages, every log through a Kafka queue, remote install over SSH, CIS hardening, an optional host firewall, end-to-end verification, a live topology map, a final report, and a safe decommission of the bootstrap server.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.5.0-informational)
![Target OS](https://img.shields.io/badge/target-Ubuntu%2022.04%20%7C%2024.04%20%7C%20Debian%2012-E95420?logo=ubuntu&logoColor=white)
![Bootstrap](https://img.shields.io/badge/bootstrap-FastAPI%20%2B%20SQLite-009688?logo=fastapi&logoColor=white)
![Console](https://img.shields.io/badge/console-Next.js%20%2B%20Tailwind%20%2B%20shadcn%2Fui-000000?logo=nextdotjs&logoColor=white)
![Hardening](https://img.shields.io/badge/hardening-CIS%20L1%2FL2-success)
![Status](https://img.shields.io/badge/status-beta-orange)

---

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [Features](#features)
- [Where it runs](#where-it-runs)
- [Quick start](#quick-start)
- [The setup wizard](#the-setup-wizard)
- [Packages: Minimal, Full, Custom](#packages-minimal-full-custom)
- [You already have some of it (brownfield)](#you-already-have-some-of-it-brownfield)
- [Installing the nodes](#installing-the-nodes)
  - [Remote install over SSH](#remote-install-over-ssh)
  - [Exported scripts](#exported-scripts)
  - [Ports and the firewalls](#ports-and-the-firewalls)
- [The log pipeline: everything through a queue](#the-log-pipeline-everything-through-a-queue)
- [Capacity and sizing](#capacity-and-sizing)
- [High availability: what fails over](#high-availability-what-fails-over)
- [Components and roles](#components-and-roles)
- [Open-source software used](#open-source-software-used)
- [Security model](#security-model)
- [OS hardening (CIS)](#os-hardening-cis)
- [Services that survive restarts](#services-that-survive-restarts)
- [Integrations and end-to-end verification](#integrations-and-end-to-end-verification)
- [Topology map and report](#topology-map-and-report)
- [Decommissioning the bootstrap server](#decommissioning-the-bootstrap-server)
- [The web console](#the-web-console)
- [What has been tested](#what-has-been-tested)
- [Comparison with similar projects](#comparison-with-similar-projects)
- [Screenshots](#screenshots)
- [Roadmap and known limitations](#roadmap-and-known-limitations)
- [Contributing, security and license](#contributing-security-and-license)

Step-by-step instructions, from the first command to adding modules months later, are in the **[user guide](docs/user-guide.md)**. The full architecture, the design decisions and the phased rollout plan are in [docs/deployment-plan.md](docs/deployment-plan.md).

## Why

Building an open-source security stack is not the hard part. Wiring 20 to 40 tools together across many servers, keeping certificates and passwords consistent, hardening every host, proving that logs actually arrive and are never silently dropped, and documenting what was built is where projects stall. Build Open SIEM turns that into a repeatable process:

1. Start a small **bootstrap server** with one command (Docker). It prints a random web login once.
2. In the **setup wizard**, size the cluster stage by stage: Wazuh core, then the log queue, then high availability, then the modules. Tell it what you already run, and it integrates with it instead of installing it again.
3. Install every machine **over SSH from the web console**, or with a **downloaded script**, or with one `curl` command on the machine.
4. The bootstrap server is the **rendezvous point**: it hands out certificates, generated secrets and the addresses of the other services, and waits until every node and every integration is verified.
5. When everything is green, it writes a **deployment report** with a **topology map**, you take the encrypted **handover package** (and a copy in OpenBao), and you **delete the bootstrap server**. Nothing in the running system depends on it, and new agents keep enrolling.

## How it works

```mermaid
flowchart LR
  subgraph B[Bootstrap server - temporary]
    UI[Web console<br/>Next.js, server rendered]
    API[FastAPI API]
    DB[(SQLite: plan, state, events<br/>secrets AES-256-GCM)]
    CA[Internal CA<br/>key encrypted]
  end
  OP[Operator] -- browser: wizard, remote install, map --> UI --> API
  OP -- siemctl --> API
  API -- SSH: upload installer + one-time password --> N
  N[Nodes] -- register, certs, secrets, peers, progress, health --> API
  subgraph Log path
    S[Log sources] --> F[Vector forwarders] --> K[(Kafka siem-logs)] --> C[Queue consumer on each manager] --> M[Wazuh managers] --> I[(Wazuh indexer)]
    F -. raw archive .-> O[(SeaweedFS S3<br/>Object Lock)]
    I -. snapshots .-> O
  end
```

Install flow on each node:

```mermaid
sequenceDiagram
  participant N as Node (root)
  participant B as Bootstrap
  N->>B: GET /install.sh (TLS public key pinned)
  N->>B: GET /api/v1/plan (install password)
  N->>N: roles, hardening [Y/n], firewall [y/N], log path
  N->>B: POST /register -> node token, role names
  N->>B: GET bundle (lib + role scripts, sha256 checked)
  loop each role: common, hardening, roles..., hardening-post, firewall
    N->>B: progress per step (live in the console)
    N->>B: certs / secrets / peer addresses when needed
    N->>B: health checks + integration checks
  end
  N->>B: poll cluster state until COMPLETE
  N->>N: save inventory, drop the token: no further dependency
```

## Features

- **Staged setup wizard** in the web console and in `siemctl design`: core, queue, HA, modules. Each stage is locked in order; unlocking a stage unlocks the later ones. Size presets only pre-fill the counts; every count stays editable.
- **Packages**: **Minimal** (the smallest complete SIEM), **Full** (every tool), **Custom** (pick each tool). The console and `siemctl tools --package` show the exact tools each package installs, grouped by category, with the machines, vCPU, RAM and disk it needs.
- **Brownfield**: for each component, "already have it?" Give its address and credentials, test the connection, and get the settings to apply on your side (Kafka topic, user and ACLs; Prometheus scrape jobs; Wazuh queue consumer...).
- **Every log through a queue.** Sources -> Vector forwarders -> Kafka (RF 3, min ISR 2, 7 days) -> a consumer on each Wazuh manager -> Wazuh, with a pacer on each manager so Wazuh is never fed faster than it can analyse. The flows that cannot be queued are listed with the reason.
- **Remote install over SSH** from the console or `siemctl remote`: host key checked and pinned on first use, credentials in memory only, batches with retry and resume, a confirmation dialog for every install.
- **CIS hardening on by default** (`[Y/n]`) on every node and on the bootstrap host; per-module application hardening; an **optional nftables allow-list** built from the topology (`[y/N]`), that cannot cut your SSH session.
- **Production services**: systemd units with restart policies, Docker services with `unless-stopped` and live restore, log rotation, file limits; everything comes back after a crash or a reboot.
- **Tools are wired together, then proven to work** with synthetic events through every flow. The cluster is `COMPLETE` only when every node and every integration passes.
- **Topology map** in the console and as a self-contained SVG in the report and the handover package.
- **Safe decommission**: checks, encrypted handover package, copy of the secrets and CA key to OpenBao, then a wipe that overwrites every file.
- **Add modules months later**: `siemctl restore` (or `install-bootstrap.sh --restore`) starts a new bootstrap server from the handover package with the same CA and secrets; new machines follow the Wazuh version that runs now, and `install.sh --refresh` updates the machines that must know about them.
- **Every port has an owner**: each port belongs to the cluster, log-intake or admin network (`cluster_cidr`, `trusted_cidr`, `admin_cidr`), and UFW, Docker's chain and the optional nftables firewall all follow the same classes.
- **One machine per component, or clusters that fail over**: one of each core component is accepted with its single points of failure listed; with several, the indexers, managers, Kafka, SeaweedFS and OpenBao form real clusters, and optional floating addresses (`intake_vip`, `dashboard_vip`, keepalived) keep one address for syslog devices and analysts on a healthy machine.
- **Wazuh 4.14 or 5.0**: chosen once per cluster in the wizard (`wazuh_major`). Wazuh 5 clusters get token enrollment over 1517 with 1514/1515 closed, a local Wazuh 5 agent that reads the queue on every manager, and retention set on its data streams; what Wazuh 5 cannot do yet is refused or listed as manual ([user guide, section 13](docs/user-guide.md#13-wazuh-414-or-wazuh-50)).
- **New console**: Next.js server rendering, Tailwind CSS, shadcn/ui, responsive, dark and light themes, CSRF protection, strict security headers.
- **Script export** per tool, per group or all-in-one, with each tool's name, purpose and category written in the script.
- **Runs anywhere**: plain VMs on any hypervisor or cloud; SeaweedFS is the default object store; no virtual IP needed (optional on one layer-2 network) and no Kubernetes for the SOC tools.

## Where it runs

| Machine | Supported | Notes |
|---|---|---|
| Target nodes | **Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12**, x86_64, fresh install | Run as root (or a user with sudo for remote install). Other systems are refused unless `--skip-os-check`. Outbound internet or mirrors for packages and images. |
| Bootstrap server | Any Linux with Docker Engine and Compose v2 (the script installs them on Ubuntu and Debian) | 2 vCPU, 2 GB RAM. Reachable by every node on TCP 8443. Temporary. |
| Where | VMware, Proxmox, Hyper-V, KVM, bare metal, or any cloud | Nothing depends on a cloud service: no managed load balancer, no virtual IP, no cloud object store. Agents get every manager in their list; forwarders are listed on the devices. |
| Object storage | SeaweedFS (installed, S3 with Object Lock) by default; any S3 you already have; or an NFS path for snapshots | NFS snapshots work but are **not delete-proof**: the installer warns, because ransomware with root on a node can delete them. |

## Quick start

### 1. Start the bootstrap server (Docker, one command)

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal     # --url https://10.0.0.5:8443, --no-wizard, --plan my-plan.json
```

The script installs Docker and Compose v2 if they are missing, hardens the bootstrap host (asked `[Y/n]`, default yes), builds the image, initialises the cluster, starts the container and unlocks it. It prints, **once**:

- the **web console** address (`https://<bootstrap>:8443/login`) with a random **admin** username and password, and a read-only **viewer** account,
- the **install password** typed on the nodes (expires after 72 h by default),
- the **vault passphrase**: keep it in a password manager. It is needed after a restart (`sudo ./install-bootstrap.sh --unlock`) and for the handover.

The server keeps only hashes of these passwords, and the init container is started with `--rm`, so the values do not stay in Docker's logs. Lost one? `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`.

<details>
<summary>Without Docker (Python venv + systemd)</summary>

```bash
sudo ./server/setup-bootstrap.sh          # creates /opt/build-open-siem venv + siemctl
sudo siemctl init --preset small --package minimal --wizard
sudo siemctl serve                        # asks for the vault passphrase; nothing is decrypted without it
```

</details>

### 2. Finish the plan in the wizard

Open the console, then **Setup wizard**: lock each stage, then **Apply**. Nodes cannot register before the plan is applied. Same thing from the command line:

```bash
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design package full          # or minimal / custom
docker exec -it siem-bootstrap siemctl design counts wazuh-server=2,kafka=3
docker exec -it siem-bootstrap siemctl design lock core              # then queue, ha, modules
docker exec -it siem-bootstrap siemctl design apply
```

### 3. Install the nodes

From **Install nodes** in the console (over SSH, or download a script), or on each machine:

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin shown in the console>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh
```

`-k` only skips the CA name check for this first download; `--pinnedpubkey` still refuses any server whose public key does not match, and the script then verifies the CA by SHA-256 before anything else.

### 4. Watch, verify, hand over, delete

Follow progress on **Overview** and **Topology map**. When the cluster is `COMPLETE`, open **Decommission**: download the handover package, copy the secrets to OpenBao, then wipe. Then `sudo ./install-bootstrap.sh --uninstall` removes the container, the volume and the image.

## The setup wizard

The wizard enforces an order, so the configuration of every later tool is known when it is generated, and stays flexible inside each stage:

| Stage | What you decide | Locked when |
|---|---|---|
| 1. **Wazuh core** | Indexers, managers, dashboards; or "I already have Wazuh" | The counts are valid (1 or at least 3 indexers, at least 1 manager and 1 dashboard) |
| 2. **Log queue and archive** | Kafka brokers, Vector forwarders, SeaweedFS nodes; or your existing Kafka and S3 | Kafka has 1 (lab) or 3 or more brokers; the archive has a place |
| 3. **High availability** | Every remaining single point of failure: add a machine in an earlier stage, or accept it explicitly | Each one is fixed or accepted |
| 4. **Modules** | Package (Minimal, Full, Custom), the count of each tool, host-side tools (agent, Sysmon, ClamAV/YARA, GLPI agent, cloud modules) | Required tools are present (added for you) |

- Stages lock in order. **Unlocking a stage unlocks every later stage**, because they depend on it.
- **Presets** (`lab`, `small`, `medium`, `large`) only pre-fill the counts. Change any count; the estimate updates.
- **Dependencies** are resolved: picking Shuffle, IRIS or MISP brings what they need; the console says why each tool was added. Tools that work better together are suggested, not forced.
- The plan is written when you **Apply**. Until then no node can register.

## Packages: Minimal, Full, Custom

`siemctl tools --package minimal` (or `full`) and the **Tools** page list every tool by category with what the current plan does with it.

**Minimal: the smallest complete SIEM.** Every log is collected, queued, analysed, stored, archived write-once, and the SIEM itself is monitored.

| Category | Tool | Why it is in Minimal |
|---|---|---|
| Core SIEM | Wazuh indexer (OpenSearch) | Stores the alerts and events; without it nothing can be searched |
| Core SIEM | Wazuh manager | The detection engine: decoders, rules, agent enrollment |
| Core SIEM | Wazuh dashboard | The console analysts work in |
| Log pipeline and queue | Apache Kafka | Holds every log for 7 days, so a burst or a manager outage never drops data |
| Log pipeline and queue | Vector forwarder | Receives syslog and HTTP logs and writes them to the queue |
| Log pipeline and queue | SeaweedFS object storage | Keeps the raw log archive (Object Lock) and the indexer snapshots for recovery |
| Monitoring of the SIEM | Prometheus + Grafana | Alerts when the queue backs up, a log source goes silent, a disk fills or a node is down |
| On your hosts | Wazuh agent | File integrity, configuration checks, inventory and active response on every host |

**Full: every tool** in every category: network sensors (Suricata + Zeek), DNS RPZ, mail security, endpoint and DFIR (Velociraptor, Sysmon, ClamAV + YARA), threat intelligence (MISP), SOAR and cases (Shuffle, DFIR-IRIS), vulnerability and AppSec (Greenbone, Prowler, Harbor, Dependency-Track, Semgrep, ZAP, Nuclei, DefectDojo), identity and secrets (Keycloak, OpenBao, Warpgate, Vaultwarden), deception (OpenCanary, Canarytokens), purple team (Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish), assets and GRC (GLPI, NetBox, CISO Assistant, Oxidized), Kubernetes security (Falco, Kyverno, Trivy Operator, Kubescape, Velero).

**Custom**: start from Minimal and add or remove any tool. Tools that need something outside the cluster (a mirrored switch port, a mail server, a Kubernetes cluster, cloud accounts) say so.

Resource estimate per package (from `siemctl design show`; heavy roles get their own VM, the queue roles share VMs on lab and small, light tools are packed on 8 vCPU / 16 GB VMs with no port clash):

| Tier | Minimal: VMs, vCPU, RAM, disk | Full: VMs, vCPU, RAM, disk | Typical scale |
|---|---|---|---|
| `lab` | 4 VMs, 10 vCPU, 26 GB, 0.6 TB | 14 VMs, 62 vCPU, 128 GB, 2 TB | Trying it out |
| `small` | 8 VMs, 36 vCPU, 108 GB, 5.5 TB | 20 VMs, 90 vCPU, 212 GB, 6.9 TB | ~100 VMs, ~25 GB/day |
| `medium` | 16 VMs, 86 vCPU, 276 GB, 13 TB | 32 VMs, 148 vCPU, 394 GB, 14.7 TB | ~500 VMs, ~100 GB/day |
| `large` | 29 VMs, 168 vCPU, 888 GB, 36 TB | 52 VMs, 250 vCPU, 1 TB, 38 TB | ~2,000 VMs, ~300 GB/day |

Disk includes 90 days of hot data in the indexer, 7 days in Kafka and the raw archive in SeaweedFS.

## You already have some of it (brownfield)

For each component the wizard asks **"Already have it?"**. If yes, the role is not installed; you give its address and credentials, press **Check connection**, and the console shows the **settings to apply on your side**. Secrets go to the encrypted vault (never to the plan or the report) and are handed to the nodes that need them.

| Component | Stage | What is checked | Settings generated for your side |
|---|---|---|---|
| Wazuh (indexer, managers, dashboard) | core | 1514/1515 reachable, API login and version, indexer reachable, certificates against your CA | Install the queue consumer on your managers (`--role wazuh-queue-consumer`), firewall ports, where agents enroll |
| Kafka (SASL/SCRAM over TLS) | queue | Each broker over TLS, certificate verified by your CA | Topic command (12 partitions, RF 3, min ISR 2), SCRAM user, ACLs naming the forwarders and the managers |
| S3 object storage (MinIO, SeaweedFS, Ceph RGW, cloud S3) | queue | Archive bucket has Object Lock, snapshot bucket reachable, keys work | Bucket and lock settings |
| Prometheus (+ Grafana) | modules | Ready endpoint, Grafana health | Scrape jobs and targets for every new node |
| MISP, DFIR-IRIS, Shuffle, Keycloak, OpenBao | modules | API with the key, ping, webhook host, realm discovery, health and token | What to create on your side (users, clients, mounts) |

Your existing tools appear in purple on the topology map. Example: you already run Wazuh and Prometheus. Answer yes to both, install only the queue, the forwarders and the modules you want, run `--role wazuh-queue-consumer` on your managers, and paste the scrape jobs into your Prometheus.

## Installing the nodes

Three ways, all ending with the same registration, discovery and verification:

| Way | When |
|---|---|
| **Remote install over SSH** (console or `siemctl remote`) | You have SSH access to the machines from the bootstrap server |
| **Exported scripts** (one per tool, per group or all-in-one) | Change-controlled environments; you run the script yourself |
| **`curl` on the node** | One-off machines, labs |

Every install, batch, re-run or uninstall asks for confirmation (a dialog in the console; `y/N` in `siemctl`, or `--yes`).

### Remote install over SSH

- **Admin only.** Give IP, port, user, password or private key (with passphrase), sudo password (empty if NOPASSWD) and the roles for each machine.
- **Host key**: fetched first and shown as a SHA-256 fingerprint; you confirm it (trust on first use) or pass the one you checked out of band (`--trust SHA256:...`). A changed key is refused.
- **Credentials live only in memory** for the duration of that machine's job, are never written to the database, the logs or the target, and are dropped when the job ends. A re-run asks for them again.
- On the target: the installer and a **one-time install password** (valid for that machine only) are uploaded over SFTP to a `0700` temporary directory, run with `sudo`, then removed. Nothing is left: no key, no account, no sudoers entry.
- **Batches** with a concurrency limit, **retry** of the connection (3 attempts), live logs per machine, and **resume** of a failed machine from its last completed step.
- Every action is in the audit log (who, which machine, which roles, result); the logs are redacted.

```bash
siemctl remote install --host 10.0.0.21 --user ubuntu --roles wazuh-indexer --key ~/.ssh/id_ed25519 --key-passphrase
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.10.0.0/24
#   machines.txt lines: host[:port] user role1,role2 [key=/path]
siemctl remote jobs
siemctl remote log <job-id>
```

### Exported scripts

From **Install nodes -> Export scripts** or `siemctl export-scripts`. Each script starts with the name, the purpose and the category of every tool it installs, so whoever runs it knows what it does.

| Mode | Result |
|---|---|
| `single` | One self-contained script per selected tool, packed in a `.tar.gz` |
| `combined` | One script installing a chosen set of tools on one machine (refused if ports collide) |
| `all` | One all-in-one script with the full role menu |
| `--group` | Predefined systems: `wazuh-all-in-one`, `identity-access`, `soar-ir`, `network-sensor`, `threat-intel`, `cloud-posture`, `kubernetes-security`, `asset-grc`, `devsecops`, `vuln-management`, `email-security`, `purple-team`, `monitoring` |

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --firewall yes --admin-cidr 10.10.0.0/24 --out-dir ./scripts
siemctl export-scripts --mode single --group wazuh-all-in-one --out-dir ./scripts
siemctl export-scripts --mode single --roles openbao --versions latest --out-dir ./scripts
```

Useful node flags: `--list`, `--role a,b`, `--harden/--no-harden`, `--cis-level 1|2`, `--firewall/--no-firewall`, `--admin-cidr`, `--ssh-key-only`, `--deploy-mode auto|native|docker`, `--ship-logs yes|no`, `--forwarder auto|vector-N|direct`, `--versions pinned|latest`, `--sources a,b`, `--force`, `--no-wait`, `--skip-os-check`, `--verbose`.

**Re-running and upgrading**: running the installer again on an installed node is safe: it registers again with the install password, skips every step already done and leaves the services running. `--refresh` does the same with the roles and options recorded on the machine and re-runs the steps that depend on the other machines (after machines or modules were added). To apply a newer release to an installed node, run `--refresh --force`, which repeats every step with the new scripts. `--renew-cert` issues a new machine certificate (they last 825 days; Prometheus alerts 30 days before) and re-runs every step. A bootstrap data directory from an older release opens with the new server as it is.

**Adding machines after the bootstrap server is gone**: `sudo ./install-bootstrap.sh --restore handover.tar.gz.enc` (or `siemctl restore --package FILE`) starts a new bootstrap server for the same cluster: same CA, secrets, machines and discovery facts, a new install password and new web accounts. It reads the Wazuh version running on the managers (or takes `--wazuh-version`), so new agents are never newer than the managers. Add modules in the wizard, install the new machines, then `siemctl expansion` lists the installed machines to refresh (Kafka ACLs, Wazuh integrations, Prometheus targets, firewall). Core roles that join a running cluster with their own certificates or quorum (Wazuh indexer, manager and dashboard, Kafka, SeaweedFS, OpenBao) are refused: add them with each project's procedure. Details in the [user guide](docs/user-guide.md#8-adding-machines-later).

**Version mode**: `pinned` (default) installs the versions in [`node/versions.env`](node/versions.env) that this release was tested with. `latest` installs the newest stable release of each component at install time (never a pre-release); it is untested, the console warns, and the report lists the exact versions used. Wazuh stays on the 4.14 branch.

### Ports and the firewalls

Every port a role opens belongs to one class: **cluster** ports (indexer, Kafka, OpenBao, S3, metrics) accept only `cluster_cidr`, **intake** ports (agents, syslog, HTTP logs, decoys) accept the log sources in `trusted_cidr`, **admin** ports (web UIs) accept `admin_cidr`, and loopback-only ports (Prometheus 9090, Keycloak management 9000, Velociraptor API 8001) are never opened. With `admin_cidr` set, SSH is limited to the admin network, the cluster, the bootstrap server and the sessions open during the install; without it SSH stays open so nobody is locked out. The UFW rules of the hardening (on by default, on every machine, module machines included), the `DOCKER-USER` chain for published container ports (matched on the original port, written on every machine that runs a Docker-based module, before Docker is installed) and the optional nftables table below all use these classes. The manager's syslog port 514 is opened only when logs do not go through the queue. A Wazuh 5 manager opens 1517 for its agents and never 514, 1514 or 1515. Set the three networks with `install-bootstrap.sh --trusted-cidr/--cluster-cidr/--admin-cidr` or `siemctl design option`; the full table is in the [user guide](docs/user-guide.md#10-ports-and-networks).

#### Optional nftables allow-list

Asked at install time, **off by default** (`[y/N]`, `--firewall`). It is its own nftables table (`inet siem_fw`), next to UFW and Docker's rules, built from the topology:

| Port class | Allowed from |
|---|---|
| Cluster ports (indexer, Kafka, OpenBao, S3, metrics, Wazuh cluster) | Only the cluster's machines |
| Intake ports (agents 1514/1515, or 1517 with Wazuh 5; syslog 6514/5514, HTTP 8088, DNS, honeypots) | The log-source network (`trusted_cidr`) and the cluster |
| Admin ports (web UIs, SSH) | The admin network given with `--admin-cidr`, and the cluster |

It **cannot cut your SSH session**: established connections are always accepted, the SSH port in use is always allowed from the admin network, the rules are checked before they are loaded, and a rollback timer (`SIEM_FW_ROLLBACK_SECS`, default 180 s) removes them unless the bootstrap server can still reach the node. Ports that Docker publishes are filtered on their original destination port, so Docker keeps working. The rules come back at boot (`siem-firewall.service`); `siem-firewall-off` removes them. Another health check reports any listening port that the plan does not expect.

## The log pipeline: everything through a queue

```
log sources ──TLS──> Vector forwarders ──mTLS──> Kafka siem-logs ──mTLS──> queue consumer ──> spool pacer ──> spool file ──> logcollector ──> analysisd ──> indexer
 (syslog 6514/5514,     (disk buffer,               (RF 3, min ISR 2,          (Vector on each    (fixed lines/s,  (one file,     (queue
  HTTP 8088, rsyslog     backup forwarder           12 partitions, 7 days,      manager, 1 GB      stops reading    emptied once   220,000)
  on every node)         per source)                ACLs per client)            disk buffer)       when full)       fully read)
```

- **Every source that can be queued is queued**, in every tier, `lab` included. On each Wazuh manager a Vector consumer (group `siem-managers`) reads the topic and hands the lines to `siem-spool-pacer`, the only writer of the manager's spool file, which appends at most `manager_max_eps` lines per second (default 4,500). Wazuh's logcollector reads that file in order. When logs arrive faster, the pacer stops reading, Vector's 1 GB disk buffer fills and Vector stops consuming, so the backlog waits in Kafka instead of being dropped by Wazuh. The pacer empties the file once logcollector has read all of it (above `spool_rotate_mb`, 1 GB). With 3 or more managers, the master (`wazuh-1`) does not consume, so it stays free for the API, enrollment and the cloud modules.
- **Each log source gets a backup forwarder**: rsyslog on the nodes fails over to the next forwarder and keeps a disk queue; devices are given two forwarder addresses. No virtual IP.
- **Alerts**: queue lag above `queue_lag_alert_events` (default 1,000,000), a log source silent for too long, a forwarder or consumer down, a disk filling, analysis drops on a manager.
- **Archive**: forwarders also write every raw event to SeaweedFS (or your S3) in a bucket with **Object Lock** (`archive_lock_days`, default 90, write once). The indexers snapshot daily to a versioned bucket.

Flows that **cannot** go through the queue, and why:

| Flow | Path | Why it is not queued | What protects it instead |
|---|---|---|---|
| Wazuh agent: file integrity, configuration assessment (SCA), inventory, active response, enrollment | Agent -> managers (1514/1515) | Wazuh's own protocol between agent and manager; these are state syncs and commands, not log lines | The agent's local queue (50,000 events), the list of every manager, Wazuh's encryption |
| Cloud modules (AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub) | Pulled by modules on `wazuh-1` | The manager pulls from the cloud API at its own pace; the cloud side already stores the logs (S3, Pub/Sub, Log Analytics) | The cloud's own retention; the module resumes from its last position |

Log lines on the hosts (syslog, application logs, Suricata, Zeek, ClamAV/YARA, OpenCanary...) are sent by rsyslog through the forwarders and the queue, not by the agent, so they are not sent twice.

## Capacity and sizing

Measured in the sandbox (official Wazuh 4.14.12 image, Kafka 4.4.0, Vector 0.51.1; bursts and failures re-run with Vector 0.63.0 in 0.4.1, 4 vCPU shared by the whole rig; every event is an sshd line that raises an alert, the heaviest case). Source: `tests/pipeline-rig.sh`, `tests/pipeline-load-test.sh`.

| Offered rate, 30 s | Delivered | Drain after the send | Dropped by Wazuh |
|---|---|---|---|
| 1,000 events/s | 30,000 / 30,000 | ~10 s | 0 |
| 3,000 events/s | 90,000 / 90,000 | ~10 s | 0 |
| 6,000 events/s | 180,000 / 180,000 | ~11 s | 0 |
| 9,000 events/s (cap 3,000 per manager) | 270,000 / 270,000 | 12 s | 0 |

Three findings shaped the defaults:

- **Wazuh drops silently when it is fed faster than it can analyse.** With the per-manager cap set too high (5,000 events/s for two managers sharing 4 vCPU), offered rates of 9,000 events/s and more made analysisd drop about 20 % of events while Kafka showed no lag. A dedicated 4 vCPU manager analyses about 6,500 events/s (measured earlier); the default cap of **4,500 events/s per manager** is about 70 % of that. The health check "analysis engine drops under 0.1 %" turns red if a manager is too small.
- **logcollector has no rate limit of its own.** `logcollector.max_lines` is not one: a backlog of 300,000 lines in the spool was read at about 7,400 lines/s and analysisd dropped about a third of it. Since 0.2.1 the cap is enforced before the spool by `siem-spool-pacer`, which writes at most `manager_max_eps` lines per second and stops reading from Vector when it is ahead, so a backlog waits in Kafka instead. The same 300,000-line burst now arrives complete.
- **logcollector's default queue (1,024 lines) drops lines** at a few thousand events/s, and a spool file created after logcollector started is read from where it stands when logcollector first sees it (up to 64 s later). The installer sets `logcollector.queue_size=220000` and `only-future-events no`, creates the spool file before logcollector starts, and checks the drop counters.

Failure tests (same rig):

| Test | Result |
|---|---|
| A manager and its consumer killed for 60 s during a 60,000-event drain | 60,000 / 60,000 delivered, the rest in 4 s after the restart; 0 drops |
| A Kafka broker killed while sending 60,000 events | 60,000 / 60,000 delivered with the broker still down (min ISR 2 of RF 3); the broker rejoined the in-sync replicas |
| A forwarder killed while receiving | Every event it had accepted was delivered (disk buffer + acknowledgements); the test sender has no failover, real nodes switch to the backup forwarder |
| Clients without a certificate, or with one from another CA, on 6514 and on Kafka | All refused; nothing reached a manager (7/7 checks) |

Stability tests for 0.2.1 (same rig, at least once delivery counted by unique event id):

| Test | Result |
|---|---|
| Soak at 3,000 events/s for 30 minutes (5.4 million events) | 0 drops by Wazuh, no container restarted, memory flat (manager ~940 MiB, consumer ~60 MiB, forwarder ~45 MiB, Kafka broker within its 512 MiB heap); found the spool start-up loss fixed in 0.2.1 |
| Soak at 3,000 events/s for 10 minutes with the pacer (1.8 million events) | 1,800,000 / 1,800,000, 0 drops, drained 6 s after the send, no container restarted |
| Burst of 300,000 events at once | 300,000 / 300,000, 0 drops, done in 66 s (before 0.2.1: about a third dropped) |
| A manager and its consumer killed (SIGKILL) for 60 s during a 100,000-event drain | 100,000 / 100,000, the rest in 13 s after the restart; 383 lines delivered twice |
| Every container restarted during a 100,000-event drain | 100,000 / 100,000, the rest in 5 s; one earlier run lost 733 events that Wazuh was processing when it was stopped |
| Fresh Docker bootstrap, staged wizard, Minimal and Full packages | Both applied (8 machines / 36 vCPU and 20 machines / 90 vCPU); after a restart the server waits locked for the passphrase |
| Upgrade of a bootstrap data directory from 0.1.x (13f75aa) | 12 / 12 checks |
| Installers run again on installed nodes (exported scripts, containers) | Both re-runs exit 0, finished steps skipped (30 and 8), Kafka kept running, cluster still COMPLETE; the database and the server log hold no install password or vault passphrase |

Re-run for 0.4.1 with Vector 0.63.0 (the pinned release): a 20,000-event burst delivered 20,000 / 20,000 three times (Vector 0.64.0 lost 3 to 40 % of the same burst, so it is not used); a broker killed while sending, 100,000 / 100,000; a manager and its consumer killed during a 200,000-event drain, **190,191 / 200,000**: the 9,809 lines lost were in the restarted manager's analysis queue when the test restarted Wazuh 20 seconds after it came back (the raw archive keeps them). A Wazuh restart while its spool holds a backlog can lose what analysisd has queued, so restart managers when the queue lag is low.

What to plan for (average 300 bytes per event, peaks about 3 times the average):

| Preset | Daily volume | Average rate | Managers | Verdict |
|---|---|---|---|---|
| `small` | ~25 GB | ~1,000/s | 1 x 4,500/s | Fits, peaks included |
| `medium` | ~100 GB | ~3,900/s | 2 x 4,500/s | Fits; long peaks wait in Kafka |
| `large` | ~300 GB | ~11,600/s | **6** x 4,500/s (27,000/s) | Fits the average with headroom; sustained peaks wait in Kafka (7 days) |

Note: lines that a manager's consumer has already taken from Kafka wait in its Vector disk buffer (at most 1 GB) and in its spool if the manager stops, and are delivered when it comes back. If a manager's disk is lost for good, those lines are lost; it is a few seconds of traffic when the cluster is not backlogged. A crash of the pacer process alone can lose what is in transit to it (a few tens of KB of socket buffers). A Wazuh restart can lose the events analysisd is processing at that moment. The raw archive in S3 keeps a copy of every event.

| Preset | Indexers | Managers | Dashboards | Kafka | Forwarders | Object store | Sensors | Canaries |
|---|---|---|---|---|---|---|---|---|
| `lab` | 1 | 1 | 1 | 1 | 1 | - | - | - |
| `small` | 3 | 1 | 1 | 3 | 2 | 3 | 1 | 3 |
| `medium` | 5 | 2 | 1 | 3 | 2 | 3 | 2 | 5 |
| `large` | 9 | 6 | 2 | 5 | 4 | 3 | 4 | 8 |

`small` keeps one Wazuh manager to save a VM; the HA stage lists it as a single point of failure so you either add a second manager or accept it. All counts are editable in the wizard.

## High availability: what fails over

Every core component can run on **one machine** (a lab or a small site: 1 indexer, 1 manager, 1 dashboard, 1 broker,
1 forwarder, 1 SeaweedFS). The wizard's HA stage then lists each single point of failure and locks only once you
accept them (`siemctl design accept-spof all`). Sizes that cannot survive the loss of one machine are refused:
2 indexers, 2 brokers, 2 SeaweedFS machines, 2 OpenBao nodes.

With several machines per component they form **one cluster that fails over by itself**; none of them sits idle:

| Component | With several machines | What happens when one fails |
|---|---|---|
| Wazuh indexer (3+) | One OpenSearch cluster (generated `config.yml`), 1 replica of every index, primaries spread over the nodes | Searches and indexing go on; replicas are rebuilt on the others. 3 nodes are needed for the cluster-manager vote |
| Wazuh manager (2+) | One Wazuh cluster: manager 1 is master, the others workers. With 3+, forwarder traffic goes to the workers | Agents know every manager (each starts at a different one) and switch within seconds. Queue consumers in group `siem-managers` take over the failed manager's partitions. **The master has no automatic replacement in Wazuh**: while it is down, analysis goes on but new agents cannot enroll and the API, agent groups and cluster sync wait for it |
| Wazuh dashboard (2+) | Every dashboard reads the whole indexer cluster; saved objects live in the indexer, so they show the same thing | With `dashboard_vip`, the URL moves to a healthy dashboard (sign in again). Without it each dashboard has its own address |
| Kafka (3+) | KRaft quorum (3 controllers), topic `siem-logs` with RF 3 and `min.insync.replicas=2` | Leaders move to the other brokers; producers and consumers carry on; nothing acknowledged is lost |
| Forwarders (2+) | Each receives logs and writes them to Kafka; Linux machines (log-shipper) know every forwarder and fail over | With `intake_vip`, syslog devices and HTTP senders use one address that moves to a healthy forwarder in 3 to 5 seconds. Without it a device keeps sending to the address you gave it |
| SeaweedFS (3) | Master quorum, 2 copies of every file, every machine serves S3 | The archive and the snapshots reach S3 through a local balancer (127.0.0.1:18333 on each forwarder and indexer) that skips the failed machine |
| OpenBao (3) | Raft storage, nodes join each other | A new leader is elected; a restarted node waits to be unsealed |
| Keycloak, MISP, Shuffle, IRIS, Velociraptor, Warpgate, Prometheus | Not clustered by the installer | Several machines are independent copies with their own data (the HA stage says so) |

**Floating addresses.** `siemctl design option intake_vip=10.20.0.50` (and `dashboard_vip=`) or the options API set a
free IPv4 address in the machines' own network. keepalived (unicast VRRP, so it also works where multicast is
dropped) keeps it on the healthy machine with the lowest ordinal: the forwarder check is "6514 listens and Vector's
health API answers", the dashboard check is "the login page answers". VRRP is opened only between the cluster
machines (UFW, nftables). The forwarders' certificates name the floating address (the server adds it from the plan;
`install.sh --renew-cert` on forwarders installed before you set it). The machines must share one layer-2 network;
in clouds that do not let an address move between VMs, use the provider's load balancer instead. On an installed
cluster: set the option, then `install.sh --refresh` on the forwarders or dashboards.

Tested with containers (`tests/vip-failover-test.sh`): the address moves 3 to 5 seconds after the forwarder's
service stops or its machine freezes, and comes back 30 seconds after it recovers; with one SeaweedFS server killed,
10 of 10 S3 requests right after still succeed through the local balancer. The Kafka, manager and forwarder
failures under load are in [Capacity and sizing](#capacity-and-sizing).

## Components and roles

Roles are grouped by category, as in the console and the exported scripts. Several roles can share a machine as long as their ports do not collide (the server refuses conflicting combinations).

| Category | Role | What it installs | Main ports |
|---|---|---|---|
| Core SIEM | `wazuh-indexer`, `wazuh-server`, `wazuh-dashboard` | Wazuh 4.14 cluster via the official installation assistant | 9200, 1514/1515/55000, 443 |
| Core SIEM | `wazuh-agent` (on every host) | Wazuh agent with the manager list and the cluster CA | - |
| Core SIEM | `wazuh-queue-consumer` | The queue consumer alone, for managers you already run | 9598 |
| Log pipeline and queue | `kafka` | Apache Kafka 4.4 KRaft, mutual TLS, ACLs, topic `siem-logs` | 9092, 9093 |
| Log pipeline and queue | `log-pipeline` | Vector forwarder (syslog TLS 6514, syslog 5514, HTTP 8088, disk buffers, S3 archive) | 6514, 5514, 8088 |
| Log pipeline and queue | `object-store` | SeaweedFS (S3 API, Object Lock), 3 nodes replicated | 8333, 9333, 8380, 8388 |
| Log pipeline and queue | `log-shipper` (auto) | rsyslog over TLS to the forwarders, with a backup forwarder and a disk queue | - |
| Cloud log sources | `cloud-logs` | Wazuh modules on `wazuh-1`: AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub | - |
| Monitoring of the SIEM | `monitoring` | Prometheus (loopback) + Grafana (HTTPS, Keycloak SSO), alert rules for the queue and silent sources | 3000 |
| Network sensors and DNS | `sensor`, `dns-rpz`, `mail-security` | Suricata + Zeek; Unbound with RPZ; Rspamd + ClamAV + parsedmarc | -, 53, 11332-11334 |
| Endpoint and DFIR | `velociraptor`, `sysmon-linux`, `malware-scan` | Velociraptor server and clients; Sysmon for Linux; ClamAV + YARA | 8000, 8889 |
| Threat intelligence | `misp` | MISP (official misp-docker) feeding IOCs to Wazuh | 443 |
| SOAR and case management | `shuffle`, `dfir-iris` | Shuffle SOAR; DFIR-IRIS with an API key for Wazuh | 3443, 443 |
| Vulnerability, posture and AppSec | `greenbone`, `prowler`, `harbor`, `dependency-track`, `appsec-tools`, `defectdojo` | OpenVAS; cloud and Kubernetes CIS checks; registry with Trivy; SBOMs; Semgrep, ZAP, Nuclei; findings | 9392 (local), 8445, 8081, 8446 |
| Identity, access and secrets | `keycloak`, `openbao`, `warpgate`, `vaultwarden` | SSO with MFA; secrets (Raft); privileged access with recording; team vault | 8443, 8200, 8888/2222, 8447 |
| Deception | `opencanary`, `canarytokens` | Honeypot services; self-hosted canary tokens | 21, 23, 80, 3306 |
| Exercises and purple team | `purple-team`, `gophish` | Caldera, ATT&CK Navigator, Atomic Red Team; GoPhish | 8890, 4200, 8091 |
| Asset, configuration and GRC | `glpi`, `glpi-agent`, `netbox`, `ciso-assistant`, `oxidized` | Assets and inventory; IPAM; GRC; network config backup | 8090, 8085, 8899 |
| Kubernetes security | `k8s` | Falco + Falcosidekick, Kyverno, Trivy Operator, Kubescape, Tetragon (optional), Velero, Wazuh agent DaemonSet, on your existing cluster | - |
| Always | `common`, `hardening`, `hardening-post`, `firewall` | Time sync, node_exporter, CIS hardening, permission tightening, optional nftables | 9100 |

`siemctl tools` prints this list with a one-line description of each tool.

## Open-source software used

Every component is open source and actively maintained at the time of writing (December 2026), except where noted. Licences are the upstream project's; Build Open SIEM only downloads and configures them. Several are AGPL or GPL: check their terms for your use.

| Project | Purpose here | License | Upstream |
|---|---|---|---|
| Wazuh (manager, indexer, dashboard, agent) | SIEM/XDR core | GPLv2 / Apache-2.0 (indexer) | https://github.com/wazuh/wazuh |
| OpenSearch Anomaly Detection | ML anomaly detection (optional) | Apache-2.0 | https://github.com/opensearch-project/anomaly-detection |
| Apache Kafka | Log queue in front of Wazuh | Apache-2.0 | https://kafka.apache.org |
| Vector | Forwarders and queue consumers | MPL-2.0 | https://github.com/vectordotdev/vector |
| SeaweedFS | S3 object storage with Object Lock | Apache-2.0 | https://github.com/seaweedfs/seaweedfs |
| rsyslog | Log shipping from the nodes | GPLv3 / ASL 2.0 | https://www.rsyslog.com |
| nftables | Optional host firewall | GPLv2 | https://netfilter.org/projects/nftables/ |
| Suricata, Zeek | Network IDS and protocol logs | GPLv2, BSD-3 | https://suricata.io, https://zeek.org |
| Falco, Kyverno, Trivy Operator, Kubescape, Tetragon, Velero, Helm | Kubernetes security and backup | Apache-2.0 | https://falco.org and the respective projects |
| Prowler, Greenbone Community Edition | Cloud posture, network vulnerability scanning | Apache-2.0, AGPL-3.0 / GPLv2 | https://github.com/prowler-cloud/prowler, https://greenbone.github.io/docs/ |
| MISP, Shuffle, DFIR-IRIS, Velociraptor | Threat intel, SOAR, cases, DFIR | AGPL-3.0, AGPL-3.0, LGPL-3.0, AGPL-3.0 | https://www.misp-project.org, https://shuffler.io, https://dfir-iris.org, https://docs.velociraptor.app |
| Keycloak, OpenBao, Warpgate, Vaultwarden | SSO, secrets, privileged access, team vault | Apache-2.0, MPL-2.0, Apache-2.0, AGPL-3.0 | https://www.keycloak.org, https://openbao.org, https://github.com/warp-tech/warpgate, https://github.com/dani-garcia/vaultwarden |
| OpenCanary, Canarytokens | Deception | BSD-3, GPL-3.0 | https://github.com/thinkst |
| Prometheus, node_exporter, Grafana | Monitoring of the SIEM | Apache-2.0, AGPL-3.0 | https://prometheus.io, https://grafana.com/oss/grafana/ |
| GLPI, NetBox, CISO Assistant, Oxidized | Assets, IPAM, GRC, config backup | GPLv3, Apache-2.0, AGPL-3.0, Apache-2.0 | https://glpi-project.org and the respective projects |
| Unbound, Sysmon for Linux, ClamAV, YARA, Rspamd, parsedmarc | DNS RPZ, host telemetry, malware, mail | BSD-3, MIT (EULA), GPLv2, BSD-3, Apache-2.0, Apache-2.0 | the respective projects |
| Harbor, Dependency-Track, Syft, Semgrep CE, OWASP ZAP, Nuclei, DefectDojo | Supply chain and AppSec | Apache-2.0, Apache-2.0, Apache-2.0, LGPL-2.1, Apache-2.0, MIT, BSD-3 | the respective projects |
| MITRE Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish | Purple team (GoPhish: **last release 2022, low maintenance**) | Apache-2.0, Apache-2.0, MIT, MIT | the respective projects |
| Lynis, UFW, auditd, fail2ban, AppArmor, unattended-upgrades | OS hardening and audit | GPL family | distribution archive |
| Docker Engine + Compose | Runtime for containerised roles | Apache-2.0 | https://docs.docker.com/engine/ |
| FastAPI, Uvicorn, cryptography, paramiko, SQLite | Bootstrap server | MIT / BSD / Apache-2.0 / LGPL / public domain | https://fastapi.tiangolo.com |
| Next.js, React, Tailwind CSS, shadcn/ui, lucide | Web console | MIT | https://nextjs.org, https://ui.shadcn.com |

Deliberately **not** used: HashiCorp Vault (BSL since 2023, replaced by OpenBao), MinIO community edition (maintenance mode since late 2025, replaced by SeaweedFS), Teleport v16+ (commercial licence for larger companies, replaced by Warpgate), Bitnami images (free images withdrawn in 2025), TheHive 5 (no longer open source).

## Security model

| Concern | What Build Open SIEM does |
|---|---|
| Trust on first use | `install.sh` is fetched with the bootstrap server's TLS **public key pinned**; the internal CA is then verified by SHA-256 embedded in the script. |
| Who may install | An **install password** (about 124 bits) stored only as a PBKDF2 hash, with an expiry (default 72 h) and lockout after repeated failures. Remote installs use a **one-time password per machine**, held in memory only. |
| Node identity | Each node gets its own random token (stored as SHA-256) after registration; it is **revoked** when the node finishes. |
| Secrets at rest on the bootstrap server | Every secret is **AES-256-GCM encrypted** with a key derived (scrypt) from a **vault passphrase that is never written to disk**. The CA key and the TLS key are encrypted PKCS#8. SSH credentials for remote install are never stored. |
| Logs and database | Event messages are **redacted** before they are stored; the tests check that no password appears in the database or the logs. |
| Secret distribution | A node can only read the secrets of its own roles, plus a short explicit list shared for integrations. Nodes keep a root-only copy in `/etc/siem-installer/secrets/`. |
| Web console | TLS, login page, admin and read-only viewer with **random usernames and passwords**; sessions in server memory (`HttpOnly`, `Secure`, `SameSite=Strict`, 8 h); **CSRF double-submit token** on every change; Content-Security-Policy, `X-Frame-Options: SAMEORIGIN`, no third-party script or font. The Next.js server listens on 127.0.0.1 only; FastAPI is the only entry point and serves only the login page to signed-out visitors. |
| Bootstrap container | Unprivileged user, read-only root filesystem, no capabilities, `no-new-privileges`. Starts **locked**: the vault passphrase is handed over with `siemctl unlock` through a tmpfs file read once and deleted. |
| Internal traffic | Certificates from the internal CA: Kafka mTLS with per-client ACLs, forwarders (6514 requires a client certificate), consumers, OpenBao, Keycloak, Grafana, SeaweedFS. |
| Agent enrollment | The managers present a certificate from the internal CA on 1515 and require the enrollment password; agents verify that certificate before sending the password. Tested after the bootstrap server was wiped: right CA and password enroll, a wrong password or another CA is refused. |
| Network exposure | Ports in three classes (cluster, intake, admin) opened only to `cluster_cidr`, `trusted_cidr` and `admin_cidr`; loopback-only services never opened; SSH limited when `admin_cidr` is set; the exposure check reports any other listening port. |
| Certificates | Machine certificates last 825 days; their end dates go to Prometheus daily and `CertExpiringSoon` fires 30 days before; `install.sh --renew-cert` renews. |
| After install | Nodes keep an inventory and drop their token. No service configuration references the bootstrap server. The decommission hands the secrets over and wipes the server. |
| Least privilege on nodes | Services run as dedicated system users; `hardening-post` sets configs and keys to `0600/0640` and reports unplanned listening ports. Containers run with `no-new-privileges` and dropped capabilities where the image allows it. |

## OS hardening (CIS)

On by default on every node and on the bootstrap host (`[Y/n]`; `--no-harden` to skip). The `hardening` role runs **before** any component and `hardening-post` runs **after**. Controls follow the CIS Ubuntu Linux Benchmark sections (recorded in `/var/lib/siem-installer/hardening/controls.tsv`).

| CIS section | Control |
|---|---|
| 1.1.1 | Disable rarely used filesystem modules (usb-storage at Level 2) |
| 1.2 | Automatic security updates |
| 1.3 | AppArmor installed and enforcing |
| 1.5, 3.3 | Kernel and network sysctl |
| 2.x | Remove unneeded services and clients |
| 4.x | UFW default deny inbound; SSH always allowed; role ports only from the trusted CIDR |
| 5.1 | SSH: strong ciphers, MaxAuthTries 4, idle timeout, banner, no X11, root only with a key |
| 5.4, 7.1 | Password ageing, `umask 027`, account file permissions |
| 6.2, 6.3 | auditd rules (immutable at Level 2) |

**Lock-out protection**: the SSH port in use is always allowed, `sshd -t` must pass before reload, and password login is only disabled with `--ssh-key-only` when a key already exists. **Docker profile**: CIS Docker Benchmark items and the `DOCKER-USER` chain for published ports. **Undo**: `/usr/local/sbin/siem-hardening-undo`. **Score**: Lynis before and after, shown in the console and the report.

**Per-module application hardening**, for example: Prometheus on loopback only with 30 days retention; Grafana over HTTPS with secure cookies and SSO; indexer memory lock; Kafka ACLs per client and TLS everywhere; Vector requiring client certificates; Keycloak redirect URIs over HTTPS only; services under their own users with tight file modes.

## Services that survive restarts

- systemd units get `Restart=on-failure`, `RestartSec=5s`, start-limit protection and `LimitNOFILE` of at least 65,536; unit files are `0644`.
- Docker gets log rotation and `live-restore`; every Compose service has a systemd unit and `restart: unless-stopped`.
- The firewall rules reload at boot. Nodes installed with `--no-wait` get a timer (`siem-finish.timer`) that finalises them when the cluster completes.
- Tested in a systemd container: `kill -9` of a service and a reboot both bring everything back (10/10 checks).

## Integrations and end-to-end verification

Configuring tools is not enough: synthetic, harmless test events are injected and followed through each flow. Results appear as **verified**, **failed**, **pending** or **manual** (needs a human step); the cluster is `COMPLETE` only when nothing is failed or pending.

| Flow | How it is verified |
|---|---|
| Node -> forwarder -> Kafka -> manager -> indexer | A unique `SIEM-E2E-TEST` nonce is logged on the node and must appear in `alerts.json` and in `wazuh-alerts-*` |
| Wazuh -> DFIR-IRIS | The same nonce must appear as an IRIS alert |
| MISP -> Wazuh | A seeded TEST-NET-2 IOC must appear in the CDB list |
| Falco -> Wazuh | A pod reading `/etc/shadow` must raise a Falco alert in Wazuh |
| Suricata -> Wazuh | A request to testmynids.org must raise the IDS alert |
| OpenCanary -> Wazuh | A login on the canary with a nonce user name raises the alert |
| Node -> Kafka (mTLS) | Produce and read back a nonce from another node |
| Archive -> S3 | An object in the archive bucket cannot be deleted before its retention ends |
| Keycloak -> Grafana SSO, Velociraptor clients, node_exporter -> Prometheus | Discovery works, clients are enrolled, every target is up |
| Shuffle workflow, OIDC for the Wazuh dashboard, Canarytokens and parsedmarc | Marked **manual** with exact next steps |

## Topology map and report

**Topology map** (console and `siemctl map`): sources, intake, queue, detection, storage and consoles in columns, modules below, every flow with its port. Each box shows how many machines are planned, installed and healthy; your existing components are purple. Click a box for its machines and connections.

**Deployment report** (Markdown and HTML, no secrets): nodes, OS, roles, deploy mode, hardening and Lynis scores, ports, URLs, versions, health checks, every integration result and the topology map as an inline SVG. It works offline (no CDN, no script) and is in the handover package.

## Decommissioning the bootstrap server

The bootstrap server is temporary. **Decommission** (console) or `siemctl decommission check|package|openbao|wipe` removes it without leaving a dependency or a hole:

1. **Checks**: the cluster is complete; every node is finalised (its token revoked, no runtime call to the server); no remote install is running; no node token is still valid; the package was downloaded; the report exists; the secrets are in OpenBao when OpenBao is in the plan.
2. **Handover package**: an encrypted archive (AES-256, PBKDF2 600,000 rounds, your passphrase) with every secret, the CA certificate and key, the issued certificates, the inventory, the plan, the event log, the report and the map.
3. **OpenBao**: the same secrets and the CA key copied to your OpenBao (KV v2 under `<mount>/siem/...`), the cluster's own or an existing one.
4. **Wipe**: type the cluster name to confirm; every file is overwritten with random data and removed, and the server stops. Then `sudo ./install-bootstrap.sh --uninstall`.

Afterwards, new agents enroll with the enrollment password and the CA from the package (or OpenBao), straight to the managers. Tested: after the wipe, a new agent enrolled and verified the manager with the package's CA; a wrong password and another CA were refused.

## The web console

Next.js (server rendering) with Tailwind CSS and shadcn/ui, built into the bootstrap image and served behind FastAPI. Pages: **Overview**, **Setup wizard**, **Install nodes** (SSH and script export), **Tools**, **Topology map**, **Report**, **Decommission**. Responsive (phone, tablet, desktop), dark and light themes, no external fonts or scripts, live progress without reloading.

## What has been tested

Sandbox: 4 vCPU, Docker, official upstream images; no real VMs. The test scripts are in [`tests/`](tests/).

| Test | Script | Result |
|---|---|---|
| Wizard, packages, dependencies, brownfield, remote-install guards, topology, decommission guards, CSRF, no secrets in the DB | `api-wizard-test.py` | 44/44 pass |
| Every export mode, group and option: `bash -n`, ShellCheck, placeholders filled, bundle complete, no secrets | `export-matrix-test.py` | 93 exports, 97 scripts, 93/93 pass |
| Remote install over SSH against a real sshd container: host key pinning, wrong key refused, password and key auth, sudo, batch, retry, resume, nothing left on the target, no credential in DB or logs | `remote-install-test.py` | 21/21 pass |
| Firewall: rules from the topology, SSH kept, rollback timer, Docker ports, reload at boot, off switch | `firewall-test.sh` | 25/25 pass |
| Service resilience: `kill -9`, reboot, firewall reload, Compose units | `service-resilience-test.sh` | 10/10 pass |
| Queue pipeline load ramp and failures (manager, broker, forwarder) | `pipeline-rig.sh`, `pipeline-load-test.sh` | See [Capacity and sizing](#capacity-and-sizing): 0 lost for bursts and a broker failure; a manager restarted during a backlog lost 4.9 % of a 200,000-event drain |
| Adding modules after decommission: handover package, `siemctl restore`, same CA and secrets, live Wazuh version, core roles refused, new module registers, `expansion` list, refresh; port classes and the UFW / DOCKER-USER / nftables rules built from them; network options | `expansion-test.py` | 50/50 pass |
| Real installs in containers: exported and `curl` scripts, re-run (31 and 9 steps skipped), `--refresh` and `--renew-cert` on installed machines, cluster still COMPLETE, no secret in the database or log | `e2e-containers.sh` (`RERUN=1`) | pass |
| High availability: one machine per component accepted with its single points of failure, sizes that cannot survive one failure refused, floating-address warnings, VIP in the forwarder certificate only from the plan, keepalived / UFW / nftables / HAProxy configurations (checked by keepalived and HAProxy) | `ha-test.py` | 36/36 pass |
| Module machines: one machine per role (36 roles) gets the CIS and post-install hardening, the Docker hardening when the role runs containers, UFW and DOCKER-USER rules for exactly the role's ports in their class, no loopback-only port, SSH limited, every published container port planned | `module-hardening-test.py` | 290/290 pass |
| Floating intake address and S3 balancer failover with real keepalived and HAProxy in containers | `vip-failover-test.sh` | 12/12 pass |
| Clients without a certificate or with another CA, on 6514 and Kafka | `cert-reject-test.sh` | 7/7 pass |
| Brownfield checks against real Kafka, Wazuh manager, Prometheus and SeaweedFS S3 (positive and negative cases) | `brownfield-test.py` | 12/12 pass |
| Decommission: complete cluster, handover, wipe, then a new agent enrolls without the bootstrap server | `decommission-test.py` | 9/9 pass |
| Wazuh configuration with the official images (cloud modules, agent CA check, ISM retention, snapshots) | `wazuh-images-check.sh` | pass (earlier release) |
| Wazuh 5 in process: `wazuh_major` option and its lock, wizard refusals, `config.yml` accepted by the real 5.0 assistant (certificates for every node), 1517 only in the firewall plan, token ACL in the vault, install.sh versions, end-to-end line, setup-plugin and config helpers on the image's own files | `wazuh5-test.py` | 53/53 pass |
| Wazuh 5 with the official 5.0.0 indexer, manager and agent images: retention policy loaded, 1514/1515/514 closed, token enrollment (a tampered token refused), local agent reads the spool, end-to-end line found, undecoded lines kept, 20,000-line burst, indexer paused 60 s, manager restart measured | `wazuh5-images-check.sh` | 17/17 (manager restart: 38,000 of 40,000) |
| Bootstrap data from 0.4.1 opened by 0.5.0: vault, nodes, tokens, facts and secrets kept; the cluster stays on Wazuh 4.14 and refuses a switch to 5.0 | `upgrade-test.py` | 14/14 pass |
| Module upgrades with the official images: GLPI 11.0.14 to 12.0.3 keeps its data, Dependency-Track 5.2.3 on PostgreSQL, a 4.x Dependency-Track kept on 4.14.8, Oxidized 0.38.1 to 1.0.0 keeps its devices | `module-upgrade-test.sh` | 19/19 pass |
| Static checks: ShellCheck on every script, pyflakes, TypeScript build of the console | - | clean |

Not tested in the sandbox (needs real VMs, kernel access or hosts the sandbox blocks): full package installs of every role on real Ubuntu and Debian VMs, Kubernetes, Suricata/Zeek capture, and most phase 3 to 6 tools. The stability tests ran on a 4 vCPU sandbox, not on dedicated managers; a reboot of real machines with systemd, the loss of an indexer node and a snapshot restore were not tested. Treat them as **beta** and try them in a lab first. Lab results in issues and pull requests are very welcome.

## Comparison with similar projects

| Project | What it is | Relationship |
|---|---|---|
| [Wazuh installation assistant](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html) | Official script to install Wazuh from a `config.yml` | **Reused**: Build Open SIEM drives it on every Wazuh node and generates the `config.yml` and certificates centrally. |
| [Security Onion 2.4](https://docs.securityonion.net/en/2.4/release-notes.html) | Full NSM/SOC distribution from its own ISO, on the Elastic stack | Great appliance; Build Open SIEM installs best-of-breed tools on standard Ubuntu/Debian VMs around Wazuh, with a queue, OpenSearch storage and many non-NSM tools. |
| [SELKS / Clear NDR Community](https://github.com/StamusNetworks/SELKS) | Suricata-based NDR distribution | Overlaps only with the `sensor` role. |
| Community "SOC stack" repositories | Single-host Docker Compose labs | Build Open SIEM targets multi-node production layouts, queueing, hardening, verification and handover. |

## Screenshots

| | |
|---|---|
| ![Overview](docs/screenshots/01-overview.png) Overview: roles, machines, install command, event log | ![Setup wizard](docs/screenshots/02-wizard.png) Setup wizard, stage by stage |
| ![Tools](docs/screenshots/03-tools-packages.png) Tools by category, with the Minimal package marked | ![Remote install](docs/screenshots/04-remote-install.png) Remote install over SSH |
| ![Topology map](docs/screenshots/05-topology-map.png) Topology map | ![Decommission](docs/screenshots/07-decommission.png) Decommission checks |
| ![Report](docs/screenshots/06-report.png) Deployment report | ![Dark theme](docs/screenshots/08-overview-dark.png) Dark theme |
| ![High availability stage](docs/screenshots/02b-wizard-ha.png) High availability stage: networks and floating addresses | ![High availability stage, dark](docs/screenshots/09-wizard-ha-dark.png) Same, dark theme |
| ![Mobile](docs/screenshots/10-mobile-overview.png) Phone | ![Login](docs/screenshots/00-login.png) Login |
| ![Kafka node](docs/screenshots/terminal-node-kafka.png) Node install in a terminal | ![Docker bootstrap](docs/screenshots/terminal-docker-bootstrap.png) `install-bootstrap.sh` output (passwords masked) |

A sample deployment report is in [docs/sample-report/](docs/sample-report/deployment-report.md).

## Roadmap and known limitations

- Wazuh 5: brownfield managers, cloud-logs and the automatic IRIS, MISP and Shuffle integrations (today 4.14 only, manual on 5.0); an agent failover list (Wazuh 5 agents dial one manager); a real-VM run of a Wazuh 5 cluster (tested with the official images only).
- Dependency-Track 4.x machines: an automatic move to 5.x (its migration tool cannot read the embedded H2 database).
- Adding Wazuh, Kafka, SeaweedFS or OpenBao nodes to a restored cluster (today: each project's own procedure); restore and expansion in the web console (today: `siemctl`).
- Module web UIs that serve plain HTTP (GLPI, NetBox, DefectDojo, Dependency-Track, Oxidized, Caldera, ATT&CK Navigator) behind one HTTPS reverse proxy; today keep them on the admin network.
- RHEL/Rocky support; air-gapped mirrors.
- Real-VM CI (Vagrant or cloud) for every role.
- Dedicated cluster-manager indexer nodes and hot/warm tiers for `large`.
- A multi-node Wazuh indexer and manager cluster built by the installer has not run in the sandbox (its join is done
  by Wazuh's own installer from the generated `config.yml`); the Wazuh master has no automatic replacement upstream.
- Clustering Keycloak (shared database) and the dashboard certificate naming `dashboard_vip`.
- Automatic Shuffle workflow creation; OIDC for the Wazuh dashboard, Warpgate and MISP.
- GoPhish is included for completeness but its upstream has not released since 2022.

## Contributing, security and license

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
- Vulnerabilities: please follow [SECURITY.md](SECURITY.md); do not open public issues for them.
- Changes: [CHANGELOG.md](CHANGELOG.md).
- License: [Apache-2.0](LICENSE). The installer does not include or modify the code of the tools it installs; each keeps its own licence.

**Keywords**: open source SIEM, SOC automation, Wazuh cluster installer, Kafka log queue, XDR, threat detection, incident response, DFIR, threat intelligence, Suricata, Zeek, Falco, Kubernetes security, CIS benchmark hardening, DevSecOps, remote install, homelab to production.
