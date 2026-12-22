# Build Open SIEM

**Deploy a complete open-source SIEM, XDR and SOC stack (Wazuh, Kafka, Suricata, Zeek, MISP, Shuffle, DFIR-IRIS, Velociraptor, Keycloak, OpenBao, Falco, Kyverno and 30+ more) across many servers from one temporary bootstrap server, with CIS hardening, automatic wiring between tools, end-to-end verification and a final deployment report.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-0.1.0-informational)
![Target OS](https://img.shields.io/badge/target-Ubuntu%2022.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white)
![Bootstrap](https://img.shields.io/badge/bootstrap-FastAPI%20%2B%20SQLite-009688?logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/bootstrap-Docker%20one--command-2496ED?logo=docker&logoColor=white)
![Hardening](https://img.shields.io/badge/hardening-CIS%20L1%2FL2-success)
![Status](https://img.shields.io/badge/status-beta-orange)

---

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [Features](#features)
- [Quick start](#quick-start)
- [Components and roles](#components-and-roles)
- [Open-source software used](#open-source-software-used)
- [Security model](#security-model)
- [OS hardening (CIS)](#os-hardening-cis)
- [Log shipping and forwarders](#log-shipping-and-forwarders)
  - [Choosing the log path](#choosing-the-log-path)
  - [Optional log sources](#optional-log-sources)
  - [Retention, capacity and resilience](#retention-capacity-and-resilience)
  - [Capacity under high log volume](#capacity-under-high-log-volume)
- [Integrations and end-to-end verification](#integrations-and-end-to-end-verification)
- [Exporting install scripts](#exporting-install-scripts)
- [Version mode: pinned or latest](#version-mode-pinned-or-latest)
- [Sizing presets](#sizing-presets)
- [Deployment report and teardown](#deployment-report-and-teardown)
- [What has been tested](#what-has-been-tested)
- [Comparison with similar projects](#comparison-with-similar-projects)
- [Screenshots](#screenshots)
- [Roadmap and known limitations](#roadmap-and-known-limitations)
- [Contributing, security and license](#contributing-security-and-license)

The full architecture and phased rollout plan this installer implements is in [docs/deployment-plan.md](docs/deployment-plan.md).

## Why

Building an open-source security stack is not the hard part. Wiring 20 to 40 tools together across many servers, keeping certificates and passwords consistent, hardening every host, proving that logs actually arrive, and documenting what was built is where projects stall. Build Open SIEM turns that into a repeatable process:

1. Start a small **bootstrap server** with one command (it runs in Docker and prints a random web login once).
2. On every target server run **one `curl` command**, enter the install password and pick the role(s) for that machine (for example: this one Kafka, that one Wazuh indexer).
3. The bootstrap server acts as the **rendezvous point**: it hands out certificates, generated secrets and the addresses of other services, and waits until every node and every integration is verified.
4. When everything is green it produces a **deployment report**, you export an encrypted handover package, and **delete the bootstrap server**. Nothing in the running system depends on it.

## How it works

```mermaid
flowchart LR
  subgraph B[Bootstrap server - temporary]
    API[FastAPI API + web dashboard]
    DB[(SQLite: state, events<br/>secrets AES-256-GCM)]
    CA[Internal CA<br/>key encrypted]
  end
  OP[Operator] -- siemctl init / serve / export --> B
  OP -- browser: admin or viewer --> API
  N1[Node: wazuh-indexer] -- 1. curl install.sh pinned TLS --> API
  N2[Node: wazuh-server] -- 2. register + choose role --> API
  N3[Node: kafka] -- 3. certs, secrets, peer discovery --> API
  N4[Node: sensor / any tool] -- 4. step progress + health + integration results --> API
  N4 -- logs direct --> N2
  N4 -. or via forwarder .-> V[Vector forwarder] --> N2
  N2 --> N1
```

Install flow on each node:

```mermaid
sequenceDiagram
  participant N as Node (root)
  participant B as Bootstrap
  N->>B: GET /install.sh (TLS public key pinned)
  N->>B: GET /api/v1/plan (install password)
  N->>N: choose roles, hardening yes/no, log shipping
  N->>B: POST /register -> node token, role names
  N->>B: GET bundle (lib + role scripts, sha256 checked)
  loop each role: common, hardening, roles..., hardening-post
    N->>B: progress per step (live on dashboard)
    N->>B: certs / secrets / peer addresses when needed
    N->>B: health checks + integration checks
  end
  N->>B: poll cluster state until COMPLETE (re-checks every minute)
  N->>N: save inventory, drop token -> no further dependency
```

## Features

- **One bootstrap, many nodes.** Nodes register, receive a name in the cluster (`indexer-1`, `wazuh-1`, `kafka-2`...), and discover each other through the bootstrap server (Wazuh `config.yml`, Kafka KRaft voters, OpenBao Raft peers, Wazuh manager address for agents, forwarder addresses...).
- **Interactive or unattended.** Role menu with "registered/planned" counts, or `--role kafka --yes`. Re-running is idempotent: finished steps are skipped, failed ones resume.
- **Live progress** per node, per role and per step in a web dashboard backed by SQLite, with logs, health checks and TCP port checks run from the bootstrap server.
- **41 roles** across the 7 phases of the plan (see below), installed natively (apt/tarball) or with Docker Compose. Docker or native is selectable per node where a role supports both.
- **CIS Ubuntu Benchmark hardening** (Level 1 by default, Level 2 optional) before installing, role-aware firewall rules, Docker-aware profile, Lynis score before/after, full undo script.
- **One-command bootstrap in Docker**: `sudo ./install-bootstrap.sh` installs Docker if needed, builds the image, initialises the cluster and prints a random admin username and password once. The web UI has a login page; the container runs as a non-root user with a read-only filesystem and no capabilities.
- **Least privilege**: each service runs as its own system user; configs, certificates and keys are `0600/0640` and owned by that user; the bootstrap UI has an admin account and a read-only viewer account, both with random usernames.
- **No secrets at rest on the bootstrap server in clear text**: every generated password, key and certificate bundle is encrypted with a passphrase only the operator holds; event logs are scrubbed of secrets.
- **Tools are wired together, then proven to work**: synthetic test events are pushed through each flow (agent to Wazuh manager to indexer to DFIR-IRIS, MISP IOCs to Wazuh, Falco to Wazuh, Suricata to Wazuh, OpenCanary to Wazuh, Vector to Wazuh, node to Kafka over mTLS, Keycloak SSO to Grafana, Velociraptor clients enrolled...). The install is only "done" when every flow is verified.
- **Selectable log path**: ship logs to the SIEM or keep them local; send them direct to Wazuh or through a chosen forwarder.
- **Script export**: one script per tool, one script for a chosen set of tools, or an all-in-one script, from the web UI or CLI.
- **Sizing presets**: `lab`, `small`, `medium`, `large`, or your own `plan.json`.
- **Final deployment report** (Markdown + HTML with Mermaid diagrams): nodes, roles, versions, deploy mode, hardening, ports, log flows and integration results. No secrets.

## Quick start

### Requirements

| Machine | OS | Notes |
|---|---|---|
| Bootstrap server | Any Linux with Docker Engine + Compose v2 (on Ubuntu 22.04/24.04 the script installs them for you) | 1 vCPU, 1 GB RAM is enough. Must be reachable by every node on TCP 8443. Temporary. |
| Target nodes | Ubuntu 22.04 or 24.04 LTS, fresh install | Run as **root**. Outbound internet (or mirrors) for packages and images. Size per [docs/deployment-plan.md](docs/deployment-plan.md#sizing-and-cost). |

### 1. Start the bootstrap server (Docker, one command)

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small     # or --plan my-plan.json, --url https://10.0.0.5:8443
```

The script installs Docker and Docker Compose v2 if they are missing, builds the image, initialises the cluster, starts the container and unlocks it. It prints, **once**:

- the **web UI** address (`https://<bootstrap>:8443/login`) with a random **admin** username and password and a read-only **viewer** account,
- the **install password** that operators type on each node (expires after 72 h by default),
- the **vault passphrase**, which you keep in a password manager: it is needed after a restart (`sudo ./install-bootstrap.sh --unlock`) and to export the handover package,
- the `curl` command to run on nodes.

The server keeps only hashes of these passwords. The init container is started with `--rm`, so the printed values do not stay in Docker's logs either. Lost a password? `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`.

<details>
<summary>Without Docker (Python venv + systemd)</summary>

```bash
sudo ./server/setup-bootstrap.sh          # Ubuntu 24.04: creates /opt/build-open-siem venv + siemctl
sudo siemctl init --preset small          # asks: URL, cluster name, node counts, vault passphrase
sudo siemctl serve                        # asks for the vault passphrase; nothing is decrypted without it
```

</details>

### 2. Install each node

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin printed by init>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh
```

`-k` only skips the CA name check for this first download; `--pinnedpubkey` still refuses any server whose public key does not match, and the script then verifies the CA by SHA-256 before anything else.

Unattended example:

```bash
sudo SIEM_INSTALL_TOKEN_FILE=/root/siem-token bash /tmp/siem-install.sh \
  --role wazuh-indexer --yes --harden --cis-level 1 --ship-logs yes --forwarder direct
```

Useful flags: `--list`, `--role a,b`, `--harden/--no-harden`, `--cis-level 1|2`, `--ssh-key-only`, `--deploy-mode auto|native|docker`, `--ship-logs yes|no`, `--forwarder vector-1|direct`, `--versions pinned|latest`, `--force`, `--no-wait`, `--verbose`.

### 3. Watch, verify, hand over, delete

Open `https://<bootstrap>:8443/login`, or use the CLI inside the container:

```bash
docker exec siem-bootstrap siemctl status          # exit code 0 only when the cluster is COMPLETE
docker exec -it siem-bootstrap siemctl export --out /var/lib/siem-bootstrap/exports/handover.tar.gz.enc
docker cp siem-bootstrap:/var/lib/siem-bootstrap/exports ./siem-handover   # encrypted package + plain inventory and report
sudo ./install-bootstrap.sh --uninstall            # remove the container, its data volume and the image
```

Without Docker the same commands are `siemctl status`, `siemctl export`, `siemctl report --out-dir ./report` and `siemctl wipe`.

## Components and roles

Roles are grouped by the rollout phases of the [deployment plan](docs/deployment-plan.md). Several roles can share a machine as long as their ports do not collide (the bootstrap server refuses conflicting combinations).

| Phase | Role | What it installs | Mode | Main ports |
|---|---|---|---|---|
| 0 | `common` (auto) | chrony time sync, node_exporter, base tools | native | 9100 |
| 0 | `hardening` (opt-in) | CIS Ubuntu L1/L2 baseline, UFW, auditd, fail2ban | native | - |
| 0 | `glpi`, `glpi-agent` | GLPI asset management + inventory agent | docker / native | 8090 |
| 0 | `netbox` | NetBox IPAM and DCIM | docker | 8085 |
| 0 | `ciso-assistant` | CISO Assistant Community GRC | docker | 8443 |
| 0 | `keycloak` | Keycloak SSO with MFA realm `siem` | docker | 8443, 9000 |
| 1 | `wazuh-indexer`, `wazuh-server`, `wazuh-dashboard` | Wazuh 4.14 cluster via the official installation assistant | native | 9200, 1514/1515/55000, 443 |
| 1 | `wazuh-agent` (auto) | Wazuh agent + extra log sources from other roles | native | - |
| 1 | `kafka` | Apache Kafka 4.4 KRaft, mutual TLS, topic `siem-logs` | native / docker | 9092, 9093 |
| 1 | `log-pipeline` | Vector forwarder + local HAProxy (syslog TLS 6514, syslog 5514, HTTP 8088, optional Kafka path, disk buffers, optional S3 archive) | native | 6514, 5514, 8088 |
| 1 | `cloud-logs` | Wazuh cloud modules on `wazuh-1`: AWS, Azure, GCP, Microsoft 365, MS Graph, GitHub | native | - |
| 1 | `log-shipper` (auto) | rsyslog over TLS to the chosen forwarder | native | - |
| 1 | `monitoring` | Prometheus + Grafana (Keycloak SSO) | native | 9090, 3000 |
| 1 | `dns-rpz` | Unbound resolver with RPZ blocklist and query logs | native | 53 |
| 1 | `sysmon-linux` | Sysmon for Linux (needs EULA acceptance flag) | native | - |
| 1 | `malware-scan` | ClamAV + YARA scheduled scans | native | - |
| 2 | `k8s` | Falco + Falcosidekick, Kyverno + PSS policies (Audit), Trivy Operator, Kubescape, Tetragon (optional), Velero, Wazuh agent DaemonSet | Helm | - |
| 3 | `sensor` | Suricata (ET Open) + Zeek (JSON logs) | native | - |
| 3 | `opencanary` | OpenCanary honeypot (FTP, Telnet, HTTP, MySQL) | native | 21, 23, 80, 3306 |
| 3 | `mail-security` | Rspamd + ClamAV + parsedmarc | native | 11332-11334 |
| 3 | `canarytokens` | Self-hosted Canarytokens | docker | 80, 53 |
| 4 | `greenbone` | Greenbone Community Edition (OpenVAS) | docker | 127.0.0.1:9392 |
| 4 | `prowler` | Prowler daily CIS checks for AWS/Azure/GCP/Kubernetes | native | - |
| 4 | `openbao` | OpenBao with integrated Raft storage, TLS | native | 8200, 8201 |
| 4 | `warpgate` | Warpgate privileged access gateway with session recording | native | 8888, 2222 |
| 4 | `harbor` | Harbor registry with Trivy | docker | 8445, 8880 |
| 4 | `dependency-track` | OWASP Dependency-Track + Syft | docker | 8081, 8082 |
| 4 | `appsec-tools` | Semgrep CE, OWASP ZAP, Nuclei (container wrappers) | docker | - |
| 4 | `defectdojo` | DefectDojo vulnerability management | docker | 8080, 8446 |
| 4 | `vaultwarden` | Vaultwarden password vault for the team | docker | 8447 |
| 5 | `misp` | MISP (official misp-docker) + test IOC | docker | 80, 443 |
| 5 | `shuffle` | Shuffle SOAR | docker | 3001, 3443 |
| 5 | `dfir-iris` | DFIR-IRIS case management + API key for Wazuh | docker | 443 |
| 5 | `velociraptor`, `velociraptor-client` (auto) | Velociraptor server; clients pre-installed on every node | native | 8000, 8889 |
| 5 | (option) | OpenSearch Anomaly Detection plugin in the Wazuh indexer (`opensearch_anomaly_detection`) | native | - |
| 6 | `purple-team` | MITRE Caldera, ATT&CK Navigator, Atomic Red Team | native + docker | 8890, 4200 |
| 6 | `gophish` | GoPhish phishing simulation (low maintenance upstream, see note) | native | 127.0.0.1:3333, 8091 |
| 6 | `oxidized` | Oxidized network device config backup | docker | 8899 |
| 6 | `hardening-post` (auto) | Tighten file permissions, Lynis score after | native | - |

## Open-source software used

Every component is open source and actively maintained at the time of writing (December 2026), except where noted. Licences are the upstream project's; Build Open SIEM only downloads and configures them. Check each project's licence terms for your use case (several are AGPL or GPL).

| Project | Purpose here | License | Upstream |
|---|---|---|---|
| Wazuh (manager, indexer, dashboard, agent) | SIEM/XDR core, correlation, FIM, SCA | GPLv2 / Apache-2.0 (indexer, OpenSearch fork) | https://github.com/wazuh/wazuh |
| OpenSearch Anomaly Detection | ML anomaly detection on indexed logs (optional) | Apache-2.0 | https://github.com/opensearch-project/anomaly-detection |
| Apache Kafka | Buffer between log sources and SIEM | Apache-2.0 | https://kafka.apache.org |
| Vector | Log forwarder / aggregator | MPL-2.0 | https://github.com/vectordotdev/vector |
| rsyslog | Log shipping from nodes to forwarders | GPLv3 / ASL 2.0 | https://www.rsyslog.com |
| Suricata | Network IDS (ET Open rules) | GPLv2 | https://suricata.io |
| Zeek | Network protocol logging | BSD-3 | https://zeek.org |
| Falco + Falcosidekick | Kubernetes runtime detection | Apache-2.0 | https://falco.org |
| Kyverno + kyverno-policies | Kubernetes admission policies (PSS) | Apache-2.0 | https://kyverno.io |
| Trivy Operator | In-cluster vulnerability and config scanning | Apache-2.0 | https://github.com/aquasecurity/trivy-operator |
| Kubescape | Kubernetes posture (NSA/CISA, MITRE, CIS) | Apache-2.0 | https://kubescape.io |
| Tetragon | eBPF runtime enforcement (optional) | Apache-2.0 | https://tetragon.io |
| Velero | Kubernetes backup | Apache-2.0 | https://velero.io |
| Helm | Kubernetes package manager | Apache-2.0 | https://helm.sh |
| Prowler | Cloud and Kubernetes CIS checks | Apache-2.0 | https://github.com/prowler-cloud/prowler |
| Greenbone Community Edition (OpenVAS) | Network vulnerability scanning | AGPL-3.0 / GPLv2 | https://greenbone.github.io/docs/ |
| MISP | Threat intelligence platform | AGPL-3.0 | https://www.misp-project.org |
| Shuffle | SOAR | AGPL-3.0 | https://shuffler.io |
| DFIR-IRIS | Incident case management | LGPL-3.0 | https://dfir-iris.org |
| Velociraptor | Endpoint forensics and hunting | AGPL-3.0 | https://docs.velociraptor.app |
| Keycloak | SSO and MFA | Apache-2.0 | https://www.keycloak.org |
| OpenBao | Secrets management (Vault fork) | MPL-2.0 | https://openbao.org |
| Warpgate | Privileged access gateway | Apache-2.0 | https://github.com/warp-tech/warpgate |
| OpenCanary | Honeypot | BSD-3 | https://github.com/thinkst/opencanary |
| Canarytokens | Honeytokens (self-hosted) | GPL-3.0 | https://github.com/thinkst/canarytokens-docker |
| Prometheus + node_exporter | Metrics for the SIEM itself | Apache-2.0 | https://prometheus.io |
| Grafana | Dashboards | AGPL-3.0 | https://grafana.com/oss/grafana/ |
| chrony | Time synchronisation | GPLv2 | https://chrony-project.org |
| GLPI + GLPI Agent | IT asset management and inventory | GPLv3 / GPLv2 | https://glpi-project.org |
| NetBox | IPAM and DCIM | Apache-2.0 | https://github.com/netbox-community/netbox |
| CISO Assistant Community | GRC and compliance | AGPL-3.0 | https://github.com/intuitem/ciso-assistant-community |
| Unbound | DNS resolver with RPZ | BSD-3 | https://nlnetlabs.nl/projects/unbound/ |
| Sysmon for Linux | Process, network and file telemetry | MIT (EULA on install) | https://github.com/microsoft/SysmonForLinux |
| ClamAV | Antivirus engine | GPLv2 | https://www.clamav.net |
| YARA | Malware pattern matching | BSD-3 | https://virustotal.github.io/yara/ |
| Rspamd | Mail filtering | Apache-2.0 | https://rspamd.com |
| parsedmarc | DMARC report parsing | Apache-2.0 | https://github.com/domainaware/parsedmarc |
| Harbor | Container registry with scanning | Apache-2.0 | https://goharbor.io |
| OWASP Dependency-Track | SBOM-based component risk | Apache-2.0 | https://dependencytrack.org |
| Syft | SBOM generation | Apache-2.0 | https://github.com/anchore/syft |
| Semgrep CE | Static code analysis | LGPL-2.1 | https://github.com/semgrep/semgrep |
| OWASP ZAP | Dynamic web scanning | Apache-2.0 | https://www.zaproxy.org |
| Nuclei | Template-based vulnerability scanning | MIT | https://github.com/projectdiscovery/nuclei |
| DefectDojo | Vulnerability management | BSD-3 | https://github.com/DefectDojo/django-DefectDojo |
| Vaultwarden | Team password manager | AGPL-3.0 | https://github.com/dani-garcia/vaultwarden |
| MITRE Caldera | Adversary emulation | Apache-2.0 | https://github.com/mitre/caldera |
| MITRE ATT&CK Navigator | Coverage mapping | Apache-2.0 | https://github.com/mitre-attack/attack-navigator |
| Atomic Red Team | Test library of ATT&CK techniques | MIT | https://github.com/redcanaryco/atomic-red-team |
| GoPhish | Phishing simulation. **Last release 0.12.1 (2022); upstream is in low maintenance.** | MIT | https://github.com/gophish/gophish |
| Oxidized | Network config backup | Apache-2.0 | https://github.com/ytti/oxidized |
| Lynis | Hardening audit score | GPLv3 | https://cisofy.com/lynis/ |
| UFW, auditd, fail2ban, AppArmor, unattended-upgrades | OS hardening | GPL family | Ubuntu archive |
| Docker Engine + Compose plugin | Runtime for containerised roles | Apache-2.0 | https://docs.docker.com/engine/ |
| FastAPI, Uvicorn, cryptography, SQLite | Bootstrap server | MIT / BSD / Apache-2.0 / public domain | https://fastapi.tiangolo.com |

Deliberately **not** used: HashiCorp Vault (BSL since 2023, replaced by OpenBao), MinIO community edition (maintenance mode since late 2025), Teleport binaries v16+ (commercial licence for larger companies, replaced by Warpgate), Bitnami images (free images withdrawn in 2025), TheHive 5 (no longer open source).

Versions are pinned in [`node/versions.env`](node/versions.env). Lines marked `VERIFY` could not be confirmed at writing time; the scripts stop with a clear message if a download URL does not exist. See [Version mode](#version-mode-pinned-or-latest) to install the latest stable releases instead.

## Security model

| Concern | What Build Open SIEM does |
|---|---|
| Trust on first use | `install.sh` is fetched with the bootstrap's TLS **public key pinned**; the internal CA is then verified by SHA-256 embedded in the script. |
| Who may install | A human-friendly **install password** (about 124 bits) stored only as a PBKDF2 hash, with an expiry (`--token-ttl-hours`, default 72) and lockout after repeated failures. |
| Node identity | Each node gets its own random token (stored as SHA-256) after registration; it is **revoked** when the node finishes. |
| Secrets at rest on the bootstrap server | Every secret (generated passwords, Wazuh certificate bundle, OpenBao unseal keys, IRIS/MISP API keys) is **AES-256-GCM encrypted** with a key derived (scrypt) from a **vault passphrase that is never written to disk**. The CA key and the bootstrap TLS key are stored as encrypted PKCS#8. |
| Logs and database | Event messages are **redacted** (known secret values and `password=`/`token:` patterns are replaced by `***`) before they are stored. |
| Secret distribution | A node can only read secrets for its own roles, plus a short explicit list shared for integrations (e.g. the IRIS API key for the Wazuh manager). Nodes keep a root-only copy of the secrets they use in `/etc/siem-installer/secrets/`. |
| Dashboard access | Login page over TLS. The admin (full) and viewer (read-only) accounts get **random usernames and passwords** at init, printed once and stored only as PBKDF2 hashes. Sessions live in server memory (cookie `HttpOnly`, `Secure`, `SameSite=Strict`, 8 h); failed logins are rate-limited and logged. HTTP Basic is still accepted for scripts. |
| Bootstrap container | Runs as an unprivileged user (uid 10001) with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. It starts **locked**: the vault passphrase is handed over with `siemctl unlock` through a 1 MB tmpfs file that the server reads once and deletes, so it never reaches the disk. |
| Internal traffic | Services use certificates from the internal CA (Kafka mTLS, OpenBao, Keycloak, Vector, rsyslog, Harbor, Vaultwarden). |
| Agent enrollment | The managers present a certificate from the internal CA on the enrollment port (1515) and require the enrollment password; agents verify that certificate (`server_ca_path`) before sending the password, so a machine pretending to be a manager gets nothing. Tested with the official images: right CA enrolls, wrong CA or missing password is refused. Agent-to-manager traffic then uses Wazuh's own encryption. |
| Syslog to the managers | Port 514/tcp is plain syslog (Wazuh has no TLS there) and only accepts `trusted_cidr`; forwarders reach it from inside that range, while devices talk TLS to the forwarders. |
| After install | Nodes store an inventory and drop their token. No service configuration references the bootstrap server. `siemctl export` writes an encrypted handover package and a plain, secret-free inventory and report; `siemctl wipe` overwrites and deletes all bootstrap data. |
| Least privilege on nodes | Services run as dedicated system users (`kafka`, `openbao`, `vector`, `wazuh`, `caldera`, `gophish`...). `hardening-post` sets configs and keys to `0600/0640` owned by the service user, removes world-writable files and keeps `/etc/siem-installer` at `0700`. Containers run with `no-new-privileges`, dropped capabilities and read-only root filesystems where the image allows it (Kafka in Docker mode). |

## OS hardening (CIS)

When the operator answers yes (or passes `--harden`), the `hardening` role runs **before** any component and `hardening-post` runs **after**. Controls follow the CIS Ubuntu Linux Benchmark sections; section numbers are noted in the log and in `/var/lib/siem-installer/hardening/controls.tsv` (exact control numbers can differ between benchmark versions).

| CIS section | Control |
|---|---|
| 1.1.1 | Disable rarely used filesystem modules (cramfs, freevxfs, hfs, hfsplus, jffs2, udf; usb-storage at Level 2) |
| 1.2 | Automatic security updates (unattended-upgrades) |
| 1.3 | AppArmor installed and enforcing |
| 1.5, 3.3 | Kernel and network sysctl (redirects, source routing, rp_filter, syncookies, ASLR, ptrace scope, core dumps) |
| 2.x | Remove unneeded services and clients (avahi, cups, rpcbind, telnet, rsh, tftp, ftp...) |
| 4.x | UFW default deny inbound; SSH always allowed; each role's ports allowed only from the trusted CIDR |
| 5.1 | SSH: strong ciphers/MACs/KEX, MaxAuthTries 4, idle timeout, banner, no X11, root only with key |
| 5.4, 7.1 | Password ageing, `umask 027`, account file permissions |
| 6.2, 6.3 | auditd rules for identity, privilege, time, mounts, deletions, kernel modules (immutable at Level 2) |

**Lock-out protection**: the SSH port in use is always allowed, `sshd -t` must pass before reload (otherwise the change is rolled back), and password login is only disabled with `--ssh-key-only` **and** when an `authorized_keys` file already exists.

**Docker profile**: nodes running Docker roles skip `ip_forward=0` and the overlay/br_netfilter module restrictions, add CIS Docker Benchmark items (auditd rules for Docker files, `daemon.json` with `icc=false`, `live-restore`, `userland-proxy=false`, log limits) and filter published container ports through the `DOCKER-USER` chain (Docker bypasses UFW). `userns-remap` and a global `no-new-privileges` are recorded as skipped with the reason (they break some upstream images).

**Undo**: every changed file is backed up; `/usr/local/sbin/siem-hardening-undo` restores them. **Score**: Lynis runs before and after; both scores are shown on the dashboard and in the report.

## Log shipping and forwarders

At install time (or baked into an exported script) the operator chooses:

- **Ship logs to the SIEM?** `--ship-logs yes|no` (default yes; `no` keeps logs local).
- **Path**: `--forwarder direct` (Wazuh agent straight to the Wazuh managers, default) or `--forwarder vector-1` (rsyslog over TLS to that Vector forwarder).

Every role declares the log files it produces (Suricata `eve.json`, Zeek JSON, OpenCanary, Prowler findings, ClamAV/YARA results, Unbound queries, Rspamd...). Those sources follow whichever path the node uses, and the end-to-end check covers both paths.

### Choosing the log path

Every component stays available; the installer only decides whether an intermediary sits in the path, and picks the cheapest path that is still safe as the default. You can override each choice.

| Source | Default path | Why | Alternative |
|---|---|---|---|
| Hosts with a Wazuh agent (all nodes, servers, Kubernetes DaemonSet) | Agent -> Wazuh managers directly | The agent already buffers on disk, compresses, encrypts and fails over. Each agent gets every manager in a different order (hash of its hostname), so load spreads evenly and a lost manager is skipped. A broker adds nothing here. | `--forwarder vector-N` |
| AWS, Azure, Microsoft 365, MS Graph, GitHub (cloud APIs) | Pulled by Wazuh manager modules on `wazuh-1` (`cloud-logs` role) | The cloud side already stores and buffers the logs (S3, Log Analytics, Graph API); the manager reads them at its own pace, so a queue in between is pure cost. | - |
| GCP logs | Cloud Logging sink -> Pub/Sub (or a bucket) -> Wazuh `gcp-pubsub` / `gcp-bucket` | Pub/Sub is how Google exports logs; it is the buffer. | `gcp-bucket` for cheaper, slower delivery |
| Google Workspace | Workspace -> Cloud Logging -> Pub/Sub -> `gcp-pubsub` | Workspace audit logs reach Cloud Logging when sharing to GCP is on; this reuses the Pub/Sub path. | - |
| Network devices, appliances, apps that only speak syslog or HTTP | Vector forwarder (`log-pipeline`) | They cannot run an agent and do not buffer; Vector receives (syslog TLS 6514, plain 5514, HTTP 8088), buffers on disk and forwards. | - |
| Forwarder -> managers, `small` / `lab` | Vector -> local HAProxy -> managers | Low volume: Vector's disk buffer (default 20 GB, `vector_buffer_gb`) covers a manager restart. | Set `log_path: kafka` and add Kafka |
| Forwarder -> managers, `medium` / `large` | Vector -> Kafka topic `siem-logs` -> Vector -> HAProxy -> managers | High volume and bursts: Kafka holds 7 days with RF 3 / min ISR 2 across 12 partitions, so a manager or indexer outage loses nothing and logs can be replayed. | Set `log_path: direct` |
| Existing Kafka topics of yours | Vector `kafka-external` source | Reads your topic as a consumer group, no data copied by hand. | - |

`log_path` in the plan is `auto` (Kafka when the plan has Kafka nodes, otherwise direct), `kafka` or `direct`. Each forwarder runs a local HAProxy on 127.0.0.1:5140 that sends to one manager (chosen by the forwarder's number) with the others as health-checked backups, so no virtual IP or extra load balancer is needed. Vector enforces mutual TLS on 6514 (clients need a certificate from the cluster CA). The HTTP input uses TLS and basic auth (user `siem`, random password kept as the vault-encrypted cluster secret `log-pipeline/http_password`). When S3 archive settings are given, Vector also writes every raw event to S3 (`aws_s3` sink), which is on by default whenever a bucket is configured.

### Optional log sources

Pick sources in the export panel (**Log sources**), with `siemctl export-scripts --sources a,b`, or on the node with `install.sh --sources a,b`. Nothing is enabled unless you choose it.

| Role | Source ids | Wazuh module / Vector input |
|---|---|---|
| `cloud-logs` (on `wazuh-1`) | `aws-cloudtrail`, `aws-vpcflow`, `aws-guardduty`, `aws-config`, `aws-waf`, `aws-alb`, `aws-s3-access`, `aws-cloudwatch`, `aws-inspector` | `aws-s3` wodle (buckets and services) |
| | `azure-log-analytics`, `azure-graph`, `azure-storage` | `azure-logs` wodle |
| | `gcp-pubsub`, `gcp-bucket` (also Google Workspace via Cloud Logging) | `gcp-pubsub`, `gcp-bucket` |
| | `office365`, `ms-graph`, `github` | `office365`, `ms-graph`, `github` modules |
| `log-pipeline` | `syslog-plain`, `http`, `kafka-external` | Vector `syslog` (UDP/TCP 5514), `http_server` (8088, TLS + basic auth), `kafka` |

The `cloud-logs` role writes a template to `/etc/siem-installer/cloud-sources.ini` (mode 0600) with only the chosen sources, stops and asks you to fill in bucket names, tenant ids and credentials, then on `install.sh --role cloud-logs --force` it validates the file, stores credential files under `/var/ossec/wodles/credentials` (0640 root:wazuh) and adds one marked block to `ossec.conf`. Prefer IAM roles / instance profiles over access keys where the cloud allows it. Credentials never go to the bootstrap server. A source shows as **verified** once its first event reaches `alerts.json`, otherwise **manual** with the next step, so a quiet source does not block `COMPLETE`.

Environment variables read on the node (never stored by the bootstrap server except as vault-encrypted cluster secrets where noted):

| Variable | Used by | Purpose |
|---|---|---|
| `SIEM_SNAPSHOT_S3_BUCKET`, `_ENDPOINT`, `_KEY`, `_SECRET` | `wazuh-indexer` | Daily indexer snapshots to S3 (shared to the other indexers as an encrypted vault secret). Use a bucket with Object Lock for immutability. |
| `SIEM_ARCHIVE_S3_BUCKET`, `_ENDPOINT`, `_REGION`, `_KEY`, `_SECRET` | `log-pipeline` | Raw log archive to S3 |
| `SIEM_EXT_KAFKA_BOOTSTRAP`, `_TOPICS`, `_TLS` | `log-pipeline` | Read from your existing Kafka (mutual TLS with the node certificate unless `_TLS=no`) |

### Retention, capacity and resilience

| Item | Default | Plan option |
|---|---|---|
| Alerts and archives in the indexer | Deleted after 90 days by the ISM policy `siem-retention` | `hot_retention_days` |
| Indexer snapshots | Daily at 01:00 UTC to S3, keep 30 days (at least 3) | `snapshot_retention_days` |
| Disk alert | Prometheus `DiskUsageHigh` above 75 % for 10 minutes, plus `NodeDown` | `disk_alert_percent` |
| Vector disk buffer | 20 GB per sink, blocks when full (no silent drop) | `vector_buffer_gb` (20-50 recommended) |
| Indexer heap | Half the RAM, capped at 31 GB (compressed pointers) | - |
| Index replicas and shards | 1 replica when there are 2 or more indexers; `max(3, indexers/2)` primary shards for alerts and archives | - |
| Agent buffer | 50,000 events; 500 events/s, 1,000 on sensor, DNS and mail nodes | `agent_eps` |
| Forwarder rate cap | 4,000 events/s per manager, shared by the forwarders | `forwarder_max_eps`, `avg_event_bytes` |
| Kafka | First 3 nodes are controllers + brokers, the rest brokers only (large: 5 nodes = 3 controllers, 2 pure brokers) | - |
| DFIR-IRIS alerts | Integration configured on every Wazuh manager, not only the master | - |

Accepted trade-offs, documented rather than hidden:

- **`small` has one Wazuh manager.** Agents buffer locally and Vector buffers on disk, so a manager restart loses nothing, but a lost manager stops alerting until it is rebuilt. Set `wazuh-server` to 2 in the plan to remove this single point of failure; agents and forwarders pick up the second manager automatically.
- **`large` uses 9 general-purpose indexers.** For more than ~300 GB/day, add 3 dedicated cluster-manager nodes and hot/warm tiers by editing the plan and the indexer node roles; this is not automated yet (see the [roadmap](#roadmap-and-known-limitations)).
- **`trusted_cidr`** is one range per cluster. In segmented networks, set it to the management zone only and let UFW rules for each service be narrowed per zone after install.
- **Velero** backups of the Kubernetes clusters run when `SIEM_VELERO_BUCKET` (and its URL and keys) are set for the `k8s` role.

### Capacity under high log volume

Measured in the sandbox on 4 vCPU with the official Wazuh 4.14.12 image, with syslog lines that each raise an alert (the heaviest case):

| Load sent to one manager | Analysed | Dropped by Wazuh |
|---|---|---|
| 4,000 events/s | 4,000/s | 0 |
| 8,000 events/s | ~7,150/s | ~10 % |
| 12,000 events/s | ~6,300/s | ~48 % |
| 206,000 events/s (no limit) | ~6,000/s | 97 % |

Wazuh's syslog and agent inputs accept data faster than the analysis engine can process it, and **drop the excess without telling the sender**, so Vector's backpressure alone does not protect the logs. Build Open SIEM therefore caps each forwarder with an HAProxy bandwidth limit shared by all its connections: above the cap HAProxy stops reading, the events wait in Vector's disk buffer (or in Kafka) and nothing is lost. In the same test, the capped forwarder kept the manager at about 5,700 events/s with zero drops while four senders pushed as fast as they could.

| Tier | Default rate | Tune with |
|---|---|---|
| Wazuh agent | 500 events/s per host, 1,000 on sensor, DNS and mail nodes (Wazuh's maximum), 50,000-event local queue | `agent_eps` |
| Forwarder -> managers | 4,000 events/s per manager, shared by the forwarders (bytes = events x `avg_event_bytes`, default 300) | `forwarder_max_eps`, `avg_event_bytes` |
| Wazuh manager | ~6,500 events/s analysed on 4 vCPU (measured); plan 4,000-5,000 per 4 vCPU and more cores for more | add `wazuh-server` nodes |
| Kafka `siem-logs` | 12 partitions, RF 3, 7 days: holds bursts and outages far above the manager rate | partitions, retention |
| Indexer | Only alerts are indexed (archives off), spread over `max(3, indexers/2)` primary shards with 1 replica | add `wazuh-indexer` nodes |

What this means for the presets (average 300 bytes per event, peaks about 3 times the average):

| Preset | Daily volume | Average rate | Manager capacity | Verdict |
|---|---|---|---|---|
| `small` | ~25 GB | ~1,000/s | 1 x ~4,000-6,500/s | Fits, peaks included |
| `medium` | ~100 GB | ~3,900/s | 2 x ~4,000-6,500/s | Fits; long peaks wait in Kafka |
| `large` | ~300 GB | ~11,600/s | 4 x ~4,000-6,500/s | Average fits, peaks queue in Kafka and agent buffers; use 8 vCPU managers or 6 managers for sustained peaks |

The health check "analysis engine drops under 0.1 % of events" on each manager turns red when the managers are too small, and the Prometheus `DiskUsageHigh` alert warns before a buffer fills a disk. Network sensors above 1,000 events/s should ship through a forwarder (`--forwarder vector-N`) instead of the agent, because the agent cannot go faster.

Single points of failure that remain:

- The **bootstrap server** only during installation, by design; the cluster does not need it afterwards.
- The **Wazuh master** (`wazuh-1`) for new agent enrollment, the Wazuh API and the cloud modules. Workers keep analysing and agents keep sending if it is down.
- **Falcosidekick** in each Kubernetes cluster sends to the master only.
- A **forwarder** for the devices that send syslog to its address. Point those devices at two forwarders or put a DNS name or virtual IP in front of them if they must not lose logs during a forwarder outage.

## Integrations and end-to-end verification

Configuring tools is not enough; Build Open SIEM injects synthetic, harmless test events and follows them through each flow. Results appear on the dashboard and in the report as **verified**, **failed**, **pending** or **manual** (needs a human step), and the cluster is only `COMPLETE` when nothing is failed or pending.

| Flow | How it is wired | How it is verified |
|---|---|---|
| Node -> Wazuh manager -> indexer | Wazuh agent (or rsyslog -> Vector) + custom rule 100900 | A unique `SIEM-E2E-TEST` nonce is logged on the node and must appear in `alerts.json` and in `wazuh-alerts-*` |
| Wazuh -> DFIR-IRIS | `custom-iris` integration (level >= 10) with an API key generated at install | The same nonce must appear as an IRIS alert |
| MISP -> Wazuh | Hourly sync of `to_ids` IP attributes to CDB list `misp-ip` + rule 100930 | A seeded TEST-NET-2 IOC must appear in the CDB list |
| Falco -> Wazuh | Falcosidekick syslog -> custom decoder/rules 100910-100912 | A pod reading `/etc/shadow` must raise a Falco alert in Wazuh |
| Suricata -> Wazuh | Agent reads `eve.json` | Request to testmynids.org must raise the "id check returned root" alert |
| OpenCanary -> Wazuh | Agent reads the canary log + rule 100920 | The manager logs into the canary with a nonce user name and expects the alert |
| Vector -> Wazuh | syslog TLS 6514 -> Wazuh 514/tcp | Nonce sent to Vector must become a Wazuh alert |
| Node -> Kafka (mTLS) | Peer discovery + node certificates | Produce and read back a nonce from another node |
| Keycloak -> Grafana SSO | Realm `siem`, OIDC client, Grafana generic OAuth | OIDC discovery works and Grafana offers Keycloak login |
| Velociraptor clients | Client config distributed, client on every node | Server counts enrolled clients |
| node_exporter -> Prometheus | Targets from the cluster inventory | Every target `up == 1` |
| Wazuh -> Shuffle, Keycloak -> Wazuh dashboard/Warpgate/MISP, Trivy/Kubescape -> Wazuh, Canarytokens and parsedmarc alerts | Prepared | Marked **manual** with exact next steps (needs a workflow, a mailbox, a DNS delegation or an upstream OIDC setup) |

## Exporting install scripts

From the dashboard (admin) or `siemctl export-scripts`:

| Mode | Result |
|---|---|
| `single` | One self-contained script per selected tool (`install-kafka.sh`, `install-prowler.sh`...) packed in a `.tar.gz` |
| `combined` | One script installing a chosen set of tools on one machine (refused if ports collide) |
| `all` | One all-in-one script with the full role menu |
| `--group` | Predefined systems: `wazuh-all-in-one`, `identity-access`, `soar-ir`, `network-sensor`, `threat-intel`, `cloud-posture`, `kubernetes-security`, `asset-grc`, `devsecops`, `vuln-management`, `email-security`, `purple-team`, `monitoring` |

Each script embeds only the role scripts it needs, checks it runs as root, asks about hardening and log shipping (or uses the defaults chosen at export: `--harden`, `--cis-level`, `--deploy-mode`, `--ship-logs`, `--forwarder`, `--versions`), and still registers with the bootstrap server for discovery, secrets and verification.

```bash
siemctl export-scripts --mode combined --roles kafka,prowler --harden yes --cis-level 1 --forwarder direct --out-dir ./scripts
siemctl export-scripts --mode single --group wazuh-all-in-one --out-dir ./scripts
siemctl export-scripts --mode all --out-dir ./scripts
siemctl export-scripts --mode single --roles openbao --versions latest --out-dir ./scripts
```

### Version mode: pinned or latest

| Mode | What gets installed | When to use it |
|---|---|---|
| `pinned` (default) | The versions in [`node/versions.env`](node/versions.env), the ones this release was written and tested against | Production |
| `latest` | The newest **stable** release of each component, looked up on the node at install time: GitHub "latest release" (never a pre-release or draft), PyPI for pip packages, `downloads.apache.org` for Kafka. Tags containing `rc`, `beta` or `alpha` are refused. | Labs, or to check whether a newer release still works |

`latest` is **untested**: a new release can change its configuration format and break a step or an integration. The web UI shows a warning when you pick it, the node's dashboard line says `versions: latest (untested)`, and the deployment report lists the exact version of each component that was used. Components whose latest release cannot be looked up keep their pinned version. The resolved versions are saved on the node (`/var/lib/siem-installer/versions-latest.env`), so re-running the installer does not jump to a newer release half way. Wazuh stays on the 4.14 branch in both modes, because Wazuh 5.0 changes the installation layout.

Choose it in the export panel (**Versions**), with `siemctl export-scripts --versions latest`, or on the node with `install.sh --versions latest`.

## Sizing presets

| Preset | Indexers | Managers | Kafka | Forwarders | Sensors | Canaries | Typical scale |
|---|---|---|---|---|---|---|---|
| `lab` | 1 | 1 | - | - | - | - | Testing on one or three VMs |
| `small` | 3 | 1 | - | - | 1 | 3 | ~100 VMs, 1 Kubernetes cluster, ~25 GB/day |
| `medium` | 5 | 2 | 3 | 2 | 2 | 5 | ~500 VMs, 2-3 clusters, ~100 GB/day |
| `large` | 9 | 4 | 5 | 4 | 4 | 8 | ~2,000 VMs, 300+ GB/day |

Other roles (Keycloak, OpenBao, MISP, Shuffle, IRIS, Velociraptor, Greenbone, Warpgate, monitoring, k8s, Prowler...) are included with 1 to 3 nodes depending on the preset. All counts can be edited during `siemctl init` or with `--plan plan.json`. Hardware sizing and cost estimates are in the [deployment plan](docs/deployment-plan.md#sizing-and-cost).

## Deployment report and teardown

When the bootstrap server marks the cluster `COMPLETE` it writes `reports/deployment-report.md` and `.html`, downloadable from the dashboard. The report lists nodes, OS, roles, deploy mode, hardening level, Lynis scores, open ports, access URLs, upstream tags used, health checks, every integration result and a Mermaid diagram of who talks to whom. It contains no secrets and is also written next to the encrypted handover package by `siemctl export`, so it survives deleting the bootstrap server.

## What has been tested

Tested in a sandbox (Ubuntu 24.04 containers, no systemd, no real hardware), with three nodes against one bootstrap server:

- Bootstrap in Docker: `install-bootstrap.sh` end to end (build, init, start, unlock), login page with random usernames, admin/viewer permissions, logout, session cookie flags, container hardening (non-root, read-only, no capabilities), no secrets in Docker logs, the data volume or the database.
- Bootstrap (venv): `init` with vault passphrase, `serve`, pinned-key download, install-password auth, export in all three modes, report generation, encrypted export, secret-free DB and event log.
- Real installs: Apache Kafka 4.4 KRaft with mutual TLS (native), Prowler in a virtualenv, CIS hardening role (kernel and firewall parts recorded as skipped inside containers), common role, selftest role; cross-node Kafka produce/consume over mTLS discovered through the bootstrap server.
- Version mode: one node installed with `--versions latest` (Prowler resolved to the latest PyPI release, 5.55.0 at test time; components whose release page the sandbox could not reach kept their pinned version with a warning), the others pinned; the report shows the versions per node. The stable-tag filter refuses `-rc`, `-beta` and `-alpha` tags.
- Log path: the Vector configs for the direct, Kafka and external-Kafka paths pass `vector validate` (Vector 0.51.1). A functional run of Vector + HAProxy + the real Kafka node over mutual TLS delivered syslog lines unchanged through topic `siem-logs` (consumer lag 0), refused a client without a certificate, and switched to the backup manager when the first one was stopped. The Kafka role creates `siem-logs` (12 partitions) on a fresh node. The Prometheus alert rules pass `promtool check rules`. The cloud source generator was checked with all 17 sources (well-formed `ossec.conf` block, credential files 0640); registering `cloud-logs` without `wazuh-server` is refused.
- Wazuh with the official Docker Hub images (`tests/wazuh-images-check.sh`, Wazuh 4.14.12): the `cloud-logs` block for all 17 sources passes `wazuh-modulesd -t` and `wazuh-analysisd -t` (a wrong option is refused); agent enrollment with the cluster CA works and a wrong CA or missing password is refused; the replica and shard templates apply to new alert indices; the `siem-retention` ISM policy attaches to them and its delete action really removes an expired index (1-minute copy); the snapshot management policy is accepted and a snapshot succeeds (file system repository standing in for S3). The agent configuration with the CA check and the 50,000-event buffer passes `wazuh-agentd -t`.
- Load: a Wazuh manager on 4 vCPU analyses about 6,500 alert-raising events/s and drops the rest without telling the sender; with the generated HAProxy cap in front of it, four senders at full speed caused zero drops (see [Capacity under high log volume](#capacity-under-high-log-volume)).
- Static checks: `bash -n` and ShellCheck on every script, pyflakes on the Python code.

Not tested in the sandbox (needs real VMs, systemd, kernel access or hosts blocked by the sandbox): a full Wazuh package install from packages.wazuh.com, the S3 snapshot plugin download (artifacts.opensearch.org), Docker-based roles, Kubernetes, Suricata/Zeek capture, OpenBao, Keycloak, Velociraptor, Warpgate, OpenCanary, monitoring and all the phase 0/3/4/6 extras. Treat them as **beta** and run them in a lab first. Issues and pull requests with lab results are very welcome.

## Comparison with similar projects

| Project | What it is | Relationship |
|---|---|---|
| [Wazuh installation assistant](https://documentation.wazuh.com/current/user-manual/reference/installation-utilities/installation-assistant.html) | Official script to install Wazuh components from a `config.yml` | **Reused**: Build Open SIEM drives it on every Wazuh node and generates the `config.yml` and certificate bundle centrally. |
| [Security Onion 2.4](https://docs.securityonion.net/en/2.4/release-notes.html) | Full NSM/SOC distribution installed from its own ISO (Oracle Linux 9 base) on the Elastic stack | Great all-in-one appliance; Build Open SIEM instead installs best-of-breed tools on standard Ubuntu servers around Wazuh, with OpenSearch-based storage and many non-NSM tools (IAM, secrets, GRC, DevSecOps, Kubernetes). |
| [SELKS / Clear NDR Community](https://github.com/StamusNetworks/SELKS) | Suricata-based NDR distribution (GPL-3.0), now rebranded Clear NDR Community | Overlaps only with the `sensor` role; can be used instead of it and forward to Wazuh. |
| Community "SOC stack" repositories (Wazuh + Shuffle + IRIS/TheHive + MISP in Docker Compose) | Single-host labs and tutorials | Build Open SIEM targets multi-node production layouts, hardening, verification and handover. |

## Screenshots

| | |
|---|---|
| ![Login page](docs/screenshots/00-login.png) Login page (random admin username) | ![Dashboard](docs/screenshots/01-dashboard-complete.png) Cluster complete |
| ![Nodes](docs/screenshots/02-nodes-health-checks.png) Nodes, roles and health checks | ![Export](docs/screenshots/03-export-scripts-panel.png) Script export (single, combined, all-in-one) |
| ![Report](docs/screenshots/04-deployment-report.png) Deployment report | ![Viewer](docs/screenshots/05-viewer-readonly.png) Read-only viewer account |
| ![Kafka node](docs/screenshots/06-terminal-node-kafka.png) Node install: Kafka + CIS hardening | ![Prowler node](docs/screenshots/07-terminal-node-prowler.png) Node install: Prowler via curl one-liner |
| ![Docker bootstrap](docs/screenshots/08-terminal-docker-bootstrap.png) `install-bootstrap.sh` output (passwords masked in the image) | ![Wrong password](docs/screenshots/00b-login-wrong-password.png) Failed login |

A sample deployment report generated by the test run is in [docs/sample-report/](docs/sample-report/deployment-report.md).

## Roadmap and known limitations

- Wazuh 5.0 support (released 15 December 2026; new installer paths, no Filebeat). This release targets the maintained 4.14 branch.
- RHEL/Rocky support; air-gapped mirrors.
- Automatic Shuffle workflow creation, OIDC for Wazuh dashboard, Warpgate and MISP.
- Real-host CI (Vagrant or cloud) for every role.
- Dedicated cluster-manager indexer nodes and hot/warm tiers for the `large` preset.
- GoPhish is included for completeness but its upstream has not released since 2022.

## Contributing, security and license

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
- Vulnerabilities: please follow [SECURITY.md](SECURITY.md); do not open public issues for them.
- Changes: [CHANGELOG.md](CHANGELOG.md).
- License: [Apache-2.0](LICENSE). Chosen because it is a permissive OSI licence with an explicit patent grant, compatible with the Apache/MIT/BSD/MPL projects this installer configures, and it lets companies adopt and extend the installer internally. The installer does not include or modify the code of the tools it installs; each keeps its own licence.

**Keywords**: open source SIEM, SOC automation, Wazuh cluster installer, XDR, threat detection, incident response, DFIR, threat intelligence, Kafka, Suricata, Zeek, Falco, Kubernetes security, CIS benchmark hardening, DevSecOps, security orchestration, homelab to production.
