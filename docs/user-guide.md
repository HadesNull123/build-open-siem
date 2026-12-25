# Build Open SIEM user guide

**English** | [Tiếng Việt](user-guide_vi.md)

This guide walks through a deployment from the first command to the day the bootstrap server is deleted, then the
work that comes later: adding agents and log sources, renewing certificates, adding modules months after the
install, and upgrading the installer. The [README](../README.md) explains the design; this page explains what to do.

- [1. Before you start](#1-before-you-start)
- [2. Start the bootstrap server](#2-start-the-bootstrap-server)
- [3. Plan the cluster in the wizard](#3-plan-the-cluster-in-the-wizard)
- [4. Install the machines](#4-install-the-machines)
- [5. Follow the install and fix problems](#5-follow-the-install-and-fix-problems)
- [6. After the install: hand over and delete the bootstrap server](#6-after-the-install-hand-over-and-delete-the-bootstrap-server)
- [7. Day-to-day operation](#7-day-to-day-operation)
- [8. Adding machines later](#8-adding-machines-later)
- [9. Upgrading to a new release of the installer](#9-upgrading-to-a-new-release-of-the-installer)
- [10. Ports and networks](#10-ports-and-networks)
- [11. Security checklist](#11-security-checklist)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Wazuh 4.14 or Wazuh 5.0](#13-wazuh-414-or-wazuh-50)

## 1. Before you start

**Machines.** Fresh Ubuntu 22.04, Ubuntu 24.04 or Debian 12 VMs (x86_64), one more small Linux machine with Docker
for the bootstrap server (2 vCPU, 2 GB RAM). `siemctl design show` gives the exact count, vCPU, RAM and disk for your
plan; the README has the table per tier and package.

**Networks.** Decide three IP ranges before you start, because the firewall rules are built from them:

| Option | What it is | Example | If empty |
|---|---|---|---|
| `trusted_cidr` | The log-source network: machines with agents, devices sending syslog, users who hit the decoys | `10.0.0.0/8` | `10.0.0.0/8` |
| `cluster_cidr` | The network of the SIEM's own machines | `10.20.0.0/24` | same as `trusted_cidr` |
| `admin_cidr` | The network your administrators work from (web UIs, SSH) | `10.30.0.0/24` | web UIs from `trusted_cidr`, SSH from anywhere |

Set `cluster_cidr` and `admin_cidr`. Without them a log source can reach the indexer, Kafka or the web UIs directly,
and SSH stays open to every address (to avoid locking you out). Section 10 lists which port goes to which network.

**Outbound access.** Every machine downloads packages and images during the install (Ubuntu or Debian mirrors,
packages.wazuh.com, downloads.apache.org, GitHub releases, Docker Hub, quay.io). Use a proxy or mirrors if the
machines have no direct internet access.

**Time.** Every machine must have the right time (certificates and Kafka depend on it). The installer configures
chrony; give your internal NTP servers in the plan option `ntp_servers` if public NTP is blocked.

**Accounts.** Root, or a user with sudo for remote installs over SSH.

## 2. Start the bootstrap server

On the bootstrap machine:

```bash
git clone https://github.com/HadesNull123/build-open-siem.git
cd build-open-siem
sudo ./install-bootstrap.sh --preset small --package minimal
```

The script installs Docker if needed, hardens the machine (answer `Y`), builds the image, initialises the cluster and
prints **once**:

| What | Keep it where | Needed for |
|---|---|---|
| Web console address, admin and viewer accounts | Password manager | Signing in |
| Install password | Give it to whoever installs the machines | Every machine install (expires after 72 h) |
| Vault passphrase | Password manager | After every restart of the container, and for the handover |

Lost one? `docker exec -it siem-bootstrap siemctl reset-password admin|viewer|install`. The vault passphrase cannot be
reset: without it the secrets cannot be decrypted.

After a reboot of the bootstrap machine, unlock the server again: `sudo ./install-bootstrap.sh --unlock`.

## 3. Plan the cluster in the wizard

Sign in to the console and open **Setup wizard**. Work through the four stages in order; each stage locks before the
next one opens.

1. **Wazuh core**: the Wazuh version (4.14, the default, or 5.0: read section 13 first), indexers (1, or 3 or
   more), managers, dashboards. Answer "I already have Wazuh" if you do (Wazuh 4 only).
2. **Log queue and archive**: Kafka brokers (1 for a lab, 3 or more otherwise), forwarders, SeaweedFS nodes (1, or 3
   or more); or your existing Kafka and S3.
3. **High availability**: every single point of failure that remains. Add a machine in an earlier stage, or accept it.
4. **Modules**: the package (Minimal, Full, Custom) and the count of each tool.

Then press **Apply**. Machines cannot register before that.

Set the network options of section 1 before the machines are installed: either when you start the bootstrap server
(`sudo ./install-bootstrap.sh --trusted-cidr 10.0.0.0/8 --cluster-cidr 10.20.0.0/24 --admin-cidr 10.30.0.0/24 ...`),
or afterwards from the command line on the bootstrap machine:

```bash
docker exec -it siem-bootstrap siemctl design option trusted_cidr=10.0.0.0/8,cluster_cidr=10.20.0.0/24,admin_cidr=10.30.0.0/24
docker exec -it siem-bootstrap siemctl design show
docker exec -it siem-bootstrap siemctl design apply
```

`siemctl design --help` lists every subcommand (counts, package, existing components, accept-spof, lock, unlock).

**One machine per component, or a cluster.** One machine of each core component (1 indexer, 1 manager, 1 dashboard,
1 broker, 1 forwarder, 1 SeaweedFS) works: the high availability stage lists each single point of failure, and you
accept them with `siemctl design accept-spof all`. With several machines they form one cluster that fails over by
itself (see the README section "High availability: what fails over"). 2 indexers, 2 brokers, 2 SeaweedFS machines
and 2 OpenBao nodes are refused, because losing one machine would stop them.

**Floating addresses.** Syslog devices and analysts use one address. With 2 or more forwarders or dashboards, give
each group a free IPv4 address in the machines' own network; it moves to a healthy machine within seconds:

```bash
docker exec -it siem-bootstrap siemctl design option intake_vip=10.20.0.50,dashboard_vip=10.20.0.51
```

Point syslog devices and HTTP senders at `intake_vip`, and analysts at `https://<dashboard_vip>/`. The machines must
share one layer-2 network; in a cloud that does not let an address move between VMs, use its load balancer instead.

**Components you already run** (Wazuh, Kafka, S3, Prometheus, MISP, DFIR-IRIS, Shuffle, Keycloak, OpenBao): answer
"Already have it?", give the address and credentials, press **Check connection**, and apply on your side the settings
the console shows (topic and ACLs, scrape jobs...). The installer then wires the new tools to them.

## 4. Install the machines

Pick one way per machine. All three end with the same registration, certificates and checks.

**Over SSH from the console** (**Install nodes**): give the IP, the SSH user, the password or key, the sudo password
and the roles. Confirm the host key fingerprint the first time. The credentials stay in memory only.

```bash
siemctl remote install --file machines.txt --concurrency 4 --firewall yes --admin-cidr 10.30.0.0/24
#   machines.txt: one line per machine:  host[:port] user role1,role2 [key=/path/to/key]
siemctl remote jobs
siemctl remote log <job-id>
```

**Exported scripts** (for change-controlled environments): **Install nodes -> Export scripts**, or

```bash
siemctl export-scripts --mode combined --roles kafka,log-pipeline --harden yes --out-dir ./scripts
```

Copy the script to the machine and run `sudo bash <script>`; it asks for the install password (or reads it from the
file named in `SIEM_INSTALL_TOKEN_FILE`).

**One command on the machine**: the console shows it with the server's key pin, for example

```bash
curl -fsS -k --pinnedpubkey 'sha256//<pin>' https://<bootstrap>:8443/install.sh -o /tmp/siem-install.sh
sudo bash /tmp/siem-install.sh --role kafka
```

Useful installer options: `--role a,b`, `--harden/--no-harden` (default: harden), `--cis-level 1|2`,
`--firewall --admin-cidr CIDR` (extra nftables allow-list, off by default), `--ssh-key-only`, `--ship-logs yes|no`,
`--versions pinned|latest`, `--no-wait`, `--verbose`, `--list` (show the roles and how many are still needed).

Order does not matter: a machine that needs another one (a forwarder needs Kafka, a manager needs the indexers) waits
for it and continues by itself.

## 5. Follow the install and fix problems

**Overview** shows each machine, each role, the current step and the health checks; **Topology map** shows the
flows. The cluster is `COMPLETE` when every machine and every integration passes. Machines then save their inventory,
drop their token and stop calling the bootstrap server.

When a step fails:

1. Read the end of the log shown in the console, or on the machine: `/var/log/siem-installer/<role>.log`.
2. Fix the cause (disk, DNS, proxy, a port in use...).
3. Run the same command again. Finished steps are skipped; the failed step runs again.

`--force` runs every step again, `--verbose` prints the step output on screen.

## 6. After the install: hand over and delete the bootstrap server

1. Sign in to each web UI once and change the admin password (the first passwords are in the handover package).
2. Open **Decommission**. Every check must be green.
3. **Download the handover package** and choose its passphrase (16 characters or more). Keep the file and the
   passphrase in encrypted offline storage, never on a machine of the cluster. **Keep it**: you need it to add
   machines later (section 8).
4. **Copy the secrets to OpenBao** if the plan has OpenBao (or point it at your existing OpenBao or Vault).
5. **Wipe**: type the cluster name. Then on the bootstrap machine: `sudo ./install-bootstrap.sh --uninstall`.

If OpenBao is in the plan, split its unseal keys (in the package, `secrets/openbao/init.json`) among several people
and revoke the root token once admin accounts exist.

## 7. Day-to-day operation

**Where things are on each machine.**

| Path | Content |
|---|---|
| `/etc/siem-installer/inventory.json` | Every machine, role and address of the cluster |
| `/etc/siem-installer/node.json` | This machine's roles and options |
| `/etc/siem-installer/secrets/` | Root-only copies of the secrets this machine needs |
| `/etc/siem-installer/tls/` | This machine's certificate from the cluster CA |
| `/var/log/siem-installer/` | Install logs, one file per role |
| `/var/lib/siem-installer/hardening/` | CIS controls applied (`controls.tsv`), Lynis scores |

**New agents.** Install the Wazuh agent with the managers' addresses and the enrollment password from the package
(`secrets/common/wazuh_enrollment_password`), and give it the cluster CA (`pki/ca.crt`) so it checks the managers'
certificate:

```bash
WAZUH_MANAGER="10.20.0.11,10.20.0.12" WAZUH_REGISTRATION_SERVER="10.20.0.11" \
WAZUH_REGISTRATION_PASSWORD="<enrollment password>" apt-get install wazuh-agent=<managers' version>-1
```

Use the managers' exact version or an older one: a Wazuh agent must never be newer than its managers. For many
machines, add them as `wazuh-agent` machines through a restored bootstrap server (section 8), which does this for you.

**New log sources.** Point devices at two forwarders (syslog over TLS on 6514, or plain syslog on 5514 when the plan
enables it, or HTTPS JSON on 8088). The source address must be inside `trusted_cidr`. Cloud sources (AWS, Azure, GCP,
Microsoft 365, GitHub) are pulled by the `cloud-logs` role on `wazuh-1`; they are chosen with `--sources` at install.

**Alerts from the monitoring role** (Grafana, signed in through Keycloak): queue backlog, a log source gone silent,
a forwarder or consumer down, a disk filling, analysis drops on a manager, a node down, a certificate expiring.

**Certificates.** The cluster CA lasts 10 years, machine certificates 825 days. Each machine publishes their end dates
to Prometheus every day, and the alert `CertExpiringSoon` fires 30 days before. To renew a machine's certificate you
need a bootstrap server (a restored one is fine, section 8); then on that machine:

```bash
sudo bash /tmp/siem-install.sh --renew-cert
```

It keeps the old certificate in `/etc/siem-installer/tls/old-<date>/`, gets a new one and runs every step again so
each service picks it up.

**Hardening.** `/usr/local/sbin/siem-hardening-undo` restores the files the hardening changed and turns UFW off.
`siem-firewall-off` removes the optional nftables allow-list.

## 8. Adding machines later

The bootstrap server is deleted after the install, but the handover package holds everything needed to start a new
one for the same cluster: the CA, the secrets, the plan, the machines and their addresses. This is how you add
modules (MISP, DFIR-IRIS, Shuffle, Velociraptor, Greenbone, honeypots...), agents or forwarders six months later, even
after you upgraded components on the running cluster.

### What can be added, and what cannot

| Can be added with the installer | Cannot be added with the installer |
|---|---|
| Every module of the Modules stage, Wazuh agents, extra forwarders (`log-pipeline`), queue consumers for existing managers | Wazuh indexers, managers, dashboards; Kafka brokers; SeaweedFS nodes; OpenBao nodes |

The roles on the right join a running cluster with their own certificates, quorum or replication. Add them with each
project's own procedure: Wazuh "Adding a new node" (with the certificates in `secrets/wazuh/wazuh-install-files.tar`),
Kafka "Adding a broker", SeaweedFS and OpenBao Raft join. The restored server refuses them with a message that says so.

### Steps

1. **Start a new bootstrap server from the package** (any machine with Docker that the cluster can reach on 8443):

   ```bash
   git clone https://github.com/HadesNull123/build-open-siem.git && cd build-open-siem
   sudo ./install-bootstrap.sh --restore /path/to/siem-handover-<cluster>-<date>.tar.gz.enc
   ```

   Or without Docker: `sudo siemctl restore --package FILE`. It asks for the package passphrase, then prints a new
   install password, new web accounts and a new vault passphrase. The CA, the secrets and the machine list stay the
   same, so the running machines trust the new ones.

2. **Check the versions.** The restore asks the Wazuh managers' API which version runs now (you may have upgraded it
   since the install) and records it; every new machine then installs the Wazuh agent at that version. If the API
   cannot be reached from the bootstrap machine, give it yourself: `--wazuh-version 4.14.15` at restore, or later
   `siemctl design option wazuh_version=4.14.15`. See it with `siemctl expansion --json` (`live_versions`).

3. **Add the modules** in the wizard: unlock **Modules**, change the counts, lock, **Apply**.

4. **Install the new machines** as in section 4.

5. **Refresh the machines that must learn about them.** After the new machines are installed, run on the bootstrap
   machine:

   ```bash
   docker exec -it siem-bootstrap siemctl expansion
   ```

   It lists each installed machine that needs a refresh and why, for example:

   | Installed machine | Why |
   |---|---|
   | `kafka-1` | Kafka access (ACLs) for a new forwarder or consumer |
   | a manager | Wire in a new MISP, DFIR-IRIS or Shuffle |
   | the monitoring machine | Scrape the new machines |
   | a machine with the nftables firewall | Allow the new machines (not needed when they are inside `cluster_cidr`) |

   On each listed machine, download `install.sh` from the new server and run it with `--refresh`:

   ```bash
   curl -fsS -k --pinnedpubkey 'sha256//<new pin>' https://<new bootstrap>:8443/install.sh -o /tmp/siem-install.sh
   sudo bash /tmp/siem-install.sh --refresh
   ```

   `--refresh` keeps the roles and options chosen at install, re-runs only the steps that depend on the other
   machines, runs the health checks and finishes again. Nothing else on the machine changes.

6. **Hand over again**: download a new handover package (it now includes the new machines), then wipe the server.
   Keep the newest package.

### Compatibility notes

- **Wazuh**: new agents follow the managers' version (step 2). New modules talk to Wazuh through the manager API,
  syslog and integrations, which are stable within one major version. A cluster stays on the Wazuh branch it was
  installed with (4.14 or 5.0); section 13 explains how to move from 4 to 5.
- **Kafka**: new forwarders are Kafka clients; Kafka keeps clients and brokers of different versions compatible, so a
  broker you upgraded keeps working with them.
- **Other upgraded components** (OpenBao, Keycloak, SeaweedFS...) are only reached through their APIs, which the new
  modules use in a version-independent way.
- **Packages made before 0.3.0** have no `kv.json`: the restore rebuilds the discovery facts from the machines and
  roles. Check the result with `siemctl status` before installing new machines.
- **Machine certificates** issued by the first server stay valid (same CA). Renew them before they expire (section 7).

## 9. Upgrading to a new release of the installer

The installer itself is only needed when you install or change machines. To apply a new release to machines that
are already installed (for example a new spool layout, or new firewall rules), start a bootstrap server with the new
release (restored from the package if the old one is gone) and run on each machine:

```bash
sudo bash /tmp/siem-install.sh --refresh --force
```

`--force` repeats every step with the new scripts; each step is safe to run again. The bootstrap data directory of
an older release opens with the new server as it is (tested from 0.1.x).

From 0.3.x to 0.4.0, `--refresh` (without `--force`) is enough: on the forwarders and the indexers it moves the
archive and the snapshots to the local S3 balancer. Run it on one indexer at a time, because the indexer restarts
when its S3 endpoint changes.

From 0.4.0 to 0.4.1, run `--refresh` on every machine: on the forwarders it installs the tested Vector release (0.63.0)
in place of 0.64.0, which loses lines in a burst; on the machines with a Docker-based module it writes the
`DOCKER-USER` rules and the Docker daemon settings that 0.4.0 left out. Velociraptor and Keycloak are new versions:
re-run their roles with `--refresh --force` on their machines.

From 0.4.1 to 0.5.0, run `--refresh` on the module machines you want to move to the new module versions:

| Module | 0.4.1 | 0.5.0 | What `--refresh` does |
|---|---|---|---|
| GLPI | 11.0.14 | 12.0.3 | Pulls the new image; GLPI updates its database itself on start, and the step waits until `db:is_up_to_date` passes. Make a database dump first. |
| Oxidized | 0.38.1 | 1.0.0 | Pulls the new image; the configuration file and the device list stay as they are. |
| Harbor | 2.15.5 | 2.16.0 | Stops Harbor, keeps the old installer directory and a copy of `/data/database` next to it (`/opt/siem/harbor.bak-...`), unpacks 2.16, writes `harbor.yml` again and runs its installer, which migrates the database. |
| Dependency-Track | 4.14.8 | 5.2.3 | A new machine gets 5.2.3 with its own PostgreSQL. A machine installed with 4.x **stays on 4.14.8** with a warning: version 5 needs PostgreSQL and its migration tool cannot read the embedded H2 database of 4.x. To move it, export your projects' SBOMs, install a new Dependency-Track machine, import them, then remove the old one. |

Wazuh is not changed by this release: a 4.14 cluster stays on 4.14 (section 13).

Components themselves (Wazuh, Kafka, OpenBao...) are upgraded with their own procedures, as for any installation of
them. The pinned versions of each release are in `node/versions.env`.

## 10. Ports and networks

Every port a role opens belongs to one class. UFW (on by default with the hardening), the Docker `DOCKER-USER` chain
and the optional nftables firewall all use the same classes. A machine never opens a port its roles do not use; the
health check "ports listening on the network that no planned role uses" reports anything else.

| Class | Allowed from | Ports |
|---|---|---|
| Cluster | `cluster_cidr` (else `trusted_cidr`) | indexer 9200, 9300; manager cluster 1516 and API 55000; Kafka 9092, 9093; OpenBao 8200, 8201; SeaweedFS 8333, 8380, 8388, 9333, 18380, 18388, 19333; Vector metrics 9598; node_exporter 9100; Shuffle backend 5001 |
| Intake | `trusted_cidr` | agents 1514, 1515 (Wazuh 4) or 1517 (Wazuh 5); syslog TLS 6514; plain syslog 5514; HTTP logs 8088; manager syslog 514 (only without the queue); honeypot and DNS ports; Velociraptor clients 8000; GoPhish landing pages 8091 |
| Admin | `admin_cidr` (else `trusted_cidr`) | web UIs and admin APIs: dashboard 443, Grafana 3000, Keycloak 8443, Velociraptor GUI 8889, Shuffle 3001/3443, MISP, IRIS and the other module UIs |
| Local only | never opened | Prometheus 9090, Keycloak management 9000, Velociraptor API 8001 |
| SSH | `admin_cidr`, `cluster_cidr`, the bootstrap server and the sessions open during the install; from anywhere when `admin_cidr` is empty | the SSH port in use |
| VRRP (IP protocol 112) | the cluster machines | only on forwarders and dashboards with a floating address |

## 11. Security checklist

Before going to production:

- [ ] `cluster_cidr` and `admin_cidr` are set (section 1), so log sources cannot reach cluster ports or web UIs.
- [ ] Hardening was left on for every machine (`[Y/n]` answered yes).
- [ ] Each web UI's first admin password was changed.
- [ ] The handover package and its passphrase are stored offline; the bootstrap server is wiped and uninstalled.
- [ ] OpenBao unseal keys are split among several people; the root token is revoked.
- [ ] The archive bucket has Object Lock (SeaweedFS or your S3), not an NFS path.
- [ ] Grafana alerts reach someone (queue backlog, silent sources, disks, certificates).
- [ ] Module UIs that serve plain HTTP (GLPI 8090, NetBox 8085, DefectDojo 8080, Dependency-Track 8081, Oxidized 8899,
      Dependency-Track API 8082, Caldera 8890, ATT&CK Navigator 4200) are reached only from the admin network, or behind your
      HTTPS reverse proxy.

## 12. Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| A machine waits "for the bootstrap server to build config.yml" | Not every planned Wazuh machine has registered | Install the missing ones (`siemctl status` lists them) |
| "Role X already has the N machines planned" | The plan has no room for another machine of that role | Increase the count in the wizard and apply |
| "Role X cannot join a cluster restored from a handover package" | Core roles need their project's join procedure | Section 8 |
| A forwarder is healthy but nothing reaches Wazuh | The source is outside `trusted_cidr`, or Kafka ACLs miss a new machine | Check the source range; run `--refresh` on `kafka-1` |
| "analysis engine drops" check is red | The manager is too small for its share | Add CPU, or lower `manager_max_eps`; the backlog waits in Kafka |
| The console says the server is locked | The container restarted | `sudo ./install-bootstrap.sh --unlock` |
| SSH stopped working after the hardening | The SSH source is outside `admin_cidr` | Connect from the admin network; the session open during the install stays allowed |
| `CertExpiringSoon` alert | A machine certificate ends within 30 days | Section 7, `--renew-cert` |

Logs: `/var/log/siem-installer/<role>.log` on the machine, the event log in the console, `docker logs siem-bootstrap`
on the bootstrap machine.

## 13. Wazuh 4.14 or Wazuh 5.0

The Wazuh version is chosen once, before the first Wazuh machine registers: the **Wazuh version** card in the first
stage of the wizard, `install-bootstrap.sh` with a plan whose options hold `"wazuh_major": "5.0"`, `siemctl init
--wazuh-major 5.0`, or `siemctl design option wazuh_major=5.0`. The default is 4.14. Once a Wazuh machine has
registered the choice is fixed: Wazuh has no in-place upgrade from 4 to 5.

### What changes with Wazuh 5.0

| | Wazuh 4.14 | Wazuh 5.0 |
|---|---|---|
| Systems for indexers, managers, dashboards | Ubuntu 22.04, 24.04, Debian 12 | **Ubuntu 24.04 or 26.04** (the Wazuh 5 installer supports no other system this installer uses; `wazuh_ignore_checks` lets a lab go on) |
| Agent ports | 1514 (events), 1515 (enrollment with a password) | **1517** (HTTPS, enrollment with a token); 1514 and 1515 are closed |
| Agent enrollment | one password for every agent | the master manager makes one token per manager, valid `wazuh5_token_days` (30 by default), kept encrypted in the bootstrap server's vault; only a manager may write it. `install.sh --refresh` on wazuh-1 makes new tokens |
| Manager failover for an agent | every agent knows every manager | each agent talks to one manager (spread over the managers per host). The queue path is not affected: any healthy manager reads Kafka |
| How queued logs reach Wazuh | the manager's logcollector reads the spool | a Wazuh 5 agent on each manager machine reads the spool (Wazuh 5 managers have no log reader); it also monitors the manager machine |
| Storage | daily `wazuh-alerts-*` indices, ISM policy `siem-retention` | `wazuh-events-v5-*` and `wazuh-findings-v5-*` data streams; the installer sets them to roll over daily and be deleted `hot_retention_days` after that, spreads their primary shards over the indexers, and keeps lines that no Wazuh integration decodes (`wazuh-events-v5-unclassified`) instead of dropping them |
| Rules | Wazuh XML rules, plus the installer's rules for Falco, OpenCanary and MISP IOCs | Sigma rules in the indexer; the installer's Wazuh 4 rules are not installed (the events are still indexed) |
| DFIR-IRIS, MISP, Shuffle | wired automatically | listed as manual integrations: create an alerting monitor on `wazuh-findings-v5-*` with a webhook channel in the dashboard |
| cloud-logs (AWS, Azure, GCP, Microsoft 365, GitHub) | on the master manager | **refused**: Wazuh 5 managers no longer run these modules |
| log_path `direct`, existing Wazuh managers (brownfield) | supported | **refused**: Wazuh 5 has no syslog listener; the queue consumer is for Wazuh 4 managers |

The end-to-end check of a Wazuh 5 cluster sends an SSH login failure whose user name is a random marker
(`siem-e2e-...`, from the documentation address 192.0.2.10) and looks for it in `wazuh-events-v5-*` by `user.name`:
Wazuh 5 stores the raw line but does not index it, so only decoded fields can be searched.

### Measured with the official 5.0.0 images

`tests/wazuh5-images-check.sh` and the manual runs behind it (indexer, manager and agent images, the installer's own
helpers):

- 20,000 lines at 4,000 lines per second through the spool and the local agent: 20,000 indexed; 99,000 at 4,500/s:
  99,000. With the agent's default queue (1,024 lines) a burst lost 15,722 of 20,000 lines, so the installer sets
  `logcollector.queue_size`.
- Indexer paused for 60 to 120 seconds while lines arrive: nothing lost.
- Manager restarted while lines arrive: lines are lost (57,131 of 60,000 kept with the installer's 16 MB send batch,
  40,865 with the default 1 MB). Restart Wazuh 5 managers when the queue lag is low, as with 4.14; the raw archive
  keeps every line.

### Moving a 4.14 cluster to Wazuh 5

Wazuh supports only a new 5.0 deployment next to the old one, then a migration (Wazuh's migration guide and its
`wazuh-migrate` tool). With this installer:

1. Start a bootstrap server for the new cluster with `wazuh_major` 5.0, and install new indexers, managers and
   dashboards on Ubuntu 24.04 or 26.04. Keep the 4.14 cluster running.
2. Give the new cluster its own queue and forwarders, and move the log sources to the new forwarders (or to
   `intake_vip`) one group at a time. Two clusters reading one Kafka topic with the same consumer group would split
   the lines between them.
3. Move the agents: Wazuh 4.14 agents can talk to a 5.0 manager with limited features only, so install Wazuh 5 agents
   (the `wazuh-agent` role of the new cluster, or `--refresh` from the new bootstrap server).
4. Rebuild what Wazuh 5 does not carry over: custom rules (rewritten as Sigma rules), integrations (alerting
   monitors), cloud modules, dashboards and saved searches.
5. Remove the 4.14 cluster once every agent and source is on the new one. Old alerts can be kept read-only through a
   snapshot of the 4.14 indexer (Wazuh's migration guide).
