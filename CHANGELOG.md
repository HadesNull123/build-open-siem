# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.5.0] - 2026-12-25

### Added
- Wazuh 5.0, chosen per cluster with the new option `wazuh_major` ("4.14", the default, or "5.0"): the **Wazuh
  version** card in the first stage of the wizard, `siemctl init --wazuh-major`, `siemctl design option wazuh_major=5.0`.
  It is fixed once a Wazuh machine registers (Wazuh has no in-place upgrade from 4 to 5). With 5.0:
  - the Wazuh 5 installation assistant (`wazuh-install-5.0.0.sh`, `config.yml` with a `manager` section, `-id`),
    passwords read from its `credentials.env`; Ubuntu 24.04 or 26.04 required for indexers, managers and dashboards;
  - agents enroll with a token over HTTPS 1517: the master mints one token per manager (`wazuh5_token_days`, 30 by
    default), kept encrypted in the vault, writable only by a manager; 1514 and 1515 are turned off and the firewall
    plans open only 1517 (no 514);
  - every manager runs a local Wazuh 5 agent that reads the queue spool (Wazuh 5 managers have no log reader) and
    monitors the manager machine; `logcollector.queue_size` and a 16 MB send batch, measured with the official images;
  - the indexer's events and findings streams roll over daily and are deleted `hot_retention_days` later, with their
    primary shards spread over the indexers (setup-plugin files, `lib/wazuh5-setup.py`), and lines that no Wazuh
    integration decodes are kept (`index_unclassified_events`) instead of dropped;
  - health checks for 1517, closed 1514/1515/514, the API user `wazuh-internal-client`, the local agent, the cluster
    size, and an end-to-end event searched by `user.name` in `wazuh-events-v5-*`;
  - refused or manual where Wazuh 5 cannot do it yet: cloud-logs and `log_path` direct are refused, existing Wazuh 5
    managers are refused, DFIR-IRIS, MISP and Shuffle are listed as manual integrations, the installer's Wazuh 4
    rules are not installed.
- tests/wazuh5-test.py (53 checks, includes the real 5.0 assistant generating certificates from the server's
  `config.yml`), tests/wazuh5-images-check.sh (17 checks with the official 5.0.0 indexer, manager and agent images),
  tests/module-upgrade-test.sh (19 checks: real upgrades with the official images).
- tests/upgrade-test.py checks that a 0.4.1 cluster stays on Wazuh 4.14 and refuses a switch to 5.0, and registers a
  Kafka node in place of OpenCanary, which the default small plan no longer includes (14 checks).
- User guides (English, Vietnamese): section 13, Wazuh 4.14 or Wazuh 5.0, with what changes, measurements and how to
  move a 4.14 cluster to 5.0.

### Changed
- GLPI 12.0.3 (from 11.0.14). `--refresh` moves a machine: the image updates the database and the step waits for
  `db:is_up_to_date`; tested 11 to 12 with an asset kept.
- Dependency-Track 5.2.3 (from 4.14.8) for new machines, with its own PostgreSQL and the database password in the
  stack's `.env`. Machines installed with 4.x stay on 4.14.8 with a warning: version 5 needs PostgreSQL and its
  migration tool cannot read the embedded H2 database.
- Oxidized 1.0.0 (from 0.38.1); the configuration file and device list are kept on `--refresh`.
- Harbor 2.16.0 (from 2.15.5); its offline installer now has an `-amd64` suffix (both names are tried). `--refresh`
  keeps the old installer directory and a copy of the database files before it upgrades.
- The end-to-end test line is chosen by the cluster's Wazuh version (`e2e_msg` in lib/common.sh).

## [0.4.1] - 2026-12-24

### Security
- Module machines: every machine with a Docker-based module (GLPI, NetBox, Oxidized, Vaultwarden, Dependency-Track,
  DefectDojo, Harbor, CISO Assistant, Canarytokens, the AppSec tools, Caldera, SeaweedFS) now gets the Docker part of
  the hardening: `DOCKER-USER` rules per port class and the Docker daemon settings. In 0.4.0 only Keycloak, MISP,
  Shuffle, IRIS and Greenbone did, so the ports Docker published for the others bypassed UFW. The post-install
  exposure check also lists ports published by Docker. tests/module-hardening-test.py checks all 36 roles (290 checks).
- Keycloak 26.8.4 (fixes 18 CVEs, and CVE-2026-127227, CVSS 9.6, fixed in 26.8.3: a brokered account could take
  over a local administrator).
- Velociraptor 0.77.6 (0.77.5 fixed CVE-2026-149145), static musl build, which runs on every supported system.

### Fixed
- Vector: 0.64.0 lost 3 to 40 % of the lines of a 20,000-line burst in its TLS socket source when the sender closed
  the connection right after (0.63.0 and 0.51.1 delivered every line, measured with tests/pipeline-rig.sh). The
  installer pins Vector 0.63.0 (`VECTOR_VERSION`), holds the package and moves a forwarder that got 0.64.0 back on
  `install.sh --refresh`. The line limit moved to `framing.newline_delimited.max_length` (the old top-level
  `max_length` is ignored by 0.64.0).
- Vector's package repository signs with a new key since 08/12/2026: the official setup script
  (install.datadoghq.com/vector/setup.sh) is used, and `--migrate` adds the key on machines installed earlier.
- Velociraptor 0.77 writes its server and client packages into the `--output` directory: the roles failed to find
  them.

### Measured
- Vector 0.63.0 rig: 20,000 / 20,000 (three bursts), broker killed 100,000 / 100,000, manager killed during a
  200,000-event drain 190,191 / 200,000 (lines in the restarted manager's analysis queue were lost; README updated
  from "0 lost").

### Added
- Console: "Networks and floating addresses" panel in the high availability stage of the wizard (trusted_cidr,
  cluster_cidr, admin_cidr, intake_vip, dashboard_vip), with the API `GET /ui/api/design/options`. Event log times stay on
  one line. New screenshots.

## [0.4.0] - 2026-12-23

### Added
- Floating addresses (options `intake_vip`, `dashboard_vip`): keepalived with unicast VRRP keeps one address for
  syslog devices, HTTP senders and analysts on a healthy forwarder or dashboard (checks: 6514 listening and Vector's
  health API; the dashboard login page). VRRP is allowed only from the cluster network (UFW `before.rules`, nftables).
  The server adds the floating address to the forwarders' certificates from the plan. Falco sends to `intake_vip`.
  Set with `siemctl design option` or `/ui/api/design/options`; `install.sh --refresh` applies it.
- Local S3 balancer (`siem-s3-lb`, HAProxy on 127.0.0.1:18333) on the forwarders and the indexers: the raw archive
  and the indexer snapshots reach every SeaweedFS machine and skip a failed one. Archives and snapshot endpoints set
  by 0.3.x are moved to it on `install.sh --refresh`.
- HA stage checks: warnings for 2+ forwarders or dashboards without a floating address and for roles the installer
  runs as independent copies (Keycloak, MISP, Shuffle, IRIS, Velociraptor, Warpgate, Prometheus); 2 OpenBao nodes
  refused.
- README section "High availability: what fails over"; user guides (English, Vietnamese) on one machine per
  component and floating addresses.
- tests/ha-test.py (36 checks) and tests/vip-failover-test.sh (12 checks: real keepalived and HAProxy in containers).

### Changed
- One SeaweedFS machine is accepted (one copy of every file, listed as a single point of failure); 2 stay refused.
- The `large` preset plans one Keycloak (two were independent copies with separate databases).
- `log-pipeline` refresh re-runs its configuration, service and floating-address steps; `wazuh-indexer` refresh
  re-runs its snapshot step; `wazuh-dashboard` refresh re-runs its floating-address step.

## [0.3.0] - 2026-12-23

### Added
- Adding machines after the bootstrap server is gone: `siemctl restore --package FILE` and
  `install-bootstrap.sh --restore FILE` start a new bootstrap server from the handover package (same CA, secrets,
  machines, discovery facts; new install password and web accounts). The Wazuh version running on the managers is
  read from their API (or `--wazuh-version`, or `siemctl design option wazuh_version=`), and new machines install the
  Wazuh agent at that version. Core roles that need their project's join procedure (Wazuh indexer, manager,
  dashboard, Kafka, SeaweedFS, OpenBao) are refused with the reason.
- `install.sh --refresh`: register again with the roles and options recorded on the machine, re-run the steps that
  depend on the other machines (Wazuh integrations, Prometheus targets, Keycloak clients, firewall), then the health
  checks. `siemctl expansion` lists the installed machines that need it and why.
- Certificate expiry: each machine publishes the end dates of its certificates to node_exporter daily, Prometheus
  alert `CertExpiringSoon` (30 days), health check, and `install.sh --renew-cert`.
- Network options `cluster_cidr` and `admin_cidr` (init flags, `install-bootstrap.sh --cluster-cidr/--admin-cidr`,
  `siemctl design option`, API `/ui/api/design/options`).
- The handover package carries `kv.json` (discovery facts) and `design.json`; packages from 0.2.x are restored too
  (facts rebuilt from the machines).
- docs/user-guide.md: step-by-step guide from the first command to adding modules months later.
- tests/expansion-test.py (50 checks); e2e test exercises `--refresh` and `--renew-cert` on installed machines.

### Changed
- Ports have one owner: cluster ports only accept `cluster_cidr`, log intake `trusted_cidr`, web UIs `admin_cidr`;
  loopback-only ports (Prometheus 9090, Keycloak management 9000, Velociraptor API 8001) are never opened. UFW,
  Docker's `DOCKER-USER` chain (per class, on the original port, rewritten on every run) and the optional nftables
  firewall share these classes. Before, every role port was open to the whole log-source network.
- SSH is limited to the admin network, the cluster, the bootstrap server and the open sessions when `admin_cidr`
  is set.
- The Wazuh manager's syslog listener on 514 is configured and opened only when logs bypass the queue; managers
  installed by 0.2.x drop it on `--refresh --force`.
- A machine that registers again (re-run or refresh) is active until it finishes again.

## [0.2.1] - 2026-12-22

### Fixed
- Bursts were partly dropped inside Wazuh: `logcollector.max_lines` is not a rate limit (it only takes turns
  between files), so a backlog in the spool reached the analysis engine at full speed. In a 300,000-event
  burst, about a third was dropped. The new `siem-spool-pacer` is the only writer of the spool and appends at
  most `manager_max_eps` lines per second; when it is full it stops reading, Vector's disk buffer fills and
  the backlog stays in Kafka. Same burst after the fix: 300,000 / 300,000, no drop.
- Queue spool on the Wazuh managers: one file per day could lose logs at midnight (logcollector switched to
  the new file while still behind on the old one) and grew without limit. Now one file, `siem-queue.log`,
  read in order and emptied by the pacer once logcollector has read all of it.
- The spool file is created before logcollector starts: a file that appeared later was read from the
  position it had when logcollector first saw it, so up to a minute of logs after a fresh start was skipped
  (1.7 % of a 30-minute soak).
- Kafka ACLs gave selftest nodes no access, so their "node -> Kafka over mTLS" check never passed and the
  cluster stayed in VERIFYING. Selftest hosts now get write, read and describe on `siem-healthcheck` only.
- A crashing manager could lose what was in its socket buffers (2,443 of 100,000 events in a kill test with
  64 KB buffers). The consumer and pacer buffers are now 16 KB; the same test delivered 100,000 / 100,000.

### Added
- `siem-spool-pacer` service on each queue-consuming manager, with health checks; Vector consumer with a
  1 GB disk buffer in front of it. Option `spool_rotate_mb` (default 1024).
- Upgrade path: a manager installed with daily spool files finishes them before switching (`--force` re-run).
- `siemctl design accept-spof all`; the HA stage error names the id to accept.
- Tests: soak and restart-all modes in `pipeline-load-test.sh`, `upgrade-test.py`, re-run (idempotency)
  step in `e2e-containers.sh`.
- README translations: Simplified Chinese, Japanese and Korean, with a language switcher at the top of
  every README.

### Changed
- Container health check ignores proxy settings.

## [0.2.0] - 2026-12-22

### Added
- Staged setup wizard (web console and `siemctl design`): Wazuh core, log queue, high availability, modules.
  Stages lock in order; unlocking one unlocks the later ones. Presets only pre-fill counts. Nodes cannot
  register before the plan is applied.
- Packages Minimal (smallest complete SIEM), Full and Custom, with the exact tool list per category, automatic
  dependencies, and a machine / vCPU / RAM / disk estimate (`siemctl tools --package`).
- Brownfield: "already have it?" for Wazuh, Kafka, S3, Prometheus, MISP, DFIR-IRIS, Shuffle, Keycloak and OpenBao,
  with connection checks and generated settings for the existing side; secrets go to the vault.
- Every log through Kafka in every tier: forwarders write to `siem-logs`, a Vector consumer on each manager writes
  a spool file that Wazuh reads at a capped rate. New role `wazuh-queue-consumer` for existing managers.
- SeaweedFS object storage role (S3 with Object Lock) for the raw archive and the indexer snapshots.
- Backup forwarder per log source, alerts on queue lag and silent log sources.
- Remote install over SSH (console and `siemctl remote`): host key pinning, credentials in memory only, one-time
  install password per machine, batches, retry, resume, audit log, confirmation dialogs.
- Optional nftables allow-list built from the topology (`--firewall`, default off) that cannot cut SSH.
- Topology map in the console and as a self-contained SVG in the report and the handover package.
- Safe decommission: checks, encrypted handover package, copy to OpenBao, wipe; new agents enroll afterwards.
- New web console: Next.js server rendering, Tailwind CSS, shadcn/ui, responsive, dark and light themes,
  CSRF double-submit protection, Content-Security-Policy.
- Tool names, purposes and categories in exported scripts and in `siemctl tools`.
- Services hardened for restarts and reboots (systemd restart policies, Docker live restore, log rotation).
- Tests: wizard API, export matrix, remote install, firewall, service resilience, pipeline load and failures,
  certificate rejection, brownfield checks, decommission with a new agent enrollment.

### Changed
- CIS hardening is on by default (`[Y/n]`) on every node and on the bootstrap host.
- `large` preset: 6 Wazuh managers (was 4). Default per-manager rate cap 4,500 events/s (70 % of the measured
  ceiling of a 4 vCPU manager); Wazuh logcollector queue 220,000 and `only-future-events no`.
- Supported node systems: Ubuntu 22.04, Ubuntu 24.04, Debian 12 (x86_64).
- Internal HTTP calls (connection checks, OpenBao handover, S3 setup, IRIS integration) never go through an
  HTTP(S) proxy set in the environment. Connection checks accept private CAs without the key usage extension.

### Removed
- HAProxy in front of the managers on the queued path, and the old static dashboard.

## [0.1.0] - 2026-12-21

### Added
- One-command bootstrap in Docker (`install-bootstrap.sh`): installs Docker if missing, builds the image,
  initialises the cluster, starts and unlocks the container, prints the web login once. The container runs as
  a non-root user with a read-only filesystem and no capabilities, and starts locked until `siemctl unlock`.
- Web login page with random admin and viewer usernames and passwords (stored as hashes only), in-memory
  sessions with `HttpOnly`/`Secure`/`SameSite=Strict` cookies, logout, rate-limited failed logins.
- Bootstrap server (FastAPI + SQLite) with web dashboard, admin and viewer accounts, live per-step progress,
  health checks, TCP port checks and integration results.
- Pinned-key `curl` installer, install password with expiry, per-node tokens revoked after install.
- Vault: all secrets on the bootstrap server encrypted with AES-256-GCM using a passphrase that is never stored;
  event redaction; encrypted CA and TLS keys; encrypted handover export and secure wipe.
- 41 roles across 7 rollout phases (Wazuh cluster, Kafka KRaft mTLS, Vector, rsyslog shipper, Suricata, Zeek,
  Falco, Kyverno, Trivy Operator, Kubescape, Tetragon, Velero, MISP, Shuffle, DFIR-IRIS, Velociraptor, Keycloak,
  OpenBao, Warpgate, Greenbone, Prowler, OpenCanary, Canarytokens, GLPI, NetBox, CISO Assistant, Unbound RPZ,
  Sysmon for Linux, ClamAV, YARA, Rspamd, parsedmarc, Harbor, Dependency-Track, Syft, Semgrep CE, ZAP, Nuclei,
  DefectDojo, Vaultwarden, Caldera, ATT&CK Navigator, Atomic Red Team, GoPhish, Oxidized, Prometheus, Grafana).
- CIS Ubuntu L1/L2 hardening with Docker-aware profile, lock-out protection, undo script and Lynis scores.
- Native or Docker deploy mode per node where supported.
- Log shipping choice: to the SIEM or local only; direct to Wazuh or through a chosen Vector forwarder.
- Automatic wiring between tools and end-to-end verification with synthetic events.
- Script export: per tool, combined set, predefined groups or all-in-one.
- Version mode per export or node: `pinned` (tested versions, default) or `latest` (newest stable releases looked
  up at install time, untested); the versions used are recorded in the deployment report.
- Optional log sources chosen at export: `cloud-logs` role with Wazuh modules for AWS (CloudTrail, VPC Flow,
  GuardDuty, Config, WAF, ALB, S3 access, CloudWatch, Inspector), Azure (Log Analytics, Graph, Storage), GCP
  (Pub/Sub, buckets, Google Workspace through Cloud Logging), Microsoft 365, MS Graph and GitHub; Vector inputs for
  plain syslog, HTTP and existing Kafka topics.
- Log path per size: Kafka topic `siem-logs` (RF 3, min ISR 2, 12 partitions, 7 days) between forwarders and
  managers for medium and large, direct for small; local HAProxy per forwarder for manager failover; agents get
  all managers in a per-host order; Vector disk buffers; mutual TLS required on the Vector syslog input.
- Indexer: ISM retention (90 days), replicas 1, heap capped at 31 GB, optional daily S3 snapshots.
  Prometheus disk (75 %) and node-down alerts. DFIR-IRIS integration on every Wazuh manager.
  Kafka controllers limited to the first three nodes.
- Agents verify the managers' enrollment certificate (cluster CA) before sending the enrollment password.
- Each forwarder caps its rate to the managers with a shared HAProxy bandwidth limit, because Wazuh drops
  syslog it cannot analyse in time; excess events wait in Vector's disk buffer or Kafka. Manager health check
  for dropped events. Agent buffer of 50,000 events, 1,000 events/s on sensor, DNS and mail nodes.
- Alert and archive indices use `max(3, indexers/2)` primary shards so large clusters ingest on every node.
- `cloud-logs` checks the configuration with Wazuh's own parser before restarting, and rolls back on error.
- Fixed: the S3 snapshot plugin is installed by name (core plugins are not on Maven Central).
- Velociraptor downloads accept the new `.gz` release files; Helm chart versions can be pinned and the
  installed ones are recorded in the report.
- Version pins refreshed (Wazuh agent 4.14.12, OpenBao 2.7.4, Velociraptor 0.77.5, Warpgate 0.32.0,
  Helm 4.3.3, Harbor 2.15.5, Velero AWS plugin 1.15.0) and every Docker image that used `latest` pinned.
- `tests/wazuh-images-check.sh`: checks the Wazuh configuration against the official Wazuh images.
- Sizing presets lab, small, medium, large.
- Final deployment report (Markdown + HTML with Mermaid diagram), secret-free.
- English deployment plan (`docs/deployment-plan.md`) with architecture, standards mapping, phased rollout,
  backup/DR, forensics, incident response and sizing.
