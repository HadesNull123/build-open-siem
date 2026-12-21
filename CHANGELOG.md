# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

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
- Sizing presets lab, small, medium, large.
- Final deployment report (Markdown + HTML with Mermaid diagram), secret-free.
- English deployment plan (`docs/deployment-plan.md`) with architecture, standards mapping, phased rollout,
  backup/DR, forensics, incident response and sizing.
