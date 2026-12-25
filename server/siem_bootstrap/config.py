"""Role catalogue, plan presets and data paths."""
from __future__ import annotations

from typing import Optional

import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("SIEM_BOOTSTRAP_DATA", "/var/lib/siem-bootstrap"))
# Directory holding node/ (install.sh, lib, roles). Default: ../node relative to server/
NODE_DIR = Path(
    os.environ.get(
        "SIEM_NODE_DIR",
        str(Path(__file__).resolve().parent.parent.parent / "node"),
    )
)

# List order = install order when a machine has several roles.
# ports: ports the role opens on the machine (used to refuse two roles with the same port)
# check_ports: ports the bootstrap server tries over TCP when verifying
# name: node name pattern in the cluster ({n} is the ordinal within the role)
ROLES: list[dict] = [
    {"id": "common", "title": "Base for every machine: chrony time sync, base tools (added automatically)", "name": "base-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "hardening", "title": "CIS OS hardening before installing (chosen at install time)", "name": "harden-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "wazuh-indexer", "title": "Wazuh indexer (log storage and search)", "name": "indexer-{n}",
     "ports": [9200, 9300], "check_ports": [9200]},
    {"id": "wazuh-server", "title": "Wazuh manager (decoders, rules, agent enrollment)", "name": "wazuh-{n}",
     "ports": [514, 1514, 1515, 1516, 1517, 9598, 55000], "check_ports": [1514, 1515, 55000]},
    {"id": "wazuh-dashboard", "title": "Wazuh dashboard (web UI)", "name": "dashboard-{n}",
     "ports": [443], "check_ports": [443]},
    {"id": "kafka", "title": "Kafka (log queue, KRaft, mutual TLS)", "name": "kafka-{n}",
     "ports": [9092, 9093], "check_ports": [9092]},
    {"id": "log-pipeline", "title": "Vector (collects syslog/Kafka logs, forwards to Wazuh, S3 archive)", "name": "vector-{n}",
     "ports": [6514, 9598], "check_ports": [6514]},
    {"id": "openbao", "title": "OpenBao (secrets management, Raft)", "name": "bao-{n}",
     "ports": [8200, 8201], "check_ports": [8200]},
    {"id": "keycloak", "title": "Keycloak (SSO, MFA)", "name": "keycloak-{n}",
     "ports": [8443, 9000], "check_ports": [8443]},
    {"id": "misp", "title": "MISP (threat intel, docker)", "name": "misp-{n}",
     "ports": [80, 443], "check_ports": [443]},
    {"id": "shuffle", "title": "Shuffle (SOAR, docker)", "name": "shuffle-{n}",
     "ports": [3001, 3443, 5001], "check_ports": [3443]},
    {"id": "dfir-iris", "title": "DFIR-IRIS (incident case management, docker)", "name": "iris-{n}",
     "ports": [443], "check_ports": [443]},
    {"id": "velociraptor", "title": "Velociraptor server (forensics, threat hunting)", "name": "velo-{n}",
     "ports": [8000, 8001, 8889], "check_ports": [8000, 8889]},
    {"id": "greenbone", "title": "Greenbone Community (vulnerability scanning, docker)", "name": "gvm-{n}",
     "ports": [9392], "check_ports": []},
    {"id": "warpgate", "title": "Warpgate (privileged access gateway, session recording)", "name": "warpgate-{n}",
     "ports": [8888, 2222, 33306, 55432], "check_ports": [8888]},
    {"id": "sensor", "title": "Suricata + Zeek network sensor (with Wazuh agent)", "name": "sensor-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "opencanary", "title": "OpenCanary (honeypot, with Wazuh agent)", "name": "canary-{n}",
     "ports": [21, 23, 80, 3306], "check_ports": [21], "needs_agent": True},
    {"id": "monitoring", "title": "Prometheus + Grafana (monitoring of the SIEM itself)", "name": "mon-{n}",
     "ports": [9090, 3000], "check_ports": [3000]},
    {"id": "prowler", "title": "Prowler (daily CIS checks of cloud and Kubernetes configuration)",
     "name": "prowler-{n}", "ports": [], "check_ports": []},
    {"id": "k8s", "title": "Kubernetes: Falco, Kyverno, Trivy Operator, Velero, Wazuh agent DaemonSet (runs on a machine with kubectl)",
     "name": "k8s-{n}", "ports": [], "check_ports": []},
    # ---- Added by the standards review ----
    {"id": "glpi", "title": "GLPI (IT asset management)", "name": "glpi-{n}", "ports": [8090], "check_ports": [8090]},
    {"id": "glpi-agent", "title": "GLPI Agent (sends this machine's inventory to GLPI)", "name": "glpi-agent-{n}",
     "ports": [], "check_ports": []},
    {"id": "netbox", "title": "NetBox (IPAM, network source of truth)", "name": "netbox-{n}", "ports": [8085], "check_ports": [8085]},
    {"id": "ciso-assistant", "title": "CISO Assistant Community (GRC, ISO 27001/NIST compliance)", "name": "grc-{n}",
     "ports": [8443], "check_ports": [8443]},
    {"id": "dns-rpz", "title": "Unbound DNS + RPZ (blocks malicious domains, DNS logs)", "name": "dns-{n}",
     "ports": [53], "check_ports": [53]},
    {"id": "sysmon-linux", "title": "Sysmon for Linux (process, network and file events)", "name": "sysmon-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "malware-scan", "title": "ClamAV + YARA (scheduled malware scans)", "name": "av-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "mail-security", "title": "Rspamd + ClamAV + parsedmarc (email protection, DMARC)", "name": "mail-{n}",
     "ports": [11332, 11333, 11334], "check_ports": [11332]},
    {"id": "canarytokens", "title": "Self-hosted Canarytokens (link, file and DNS decoys)", "name": "canarytokens-{n}",
     "ports": [80, 53], "check_ports": [80]},
    {"id": "harbor", "title": "Harbor (internal image registry, Trivy scanning)", "name": "harbor-{n}",
     "ports": [8445, 8880], "check_ports": [8445]},
    {"id": "dependency-track", "title": "OWASP Dependency-Track + Syft (SBOM, library vulnerabilities)", "name": "dtrack-{n}",
     "ports": [8081, 8082], "check_ports": [8081]},
    {"id": "appsec-tools", "title": "Semgrep CE, OWASP ZAP, Nuclei (application security testing)", "name": "appsec-{n}",
     "ports": [], "check_ports": []},
    {"id": "defectdojo", "title": "DefectDojo (central vulnerability management)", "name": "dojo-{n}",
     "ports": [8080, 8446], "check_ports": [8080]},
    {"id": "vaultwarden", "title": "Vaultwarden (password vault for the operations team)", "name": "vault-{n}",
     "ports": [8447], "check_ports": [8447]},
    {"id": "purple-team", "title": "MITRE Caldera + ATT&CK Navigator + Atomic Red Team (exercises)", "name": "purple-{n}",
     "ports": [8890, 4200], "check_ports": [8890, 4200]},
    {"id": "gophish", "title": "GoPhish (phishing exercises; barely maintained project)", "name": "gophish-{n}",
     "ports": [3333, 8091], "check_ports": [8091]},
    {"id": "oxidized", "title": "Oxidized (network device configuration backup)", "name": "oxidized-{n}",
     "ports": [8899], "check_ports": [8899]},
    {"id": "object-store", "title": "SeaweedFS object storage (S3 API, Object Lock) for the log archive and snapshots", "name": "s3-{n}",
     "ports": [9333, 19333, 8380, 18380, 8388, 18388, 8333], "check_ports": [8333]},
    {"id": "cloud-logs", "title": "Cloud and SaaS log sources pulled by the Wazuh manager (AWS, Azure, GCP, Microsoft 365, GitHub); put it on wazuh-1",
     "name": "cloud-{n}", "ports": [], "check_ports": []},
    {"id": "wazuh-queue-consumer", "title": "Queue consumer for an existing Wazuh manager (brownfield): reads Kafka into a local spool",
     "name": "wqc-{n}", "ports": [9598], "check_ports": []},
    {"id": "wazuh-agent", "title": "Wazuh agent only (extra machine to monitor)", "name": "agent-{n}",
     "ports": [], "check_ports": []},
    {"id": "log-shipper", "title": "Ship this machine's logs through a forwarder (rsyslog TLS to Vector) instead of direct", "name": "shipper-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "velociraptor-client", "title": "Velociraptor client (added automatically when the cluster has Velociraptor)", "name": "velo-client-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "firewall", "title": "Optional nftables allow-list built from the cluster (chosen at install time)", "name": "fw-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "hardening-post", "title": "Post-install hardening: tighten file permissions, re-run Lynis", "name": "harden-post-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "selftest", "title": "Test role (only in test_mode)", "name": "selftest-{n}",
     "ports": [], "check_ports": [], "test_only": True},
]
ROLE_IDS = [r["id"] for r in ROLES]
# Roles that always run with Docker Compose; nodes with these roles use the "docker" hardening profile
DOCKER_ROLES = ["keycloak", "misp", "shuffle", "dfir-iris", "greenbone"]
# Every role that runs containers (Docker Compose stacks), whatever the deploy mode. A machine with one of them
# gets the Docker part of the hardening (DOCKER-USER rules per port class, daemon settings): ports that Docker
# publishes bypass UFW, so without it a module's web UI would be reachable from anywhere.
USES_DOCKER = set(DOCKER_ROLES) | {"appsec-tools", "canarytokens", "ciso-assistant", "defectdojo", "dependency-track",
                                   "glpi", "harbor", "netbox", "object-store", "oxidized", "purple-team", "vaultwarden"}
# Roles with both install methods (native by default, docker with --deploy-mode docker)
DUAL_MODE_ROLES = ["kafka"]
# Tool groups shown in the web UI and siemctl: (id, title). Every role belongs to one group.
GROUPS: list[tuple[str, str]] = [
    ("core", "Core SIEM"), ("pipeline", "Log pipeline and queue"), ("cloud", "Cloud log sources"),
    ("network", "Network sensors and DNS"), ("endpoint", "Endpoint and DFIR"), ("intel", "Threat intelligence"),
    ("soar", "SOAR and case management"), ("vuln", "Vulnerability, posture and AppSec"),
    ("identity", "Identity, access and secrets"), ("deception", "Deception"), ("exercise", "Exercises and purple team"),
    ("asset", "Asset, configuration and GRC"), ("kubernetes", "Kubernetes security"), ("ops", "Monitoring of the SIEM"),
    ("base", "Base and hardening"),
]
# Full tool names and one-line descriptions: id -> (group, label, what it does)
ROLE_INFO: dict[str, tuple[str, str, str]] = {
    "wazuh-indexer": ("core", "Wazuh Indexer (OpenSearch)", "Stores and searches every alert and event; the SIEM database."),
    "wazuh-server": ("core", "Wazuh Manager", "Decodes logs, applies detection rules, enrolls agents, raises alerts."),
    "wazuh-dashboard": ("core", "Wazuh Dashboard", "Web console for alerts, threat hunting, compliance and agents."),
    "wazuh-queue-consumer": ("core", "Queue consumer for an existing Wazuh", "Runs on your own Wazuh managers: reads the Kafka queue into a spool that Wazuh reads at a safe rate."),
    "wazuh-agent": ("core", "Wazuh Agent", "File integrity, configuration checks, inventory and response on a host."),
    "kafka": ("pipeline", "Apache Kafka", "Durable log queue in front of Wazuh: holds 7 days so no log is lost."),
    "log-pipeline": ("pipeline", "Vector forwarder", "Receives syslog/HTTP from log sources, buffers on disk and writes to the Kafka queue."),
    "log-shipper": ("pipeline", "rsyslog shipper", "Ships this machine's log files to the forwarders over TLS."),
    "object-store": ("pipeline", "SeaweedFS object storage", "Self-hosted S3 with Object Lock for the raw log archive and indexer snapshots."),
    "cloud-logs": ("cloud", "Wazuh cloud modules", "Pulls AWS, Azure, GCP, Microsoft 365, MS Graph and GitHub logs."),
    "sensor": ("network", "Suricata + Zeek", "Network IDS alerts and protocol logs from a mirrored port or TAP."),
    "dns-rpz": ("network", "Unbound DNS with RPZ", "Resolver that blocks malicious domains and logs every query."),
    "mail-security": ("network", "Rspamd + ClamAV + parsedmarc", "Spam and malware filtering for mail, DMARC reports."),
    "velociraptor": ("endpoint", "Velociraptor server", "Forensics and threat hunting across all endpoints."),
    "velociraptor-client": ("endpoint", "Velociraptor client", "Endpoint agent for Velociraptor (added automatically)."),
    "sysmon-linux": ("endpoint", "Sysmon for Linux", "Process, network and file events from Linux hosts."),
    "malware-scan": ("endpoint", "ClamAV + YARA", "Scheduled malware and YARA rule scans."),
    "misp": ("intel", "MISP", "Threat intelligence platform; feeds IOCs to Wazuh."),
    "shuffle": ("soar", "Shuffle", "SOAR: automated playbooks triggered by Wazuh alerts."),
    "dfir-iris": ("soar", "DFIR-IRIS", "Incident case management; receives high-severity alerts."),
    "greenbone": ("vuln", "Greenbone Community Edition (OpenVAS)", "Network vulnerability scanning."),
    "prowler": ("vuln", "Prowler", "Daily CIS checks of cloud and Kubernetes configuration."),
    "harbor": ("vuln", "Harbor", "Internal container registry with Trivy image scanning."),
    "dependency-track": ("vuln", "OWASP Dependency-Track + Syft", "SBOMs and vulnerable library tracking."),
    "appsec-tools": ("vuln", "Semgrep CE, OWASP ZAP, Nuclei", "Code, web and template-based security testing."),
    "defectdojo": ("vuln", "DefectDojo", "Central place to track and deduplicate findings."),
    "keycloak": ("identity", "Keycloak", "Single sign-on with MFA for the SOC tools."),
    "openbao": ("identity", "OpenBao", "Secrets management (open-source Vault fork); takes over the cluster secrets."),
    "warpgate": ("identity", "Warpgate", "Privileged access gateway with session recording for SSH and databases."),
    "vaultwarden": ("identity", "Vaultwarden", "Password vault for the operations team."),
    "opencanary": ("deception", "OpenCanary", "Honeypot services that alert on any connection."),
    "canarytokens": ("deception", "Canarytokens (self-hosted)", "Decoy links, files and DNS names that alert when used."),
    "purple-team": ("exercise", "MITRE Caldera + ATT&CK Navigator + Atomic Red Team", "Adversary emulation to test detections."),
    "gophish": ("exercise", "GoPhish", "Phishing awareness exercises (project barely maintained)."),
    "glpi": ("asset", "GLPI", "IT asset management."),
    "glpi-agent": ("asset", "GLPI Agent", "Sends this machine's inventory to GLPI."),
    "netbox": ("asset", "NetBox", "IP address management and network source of truth."),
    "ciso-assistant": ("asset", "CISO Assistant Community", "GRC: ISO 27001, NIST and local regulation tracking."),
    "oxidized": ("asset", "Oxidized", "Backs up network device configurations."),
    "k8s": ("kubernetes", "Kubernetes security stack", "Falco, Kyverno, Trivy Operator, Kubescape, Velero and Wazuh agents on an existing cluster."),
    "monitoring": ("ops", "Prometheus + Grafana", "Health, disk, queue backlog and silent-source alerts for the SIEM itself."),
    "common": ("base", "Base packages", "Time sync, node_exporter and base tools (every machine)."),
    "hardening": ("base", "CIS hardening", "CIS Level 1/2 baseline before installing (on by default)."),
    "firewall": ("base", "Host firewall (optional)", "nftables allow-list: cluster nodes, log sources and your admin network only."),
    "hardening-post": ("base", "Post-install hardening", "Tightens permissions and re-runs Lynis after installing."),
    "selftest": ("base", "Self test", "Test role for trying the install flow (test mode only)."),
}
for _r in ROLES:
    _g, _l, _d = ROLE_INFO.get(_r["id"], ("base", _r["title"], _r["title"]))
    _r.setdefault("group", _g); _r.setdefault("label", _l); _r.setdefault("desc", _d)
ROLE_BY_ID = {r["id"]: r for r in ROLES}
WAZUH_ROLES = ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"]

# Who may reach each port. One source of truth for UFW (hardening role), the optional nftables firewall and the
# exposure check. "local" ports listen on 127.0.0.1 only and are never opened. "cluster" ports are used only by
# the SIEM's own machines (option cluster_cidr, else trusted_cidr). "intake" ports receive logs, agents or decoy
# traffic from the log-source network (trusted_cidr). Every other port is "admin" (web UIs, admin APIs): option
# admin_cidr, else trusted_cidr.
LOCAL_PORTS = {9090, 9000, 8001}
CLUSTER_PORTS = {9200, 9300, 1516, 55000, 9092, 9093, 8200, 8201, 9333, 19333, 8380, 18380, 8388, 18388, 8333,
                 9598, 9100, 5001}
INTAKE_PORTS = {514, 1514, 1515, 1517, 6514, 5514, 8088}
# Roles whose own ports all face the log sources or the users they protect (decoys, DNS, client frontends)
ROLE_INTAKE: dict[str, Optional[set]] = {"opencanary": None, "canarytokens": None, "dns-rpz": None,
                                         "gophish": {8091}, "velociraptor": {8000}, "mail-security": None}
# Roles that cannot be added to a cluster restored from a handover package: they join a running cluster with its
# own certificates, quorum or replication, which needs the procedure of each project (see docs/user-guide.md).
EXPANSION_LOCKED = {"wazuh-indexer", "wazuh-server", "wazuh-dashboard", "kafka", "object-store", "openbao"}


def port_classes(roles: list[str], opts: dict) -> dict[str, list[int]]:
    """Ports a machine with these roles opens, by who may reach them."""
    cls: dict[str, set] = {"cluster": set(), "intake": set(), "admin": set()}
    for r in roles:
        for p in ROLE_BY_ID[r]["ports"]:
            if p in LOCAL_PORTS:
                continue
            if r == "wazuh-server" and p in wazuh_unused_ports(opts):
                continue
            ri = ROLE_INTAKE.get(r, set())
            if p in CLUSTER_PORTS:
                cls["cluster"].add(p)
            elif p in INTAKE_PORTS or ri is None or (ri and p in ri):
                cls["intake"].add(p)
            else:
                cls["admin"].add(p)
    cls["cluster"].add(9100)   # node_exporter on every machine, scraped by Prometheus
    return {k: sorted(v) for k, v in cls.items()}


def wazuh5(opts: dict) -> bool:
    """The cluster runs Wazuh 5 (option wazuh_major "5.0"), chosen before any Wazuh machine is installed."""
    return str(opts.get("wazuh_major") or "4.14").startswith("5")


# Ports of the wazuh-server role that a manager does not open with these options. Wazuh 4: 1517 (no such listener)
# and 514 unless logs reach the manager straight from forwarders. Wazuh 5: agents enroll and connect over HTTPS
# on 1517 only; the installer turns the 4.x channel (1514) and enrollment port (1515) off, and there is no syslog
# listener in Wazuh 5 at all.
def wazuh_unused_ports(opts: dict) -> set[int]:
    if wazuh5(opts):
        return {514, 1514, 1515}
    return {1517} | (set() if manager_syslog_needed(opts) else {514})


def wazuh_check_ports(opts: dict) -> list[int]:
    return [1517, 55000] if wazuh5(opts) else [1514, 1515, 55000]


def manager_syslog_needed(opts: dict) -> bool:
    """The manager listens on 514/tcp only when logs reach it straight from forwarders or devices: no queue, or
    log_path direct. On the queue path every line arrives through the local spool, so 514 stays closed."""
    roles = opts.get("_plan_roles", {})
    queue = bool(roles.get("kafka")) or bool(opts.get("_external_kafka"))
    if opts.get("log_path") == "direct":
        return True
    if not roles.get("log-pipeline"):
        return True     # Falcosidekick and devices then send straight to the manager
    return not queue

# Machines per role following the deployment plan (small/medium scale).
# Several roles can share a machine as long as their ports do not clash.
PRESETS: dict[str, dict[str, int]] = {
    "lab": {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1},
    "small": {
        "wazuh-indexer": 3, "wazuh-server": 1, "wazuh-dashboard": 1,
        # Every log goes through the queue: 3 small Kafka brokers (RF 3) and 2 forwarders, which can share
        # the Kafka machines because their ports do not clash
        "kafka": 3, "log-pipeline": 2, "object-store": 3,
        "keycloak": 1, "openbao": 1, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 1, "warpgate": 1, "sensor": 1,
        "opencanary": 3, "monitoring": 1, "k8s": 1, "prowler": 1,
    },
    "medium": {
        "wazuh-indexer": 5, "wazuh-server": 2, "wazuh-dashboard": 1,
        "kafka": 3, "log-pipeline": 2, "object-store": 3,
        "keycloak": 1, "openbao": 3, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 1, "warpgate": 1, "sensor": 2,
        "opencanary": 5, "monitoring": 1, "k8s": 1, "prowler": 1,
    },
    # Large: about 2,000 VMs, 300 GB/day or more. An installer estimate; measure against real logs.
    "large": {
        "wazuh-indexer": 9, "wazuh-server": 6, "wazuh-dashboard": 2,
        "kafka": 5, "log-pipeline": 4, "object-store": 3,
        "keycloak": 1, "openbao": 3, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 2, "warpgate": 2, "sensor": 4,
        "opencanary": 8, "monitoring": 1, "k8s": 3, "prowler": 1,
    },
}

DEFAULT_OPTIONS = {
    # Install the Wazuh agent on every machine (except the Wazuh manager) to monitor the SIEM itself
    "agent_on_all_nodes": True,
    # The bootstrap server tries TCP connections to each node's main ports when verifying
    "bootstrap_port_checks": True,
    # Log-source network: agents, syslog, HTTP logs and decoy traffic come from here (intake ports)
    "trusted_cidr": "10.0.0.0/8",
    # Network of the SIEM's own machines: cluster ports (indexer, Kafka, OpenBao, S3, metrics) only accept it.
    # Empty = trusted_cidr. Set it, so a log source cannot reach the indexer or Kafka directly.
    "cluster_cidr": "",
    # Admin network: web UIs and admin APIs; with it set, SSH is also limited to it, the cluster and the
    # sessions open during the install. Empty = trusted_cidr for the web UIs and SSH from anywhere.
    "admin_cidr": "",
    # Floating addresses (keepalived, unicast VRRP) for roles that have several machines but one address that
    # outside devices or people use. A free IPv4 address in the machines' own network; empty = none.
    #   intake_vip: log sources (syslog, HTTPS 8088, mTLS 6514) send here; it moves to a healthy forwarder
    #   dashboard_vip: analysts open https://<this address>/; it moves to a healthy dashboard
    "intake_vip": "",
    "dashboard_vip": "",
    # Versions found on the running cluster (filled by 'siemctl restore', or set by hand): new machines added
    # later match them, so a Wazuh agent is never newer than the managers. Example: {"wazuh": "4.14.12"}
    "live_versions": {},
    # Wazuh major version of a new cluster: "4.14" (default, the 4.x layout this installer has used since 0.1) or
    # "5.0" (new layout: no Filebeat, no syslog listener on the manager, agents enroll with a token over 1517).
    # Chosen before the first Wazuh machine registers; an installed cluster cannot switch (Wazuh 5 has no in-place
    # upgrade from 4.x: see "Wazuh 5" in docs/user-guide.md).
    "wazuh_major": "4.14",
    # Internal NTP servers; empty means the chrony defaults
    "ntp_servers": [],
    # Skip the Wazuh installer minimum hardware checks (labs only)
    "wazuh_ignore_checks": False,
    # Install the OpenSearch Anomaly Detection plugin in the Wazuh indexer (experimental)
    "opensearch_anomaly_detection": False,
    # Allow registering roles that are not in the plan
    "allow_unplanned": False,
    # Default hardening when the node does not choose: None = ask the operator; True/False = apply/skip on every node
    "hardening_default": None,
    # Default CIS level: 1 (Level 1) or 2 (Level 2, stricter)
    "hardening_level": 1,
    # Enable the selftest role (for testing, installs nothing real)
    "test_mode": False,
    # Path of syslog/HTTP logs collected by the Vector forwarders:
    #   "auto"   = through Kafka when the plan has Kafka (medium/large), otherwise forwarder -> manager
    #   "kafka"  = always through Kafka (the plan must have Kafka)
    #   "direct" = forwarder -> manager even if Kafka exists (Kafka then only serves other uses)
    # Agents, cloud APIs and SaaS APIs never go through Kafka: see "Choosing the log path" in the README.
    "log_path": "auto",
    # Vector disk buffer per sink, in GB (keeps logs while the managers or Kafka are unreachable)
    "vector_buffer_gb": 20, "forwarder_max_eps": 0, "manager_max_eps": 4500, "spool_rotate_mb": 1024, "avg_event_bytes": 300, "queue_lag_alert_events": 1000000, "archive_lock_days": 90, "snapshot_fs_path": "",
    # Days alerts stay in the indexer before the ISM policy deletes them (the archive keeps raw logs longer)
    "hot_retention_days": 90,
    # Days of daily indexer snapshots to keep (only when an S3 snapshot repository is configured)
    "snapshot_retention_days": 30,
    # Warn when a disk of an indexer node is fuller than this (percent)
    "disk_alert_percent": 75,
}

# Optional log sources, chosen at export or with install.sh --sources. "cloud-logs" sources are pulled by the
# Wazuh manager's built-in modules (no extra hop); "log-pipeline" sources are extra Vector inputs.
SOURCES: dict[str, dict] = {
    "aws-cloudtrail": {"role": "cloud-logs", "title": "AWS CloudTrail (S3 bucket)"},
    "aws-vpcflow": {"role": "cloud-logs", "title": "AWS VPC Flow Logs (S3 bucket)"},
    "aws-guardduty": {"role": "cloud-logs", "title": "AWS GuardDuty findings (S3 bucket)"},
    "aws-config": {"role": "cloud-logs", "title": "AWS Config (S3 bucket)"},
    "aws-waf": {"role": "cloud-logs", "title": "AWS WAF logs (S3 bucket)"},
    "aws-alb": {"role": "cloud-logs", "title": "AWS ALB/ELB access logs (S3 bucket)"},
    "aws-s3-access": {"role": "cloud-logs", "title": "AWS S3 server access logs"},
    "aws-cloudwatch": {"role": "cloud-logs", "title": "AWS CloudWatch Logs groups"},
    "aws-inspector": {"role": "cloud-logs", "title": "AWS Inspector findings"},
    "azure-log-analytics": {"role": "cloud-logs", "title": "Azure Log Analytics workspace (activity, Defender, Sentinel tables)"},
    "azure-graph": {"role": "cloud-logs", "title": "Microsoft Entra ID audit and sign-ins (Graph)"},
    "azure-storage": {"role": "cloud-logs", "title": "Azure Storage blobs (exported diagnostic logs)"},
    "gcp-pubsub": {"role": "cloud-logs", "title": "Google Cloud Logging through Pub/Sub (also Google Workspace shared to Cloud Logging)"},
    "gcp-bucket": {"role": "cloud-logs", "title": "Google Cloud Storage access logs (bucket)"},
    "office365": {"role": "cloud-logs", "title": "Microsoft 365 / Office 365 audit (Management Activity API)"},
    "ms-graph": {"role": "cloud-logs", "title": "Microsoft Defender XDR alerts, incidents, Entra ID Protection (Graph)"},
    "github": {"role": "cloud-logs", "title": "GitHub organisation audit log"},
    "syslog-plain": {"role": "log-pipeline", "title": "Plain syslog UDP/TCP 5514 on the forwarders (devices without TLS)"},
    "http": {"role": "log-pipeline", "title": "HTTPS endpoint on the forwarders for JSON/NDJSON logs (port 8088, basic auth)"},
    "kafka-external": {"role": "log-pipeline", "title": "Topics from an external Kafka cluster"},
}

# Specific secrets shared with other roles to wire integrations (besides the owning role)
SECRET_SHARED: dict[str, list[str]] = {
    "dfir-iris/api_key": ["wazuh-server"],
    "object-store/s3_access_key": ["wazuh-indexer", "log-pipeline"],
    "object-store/s3_secret_key": ["wazuh-indexer", "log-pipeline"],
    "misp/api_key": ["wazuh-server", "sensor"],
    "keycloak/grafana_client_secret": ["monitoring"],
    "shuffle/api_key": ["wazuh-server"],
    # Brownfield: credentials of existing components, only for the roles that connect to them
    "external/kafka/password": ["log-pipeline", "wazuh-server", "wazuh-queue-consumer"],
    "external/wazuh/enrollment_password": ["wazuh-agent"],
}

SECRET_GROUPS = {
    "common": "*",
    "wazuh": WAZUH_ROLES,
}

# Tool groups for predefined combined scripts (all-in-one for one subsystem)
EXPORT_GROUPS: dict[str, list[str]] = {
    "wazuh-all-in-one": ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"],
    "soar-ir": ["shuffle", "velociraptor"],
    "identity-access": ["keycloak", "openbao", "warpgate"],
    "network-sensor": ["sensor"],
    "threat-intel": ["misp"],
    "cloud-posture": ["prowler"],
    "cloud-logs": ["cloud-logs"],
    "kubernetes-security": ["k8s"],
    "monitoring": ["monitoring"],
    "asset-grc": ["glpi", "netbox"],
    "devsecops": ["dependency-track", "appsec-tools"],
    "vuln-management": ["defectdojo", "greenbone"],
    "email-security": ["mail-security"],
    "purple-team": ["purple-team"],
}

# Rollout phases from the deployment plan (used for grouping in the UI and README)
PHASES: dict[str, int] = {
    "common": 0, "hardening": 0, "glpi": 0, "glpi-agent": 0, "netbox": 0, "ciso-assistant": 0, "keycloak": 0,
    "object-store": 1, "wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "wazuh-agent": 1, "wazuh-queue-consumer": 1, "kafka": 1, "log-pipeline": 1,
    "log-shipper": 1, "cloud-logs": 1, "monitoring": 1, "dns-rpz": 1, "sysmon-linux": 1, "malware-scan": 1,
    "k8s": 2,
    "sensor": 3, "opencanary": 3, "mail-security": 3, "canarytokens": 3,
    "greenbone": 4, "prowler": 4, "openbao": 4, "warpgate": 4, "harbor": 4, "dependency-track": 4,
    "appsec-tools": 4, "defectdojo": 4, "vaultwarden": 4,
    "misp": 5, "shuffle": 5, "dfir-iris": 5, "velociraptor": 5, "velociraptor-client": 5,
    "purple-team": 6, "gophish": 6, "oxidized": 6, "firewall": 6, "hardening-post": 6, "selftest": 0,
}
ALWAYS_IN_BUNDLE = ["common", "hardening", "hardening-post", "firewall", "wazuh-agent"]

# ---------------------------------------------------------------------------------------------- setup wizard
# The setup wizard declares the cluster in a fixed order; each stage is checked and locked before the next one
# opens, and unlocking a stage unlocks every later stage. Presets only pre-fill the counts.
STAGES: list[dict] = [
    {"id": "core", "title": "Wazuh core", "roles": ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"],
     "about": "Indexer (storage and search), manager (detection) and dashboard. Everything else depends on it."},
    {"id": "queue", "title": "Log queue and archive", "roles": ["kafka", "log-pipeline", "object-store"],
     "about": "Kafka in front of Wazuh so bursts and outages never drop logs, the forwarders that fill it, "
              "and the object storage that keeps the raw archive and the indexer snapshots."},
    {"id": "ha", "title": "High availability", "roles": [],
     "about": "Every component that would stop the SIEM if one machine failed. Add machines in the earlier "
              "stages or accept each single point of failure."},
    {"id": "modules", "title": "Modules", "roles": [],
     "about": "Pick a package (Minimal, Full or Custom), then the count of each tool."},
]

# Roles installed on machines you already have (any number), not on machines of their own
HOST_ROLES = ["wazuh-agent", "sysmon-linux", "malware-scan", "glpi-agent", "cloud-logs", "wazuh-queue-consumer"]
# Roles that never appear in the package or module lists
HIDDEN_ROLES = {"common", "hardening", "hardening-post", "firewall", "log-shipper", "velociraptor-client", "selftest"}

# Minimal = the smallest set that is still a complete SIEM:
#   detect (Wazuh indexer + manager + dashboard, agents on every machine), never lose a log (Kafka queue and
#   forwarders), keep and restore (object storage: raw archive with Object Lock, indexer snapshots), and know
#   when the SIEM itself is sick (Prometheus + Grafana: backlog, silent sources, disk, node down).
#   CIS hardening runs on every machine in every package.
MINIMAL_ROLES = ["wazuh-indexer", "wazuh-server", "wazuh-dashboard", "kafka", "log-pipeline", "object-store",
                 "monitoring"]
MINIMAL_WHY = {
    "wazuh-indexer": "Stores the alerts and events; without it nothing can be searched.",
    "wazuh-server": "The detection engine: decoders, rules, agent enrollment.",
    "wazuh-dashboard": "The console analysts work in.",
    "kafka": "Holds every log for 7 days, so a burst or a manager outage never drops data.",
    "log-pipeline": "Receives syslog and HTTP logs and writes them to the queue.",
    "object-store": "Keeps the raw log archive (Object Lock) and the indexer snapshots for recovery.",
    "monitoring": "Alerts when the queue backs up, a log source goes silent, a disk fills or a node is down.",
}
PACKAGES: dict[str, dict] = {
    "minimal": {"title": "Minimal", "about": "The smallest complete SIEM: Wazuh, the log queue, archive and "
                                             "snapshots, and monitoring of the SIEM itself."},
    "full": {"title": "Full", "about": "Every tool in the catalogue. Tools that need something you provide "
                                       "(a mirrored port, a Kubernetes cluster, cloud accounts) are marked."},
    "custom": {"title": "Custom", "about": "Start from Minimal and pick tool by tool; required tools are added "
                                           "for you and missing integrations are pointed out."},
}

# role -> roles it cannot work without (added automatically in Custom)
REQUIRES: dict[str, list[str]] = {
    "wazuh-dashboard": ["wazuh-indexer"], "wazuh-server": ["wazuh-indexer"],
    "kafka": ["log-pipeline"], "log-pipeline": ["wazuh-server"],
    "glpi-agent": ["glpi"], "cloud-logs": ["wazuh-server"],
}
# role -> roles it works with; a warning names the missing ones (nothing is added)
INTEGRATES: dict[str, list[str]] = {
    "misp": ["wazuh-server", "sensor"], "shuffle": ["wazuh-server", "dfir-iris"], "dfir-iris": ["wazuh-server"],
    "defectdojo": ["greenbone", "dependency-track", "appsec-tools"], "dependency-track": ["defectdojo"],
    "greenbone": ["defectdojo"], "keycloak": ["monitoring"], "harbor": ["k8s"], "velociraptor": ["dfir-iris"],
    "sensor": ["misp"], "opencanary": ["wazuh-server"], "prowler": ["defectdojo"],
}
# What a role needs from you, shown next to it in Full and Custom
NEEDS_YOU: dict[str, str] = {
    "sensor": "a mirrored switch port or a network TAP",
    "k8s": "an existing Kubernetes cluster and a machine with kubectl",
    "cloud-logs": "cloud or SaaS accounts with read access to their logs",
    "mail-security": "your mail server set up to filter through Rspamd",
    "dns-rpz": "clients pointed at this resolver",
    "sysmon-linux": "accepting the Microsoft Sysmon EULA",
    "gophish": "a mail relay for the exercise mails",
}

# Machine size per role instance: (vCPU, RAM GB, disk GB). "tier" scales the core and queue roles.
RESOURCES: dict[str, tuple[int, int, int]] = {
    "wazuh-indexer": (4, 16, 500), "wazuh-server": (4, 8, 100), "wazuh-dashboard": (2, 4, 30),
    "kafka": (2, 8, 200), "log-pipeline": (2, 4, 80), "object-store": (2, 4, 1000),
    "monitoring": (2, 4, 100), "openbao": (1, 2, 20), "keycloak": (2, 4, 20), "misp": (4, 8, 100),
    "shuffle": (4, 8, 50), "dfir-iris": (2, 4, 50), "velociraptor": (2, 8, 200), "greenbone": (4, 8, 100),
    "warpgate": (1, 2, 50), "sensor": (4, 8, 200), "opencanary": (1, 1, 10), "prowler": (1, 2, 20),
    "k8s": (1, 1, 10), "glpi": (2, 4, 50), "netbox": (2, 4, 50), "ciso-assistant": (2, 4, 20),
    "dns-rpz": (1, 2, 20), "mail-security": (2, 4, 50), "canarytokens": (1, 1, 10), "harbor": (2, 4, 200),
    "dependency-track": (4, 8, 50), "appsec-tools": (2, 4, 20), "defectdojo": (2, 4, 50),
    "vaultwarden": (1, 1, 10), "purple-team": (2, 4, 20), "gophish": (1, 1, 10), "oxidized": (1, 1, 10),
}
TIER_SCALE: dict[str, dict[str, float]] = {
    "lab": {"wazuh-indexer": 0.5, "wazuh-server": 0.5, "kafka": 0.5, "log-pipeline": 0.5, "object-store": 0.25},
    "small": {},
    "medium": {"wazuh-indexer": 2, "wazuh-server": 2, "kafka": 2, "log-pipeline": 2, "object-store": 2},
    "large": {"wazuh-indexer": 4, "wazuh-server": 2, "kafka": 4, "log-pipeline": 2, "object-store": 4},
}
# Roles that get a machine of their own (heavy, or tied to a network interface or a service port)
# Roles whose extra machines run as independent copies (their own database): the installer does not cluster them
NOT_CLUSTERED = {"keycloak": "its own PostgreSQL", "monitoring": "its own Prometheus data", "misp": "its own database",
                 "shuffle": "its own workflows", "dfir-iris": "its own cases", "velociraptor": "its own clients",
                 "warpgate": "its own targets and users"}
# Roles with a floating address option: role -> option
VIP_OPTIONS = {"log-pipeline": "intake_vip", "wazuh-dashboard": "dashboard_vip"}
DEDICATED_ROLES = {"wazuh-indexer", "wazuh-server", "sensor", "mail-security", "dns-rpz", "opencanary", "k8s"}
# Roles that may share a machine with each other: the queue roles together, light tools together
COLOCATE_GROUPS = [{"kafka", "log-pipeline", "object-store"}]
SHARED_MACHINE = (8, 16)          # vCPU, RAM GB of a machine that hosts several light tools

# Brownfield: components you may already run. Their roles are then not installed; the fields describe how
# to reach them. Fields of type "secret" go to the encrypted vault, never to the plan or the report.
EXISTING: dict[str, dict] = {
    "wazuh": {"stage": "core", "title": "Wazuh (indexer, manager, dashboard)",
              "replaces": ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"],
              "fields": [
                  {"id": "manager_hosts", "label": "Manager addresses (agents enroll here)", "type": "list", "required": True,
                   "hint": "10.0.0.21,10.0.0.22"},
                  {"id": "api_url", "label": "Manager API URL", "type": "url", "required": True, "hint": "https://10.0.0.21:55000"},
                  {"id": "api_user", "label": "API user (read-only is enough)", "type": "text", "required": True},
                  {"id": "api_password", "label": "API password", "type": "secret", "required": True},
                  {"id": "indexer_url", "label": "Indexer URL", "type": "url", "required": True, "hint": "https://10.0.0.11:9200"},
                  {"id": "indexer_user", "label": "Indexer user", "type": "text", "required": False},
                  {"id": "indexer_password", "label": "Indexer password", "type": "secret", "required": False},
                  {"id": "enrollment_password", "label": "Agent enrollment password (if authd uses one)", "type": "secret", "required": False},
                  {"id": "ca_pem", "label": "Wazuh root CA (PEM), to verify the manager and indexer", "type": "pem", "required": False},
              ]},
    "kafka": {"stage": "queue", "title": "Kafka", "replaces": ["kafka"],
              "fields": [
                  {"id": "bootstrap_servers", "label": "Bootstrap servers", "type": "list", "required": True, "hint": "10.0.0.31:9093,10.0.0.32:9093"},
                  {"id": "username", "label": "SASL/SCRAM-SHA-512 user", "type": "text", "required": True},
                  {"id": "password", "label": "SASL password", "type": "secret", "required": True},
                  {"id": "ca_pem", "label": "Broker CA (PEM)", "type": "pem", "required": True},
                  {"id": "topic", "label": "Topic", "type": "text", "required": True, "default": "siem-logs"},
                  {"id": "group", "label": "Consumer group of the Wazuh managers", "type": "text", "required": True, "default": "siem-managers"},
              ]},
    "object-store": {"stage": "queue", "title": "S3-compatible object storage (MinIO, SeaweedFS, Ceph RGW, cloud S3)",
                     "replaces": ["object-store"],
                     "fields": [
                         {"id": "endpoint", "label": "Endpoint URL", "type": "url", "required": True, "hint": "https://s3.example.local:9000"},
                         {"id": "region", "label": "Region", "type": "text", "required": True, "default": "us-east-1"},
                         {"id": "archive_bucket", "label": "Archive bucket (Object Lock on)", "type": "text", "required": True, "default": "siem-archive"},
                         {"id": "snapshot_bucket", "label": "Snapshot bucket (versioned)", "type": "text", "required": True, "default": "siem-snapshots"},
                         {"id": "access_key", "label": "Access key", "type": "secret", "required": True},
                         {"id": "secret_key", "label": "Secret key", "type": "secret", "required": True},
                         {"id": "ca_pem", "label": "CA (PEM), if the endpoint uses a private CA", "type": "pem", "required": False},
                     ]},
    "monitoring": {"stage": "modules", "title": "Prometheus (and Grafana)", "replaces": ["monitoring"],
                   "fields": [
                       {"id": "prometheus_url", "label": "Prometheus URL", "type": "url", "required": True, "hint": "http://10.0.0.41:9090"},
                       {"id": "grafana_url", "label": "Grafana URL", "type": "url", "required": False},
                   ]},
    "misp": {"stage": "modules", "title": "MISP", "replaces": ["misp"],
             "fields": [
                 {"id": "url", "label": "MISP URL", "type": "url", "required": True},
                 {"id": "api_key", "label": "API key (a read-only sync user is enough)", "type": "secret", "required": True},
             ]},
    "dfir-iris": {"stage": "modules", "title": "DFIR-IRIS", "replaces": ["dfir-iris"],
                  "fields": [
                      {"id": "url", "label": "IRIS URL", "type": "url", "required": True},
                      {"id": "api_key", "label": "API key of an alert-creating user", "type": "secret", "required": True},
                  ]},
    "shuffle": {"stage": "modules", "title": "Shuffle", "replaces": ["shuffle"],
                "fields": [
                    {"id": "webhook_url", "label": "Webhook URL of the Wazuh workflow", "type": "url", "required": True},
                ]},
    "keycloak": {"stage": "modules", "title": "Keycloak", "replaces": ["keycloak"],
                 "fields": [
                     {"id": "issuer_url", "label": "Realm issuer URL", "type": "url", "required": True, "hint": "https://sso.example.local/realms/soc"},
                     {"id": "grafana_client_id", "label": "Client ID for Grafana", "type": "text", "required": False, "default": "grafana"},
                     {"id": "grafana_client_secret", "label": "Client secret for Grafana", "type": "secret", "required": False},
                 ]},
    "openbao": {"stage": "modules", "title": "OpenBao or HashiCorp Vault", "replaces": ["openbao"],
                "fields": [
                    {"id": "addr", "label": "Address", "type": "url", "required": True, "hint": "https://vault.example.local:8200"},
                    {"id": "token", "label": "Token allowed to write under the mount below", "type": "secret", "required": True},
                    {"id": "mount", "label": "KV v2 mount", "type": "text", "required": True, "default": "secret"},
                    {"id": "ca_pem", "label": "CA (PEM)", "type": "pem", "required": False},
                ]},
}
