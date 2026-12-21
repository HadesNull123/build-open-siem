"""Danh mục vai trò, các mẫu kế hoạch (preset) và đường dẫn dữ liệu."""
from __future__ import annotations

import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("SIEM_BOOTSTRAP_DATA", "/var/lib/siem-bootstrap"))
# Thư mục chứa node/ (install.sh, lib, roles). Mặc định: ../node so với server/
NODE_DIR = Path(
    os.environ.get(
        "SIEM_NODE_DIR",
        str(Path(__file__).resolve().parent.parent.parent / "node"),
    )
)
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Thứ tự trong danh sách = thứ tự cài khi một máy nhận nhiều vai trò.
# ports: cổng mà vai trò mở trên máy (dùng để chặn đặt 2 vai trò trùng cổng)
# check_ports: cổng mà máy chủ chung thử kết nối TCP khi xác minh
# name: mẫu tên node trong cụm ({n} là số thứ tự trong vai trò)
ROLES: list[dict] = [
    {"id": "common", "title": "Nền chung mọi máy: đồng bộ giờ chrony, công cụ cơ bản (tự thêm)", "name": "base-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "hardening", "title": "Hardening hệ điều hành theo CIS trước khi cài (chọn khi cài)", "name": "harden-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "wazuh-indexer", "title": "Wazuh indexer (lưu và tìm kiếm log)", "name": "indexer-{n}",
     "ports": [9200, 9300], "check_ports": [9200]},
    {"id": "wazuh-server", "title": "Wazuh manager (giải mã, luật, nhận agent)", "name": "wazuh-{n}",
     "ports": [514, 1514, 1515, 1516, 55000], "check_ports": [1514, 1515, 55000]},
    {"id": "wazuh-dashboard", "title": "Wazuh dashboard (giao diện)", "name": "dashboard-{n}",
     "ports": [443], "check_ports": [443]},
    {"id": "kafka", "title": "Kafka (hàng đợi log, KRaft, TLS hai chiều)", "name": "kafka-{n}",
     "ports": [9092, 9093], "check_ports": [9092]},
    {"id": "log-pipeline", "title": "Vector (gom log syslog/Kafka, đẩy về Wazuh, archive S3)", "name": "vector-{n}",
     "ports": [6514, 8686], "check_ports": [6514]},
    {"id": "openbao", "title": "OpenBao (quản lý secret, Raft)", "name": "bao-{n}",
     "ports": [8200, 8201], "check_ports": [8200]},
    {"id": "keycloak", "title": "Keycloak (SSO, MFA)", "name": "keycloak-{n}",
     "ports": [8443, 9000], "check_ports": [8443]},
    {"id": "misp", "title": "MISP (threat intel, docker)", "name": "misp-{n}",
     "ports": [80, 443], "check_ports": [443]},
    {"id": "shuffle", "title": "Shuffle (SOAR, docker)", "name": "shuffle-{n}",
     "ports": [3001, 3443, 5001], "check_ports": [3443]},
    {"id": "dfir-iris", "title": "DFIR-IRIS (quản lý sự cố, docker)", "name": "iris-{n}",
     "ports": [443], "check_ports": [443]},
    {"id": "velociraptor", "title": "Velociraptor server (điều tra, săn mối đe doạ)", "name": "velo-{n}",
     "ports": [8000, 8001, 8889], "check_ports": [8000, 8889]},
    {"id": "greenbone", "title": "Greenbone Community (quét lỗ hổng, docker)", "name": "gvm-{n}",
     "ports": [9392], "check_ports": []},
    {"id": "warpgate", "title": "Warpgate (cổng truy cập đặc quyền, ghi phiên)", "name": "warpgate-{n}",
     "ports": [8888, 2222, 33306, 55432], "check_ports": [8888]},
    {"id": "sensor", "title": "Cảm biến mạng Suricata + Zeek (kèm Wazuh agent)", "name": "sensor-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "opencanary", "title": "OpenCanary (bẫy, kèm Wazuh agent)", "name": "canary-{n}",
     "ports": [21, 23, 80, 3306], "check_ports": [21], "needs_agent": True},
    {"id": "monitoring", "title": "Prometheus + Grafana (giám sát chính hệ thống SIEM)", "name": "mon-{n}",
     "ports": [9090, 3000], "check_ports": [9090, 3000]},
    {"id": "prowler", "title": "Prowler (kiểm tra cấu hình cloud và Kubernetes theo CIS, chạy hằng ngày)",
     "name": "prowler-{n}", "ports": [], "check_ports": []},
    {"id": "k8s", "title": "Kubernetes: Falco, Kyverno, Trivy Operator, Velero, Wazuh agent DaemonSet (chạy trên máy có kubectl)",
     "name": "k8s-{n}", "ports": [], "check_ports": []},
    # ---- Bổ sung theo rà soát chuẩn ----
    {"id": "glpi", "title": "GLPI (quản lý tài sản CNTT)", "name": "glpi-{n}", "ports": [8090], "check_ports": [8090]},
    {"id": "glpi-agent", "title": "GLPI Agent (gửi inventory máy này về GLPI)", "name": "glpi-agent-{n}",
     "ports": [], "check_ports": []},
    {"id": "netbox", "title": "NetBox (IPAM, sơ đồ mạng)", "name": "netbox-{n}", "ports": [8085], "check_ports": [8085]},
    {"id": "ciso-assistant", "title": "CISO Assistant Community (GRC, tuân thủ ISO 27001/NIST)", "name": "grc-{n}",
     "ports": [8443], "check_ports": [8443]},
    {"id": "dns-rpz", "title": "Unbound DNS + RPZ (chặn tên miền độc hại, log DNS)", "name": "dns-{n}",
     "ports": [53], "check_ports": [53]},
    {"id": "sysmon-linux", "title": "Sysmon for Linux (sự kiện tiến trình, mạng, file)", "name": "sysmon-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "malware-scan", "title": "ClamAV + YARA (quét mã độc theo lịch)", "name": "av-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "mail-security", "title": "Rspamd + ClamAV + parsedmarc (bảo vệ email, DMARC)", "name": "mail-{n}",
     "ports": [11332, 11333, 11334], "check_ports": [11332]},
    {"id": "canarytokens", "title": "Canarytokens tự host (bẫy link, file, DNS)", "name": "canarytokens-{n}",
     "ports": [80, 53], "check_ports": [80]},
    {"id": "harbor", "title": "Harbor (kho image nội bộ, quét Trivy)", "name": "harbor-{n}",
     "ports": [8445, 8880], "check_ports": [8445]},
    {"id": "dependency-track", "title": "OWASP Dependency-Track + Syft (SBOM, lỗ hổng thư viện)", "name": "dtrack-{n}",
     "ports": [8081, 8082], "check_ports": [8081]},
    {"id": "appsec-tools", "title": "Semgrep CE, OWASP ZAP, Nuclei (kiểm thử bảo mật ứng dụng)", "name": "appsec-{n}",
     "ports": [], "check_ports": []},
    {"id": "defectdojo", "title": "DefectDojo (quản lý lỗ hổng tập trung)", "name": "dojo-{n}",
     "ports": [8080, 8446], "check_ports": [8080]},
    {"id": "vaultwarden", "title": "Vaultwarden (kho mật khẩu cho đội vận hành)", "name": "vault-{n}",
     "ports": [8447], "check_ports": [8447]},
    {"id": "purple-team", "title": "MITRE Caldera + ATT&CK Navigator + Atomic Red Team (diễn tập)", "name": "purple-{n}",
     "ports": [8890, 4200], "check_ports": [8890, 4200]},
    {"id": "gophish", "title": "GoPhish (diễn tập lừa đảo; dự án ít được duy trì)", "name": "gophish-{n}",
     "ports": [3333, 8091], "check_ports": [8091]},
    {"id": "oxidized", "title": "Oxidized (sao lưu cấu hình thiết bị mạng)", "name": "oxidized-{n}",
     "ports": [8899], "check_ports": [8899]},
    {"id": "wazuh-agent", "title": "Chỉ cài Wazuh agent (máy cần giám sát thêm)", "name": "agent-{n}",
     "ports": [], "check_ports": []},
    {"id": "log-shipper", "title": "Gửi log máy này qua forwarder (rsyslog TLS tới Vector) thay vì đi thẳng", "name": "shipper-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "velociraptor-client", "title": "Velociraptor client (tự thêm khi cụm có Velociraptor)", "name": "velo-client-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "hardening-post", "title": "Hardening sau cài: siết quyền file, đo lại điểm Lynis", "name": "harden-post-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "selftest", "title": "Vai trò thử nghiệm (chỉ dùng khi test_mode)", "name": "selftest-{n}",
     "ports": [], "check_ports": [], "test_only": True},
]
ROLE_IDS = [r["id"] for r in ROLES]
# Vai trò luôn chạy bằng Docker Compose; node có các vai trò này dùng hồ sơ hardening "docker"
DOCKER_ROLES = ["keycloak", "misp", "shuffle", "dfir-iris", "greenbone"]
# Vai trò có cả hai cách cài (native mặc định, docker khi chọn --deploy-mode docker)
DUAL_MODE_ROLES = ["kafka"]
ROLE_BY_ID = {r["id"]: r for r in ROLES}
WAZUH_ROLES = ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"]

# Số máy cho mỗi vai trò theo tài liệu kế hoạch (quy mô nhỏ/vừa).
# Nhiều vai trò có thể đặt chung một máy, miễn không trùng cổng.
PRESETS: dict[str, dict[str, int]] = {
    "lab": {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1},
    "small": {
        "wazuh-indexer": 3, "wazuh-server": 1, "wazuh-dashboard": 1,
        "keycloak": 1, "openbao": 1, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 1, "warpgate": 1, "sensor": 1,
        "opencanary": 3, "monitoring": 1, "k8s": 1, "prowler": 1,
    },
    "medium": {
        "wazuh-indexer": 5, "wazuh-server": 2, "wazuh-dashboard": 1,
        "kafka": 3, "log-pipeline": 2,
        "keycloak": 1, "openbao": 3, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 1, "warpgate": 1, "sensor": 2,
        "opencanary": 5, "monitoring": 1, "k8s": 1, "prowler": 1,
    },
    # Quy mô lớn: khoảng 2.000 VM, 300 GB/ngày trở lên. Ước tính của bộ cài, cần đo lại theo log thật.
    "large": {
        "wazuh-indexer": 9, "wazuh-server": 4, "wazuh-dashboard": 2,
        "kafka": 5, "log-pipeline": 4,
        "keycloak": 2, "openbao": 3, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 2, "warpgate": 2, "sensor": 4,
        "opencanary": 8, "monitoring": 1, "k8s": 3, "prowler": 1,
    },
}

DEFAULT_OPTIONS = {
    # Cài Wazuh agent lên mọi máy (trừ máy Wazuh manager) để giám sát chính hệ thống SIEM
    "agent_on_all_nodes": True,
    # Máy chủ chung thử kết nối TCP tới các cổng chính của từng node khi xác minh
    "bootstrap_port_checks": True,
    # Dải IP được phép gửi syslog vào Wazuh manager (cổng 514/tcp)
    "trusted_cidr": "10.0.0.0/8",
    # NTP nội bộ; để trống thì dùng mặc định của chrony
    "ntp_servers": [],
    # Bỏ qua kiểm tra phần cứng tối thiểu của bộ cài Wazuh (chỉ nên dùng cho lab)
    "wazuh_ignore_checks": False,
    # Cài plugin OpenSearch Anomaly Detection vào Wazuh indexer (thử nghiệm)
    "opensearch_anomaly_detection": False,
    # Cho phép đăng ký vai trò không có trong kế hoạch
    "allow_unplanned": False,
    # Hardening mặc định khi node không chọn: None = hỏi người cài; True/False = áp dụng/không cho mọi node
    "hardening_default": None,
    # Mức CIS mặc định: 1 (Level 1) hoặc 2 (Level 2, chặt hơn)
    "hardening_level": 1,
    # Bật vai trò selftest (dùng cho kiểm thử, không cài gì thật)
    "test_mode": False,
}

# Secret cụ thể được chia cho vai trò khác để nối tích hợp (ngoài vai trò sở hữu)
SECRET_SHARED: dict[str, list[str]] = {
    "dfir-iris/api_key": ["wazuh-server"],
    "misp/api_key": ["wazuh-server", "sensor"],
    "keycloak/grafana_client_secret": ["monitoring"],
    "shuffle/api_key": ["wazuh-server"],
}

SECRET_GROUPS = {
    "common": "*",
    "wazuh": WAZUH_ROLES,
}

# Nhóm "hệ thống" để xuất script gộp sẵn (all-in-one cho một hệ thống nhỏ)
EXPORT_GROUPS: dict[str, list[str]] = {
    "wazuh-all-in-one": ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"],
    "soar-ir": ["shuffle", "velociraptor"],
    "identity-access": ["keycloak", "openbao", "warpgate"],
    "network-sensor": ["sensor"],
    "threat-intel": ["misp"],
    "cloud-posture": ["prowler"],
    "kubernetes-security": ["k8s"],
    "monitoring": ["monitoring"],
    "asset-grc": ["glpi", "netbox"],
    "devsecops": ["dependency-track", "appsec-tools"],
    "vuln-management": ["defectdojo", "greenbone"],
    "email-security": ["mail-security"],
    "purple-team": ["purple-team"],
}

# Giai đoạn triển khai theo tài liệu kế hoạch (dùng để nhóm trong giao diện và README)
PHASES: dict[str, int] = {
    "common": 0, "hardening": 0, "glpi": 0, "glpi-agent": 0, "netbox": 0, "ciso-assistant": 0, "keycloak": 0,
    "wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "wazuh-agent": 1, "kafka": 1, "log-pipeline": 1,
    "log-shipper": 1, "monitoring": 1, "dns-rpz": 1, "sysmon-linux": 1, "malware-scan": 1,
    "k8s": 2,
    "sensor": 3, "opencanary": 3, "mail-security": 3, "canarytokens": 3,
    "greenbone": 4, "prowler": 4, "openbao": 4, "warpgate": 4, "harbor": 4, "dependency-track": 4,
    "appsec-tools": 4, "defectdojo": 4, "vaultwarden": 4,
    "misp": 5, "shuffle": 5, "dfir-iris": 5, "velociraptor": 5, "velociraptor-client": 5,
    "purple-team": 6, "gophish": 6, "oxidized": 6, "hardening-post": 6, "selftest": 0,
}
ALWAYS_IN_BUNDLE = ["common", "hardening", "hardening-post", "wazuh-agent"]
