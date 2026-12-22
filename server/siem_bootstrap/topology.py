"""Topology map of the cluster: role groups as boxes laid out along the log path, edges for the data flows and
integrations, coloured by live health. The same layout feeds the web UI (JSON) and the report (SVG), so the map
needs no JavaScript library and no network access."""
from __future__ import annotations

from html import escape

from .config import EXISTING, ROLE_BY_ID

# Columns along the log path; modules go in rows below
COLUMNS = [
    ("sources", "Log sources", ["wazuh-agent", "log-shipper", "devices"]),
    ("intake", "Forwarders", ["log-pipeline"]),
    ("queue", "Queue", ["kafka"]),
    ("detect", "Detection", ["wazuh-server", "wazuh-queue-consumer"]),
    ("store", "Storage and search", ["wazuh-indexer"]),
    ("view", "Console and archive", ["wazuh-dashboard", "object-store"]),
]
FLOWS = [
    # (from, to, label, kind)
    ("devices", "log-pipeline", "syslog TLS 6514 / HTTP 8088", "log"),
    ("log-shipper", "log-pipeline", "rsyslog TLS 6514", "log"),
    ("log-pipeline", "kafka", "Kafka mTLS 9092", "log"),
    ("kafka", "wazuh-server", "consumer group, spool", "log"),
    ("kafka", "wazuh-queue-consumer", "consumer group, spool", "log"),
    ("wazuh-agent", "wazuh-server", "agent 1514/1515", "agent"),
    ("wazuh-server", "wazuh-indexer", "Filebeat 9200", "log"),
    ("wazuh-dashboard", "wazuh-indexer", "9200", "query"),
    ("log-pipeline", "object-store", "raw archive (S3)", "archive"),
    ("wazuh-indexer", "object-store", "snapshots (S3)", "archive"),
    ("misp", "wazuh-server", "IOC sync", "integration"),
    ("wazuh-server", "dfir-iris", "alerts", "integration"),
    ("wazuh-server", "shuffle", "alerts webhook", "integration"),
    ("sensor", "log-pipeline", "Suricata/Zeek logs", "log"),
    ("monitoring", "log-pipeline", "metrics 9598", "monitor"),
    ("monitoring", "wazuh-server", "metrics 9598", "monitor"),
    ("keycloak", "monitoring", "SSO", "integration"),
    ("velociraptor", "wazuh-agent", "clients 8000", "integration"),
    ("defectdojo", "greenbone", "findings", "integration"),
    ("defectdojo", "dependency-track", "findings", "integration"),
    ("k8s", "log-pipeline", "Falco syslog 5514", "log"),
    ("opencanary", "wazuh-server", "honeypot alerts", "log"),
]
STATUS_RANK = {"failed": 4, "unhealthy": 3, "installing": 2, "registered": 2, "installed": 1, "healthy": 0}
BOX_W, BOX_H, GAP_X, GAP_Y, TOP = 200, 96, 100, 34, 60


def _status(insts: list[dict]) -> str:
    if not insts:
        return "planned"
    worst = max(insts, key=lambda i: STATUS_RANK.get(i["status"], 2))["status"]
    return worst


def build(app) -> dict:
    st = app.state.compute_state()
    plan = app.state.plan
    ext = plan.get("external", {})
    by_role: dict[str, list[dict]] = {}
    for n in st["nodes"]:
        for r in n["roles"]:
            by_role.setdefault(r["role"], []).append({"name": r["name"], "host": n["hostname"], "ip": n["ip"],
                                                      "status": r["status"] if not (r["status"] == "healthy" and not r["ok"]) else "unhealthy"})
    provided = {role: comp for comp in ext for role in EXISTING[comp]["replaces"]}
    present = set(plan["roles"]) | set(by_role) | set(provided) | set(plan.get("open_roles", []))
    if "log-pipeline" in present:
        present.add("devices")
    boxes: list[dict] = []
    pos: dict[str, dict] = {}

    def box(role: str, x: int, y: int) -> dict:
        insts = by_role.get(role, [])
        if role == "devices":
            label, desc, status, kind = "Network devices and apps", "syslog / HTTP senders", "external", "virtual"
        elif role in provided:
            comp = provided[role]
            label, desc, status, kind = ROLE_BY_ID[role]["label"], f"existing: {EXISTING[comp]['title']}", "existing", "existing"
        else:
            label, desc, kind = ROLE_BY_ID[role]["label"], ROLE_BY_ID[role]["desc"], "role"
            status = _status(insts)
        planned = plan["roles"].get(role, 0)
        b = {"id": role, "label": label, "desc": desc, "x": x, "y": y, "w": BOX_W, "h": BOX_H, "kind": kind,
             "status": status, "planned": planned, "instances": insts, "group": ROLE_BY_ID.get(role, {}).get("group", "")}
        boxes.append(b)
        pos[role] = b
        return b

    x = 20
    max_y = TOP
    for _cid, _title, roles in COLUMNS:
        y = TOP
        col_roles = [r for r in roles if r in present]
        if not col_roles:
            continue
        for r in col_roles:
            box(r, x, y)
            y += BOX_H + GAP_Y
        max_y = max(max_y, y)
        x += BOX_W + GAP_X
    width = x
    # modules below, in rows
    used = {r for _c, _t, rs in COLUMNS for r in rs}
    mods = [r for r in ROLE_BY_ID if r in present and r not in used and r not in
            ("common", "hardening", "hardening-post", "velociraptor-client", "selftest", "glpi-agent",
             "sysmon-linux", "malware-scan", "cloud-logs")]
    per_row = max(1, (width - 20) // (BOX_W + GAP_X))
    y0 = max_y + 40
    for i, r in enumerate(mods):
        box(r, 20 + (i % per_row) * (BOX_W + GAP_X), y0 + (i // per_row) * (BOX_H + GAP_Y))
    height = (y0 + ((len(mods) + per_row - 1) // per_row) * (BOX_H + GAP_Y)) if mods else max_y
    host_side = [r for r in ("cloud-logs", "sysmon-linux", "malware-scan", "glpi-agent") if r in present]
    edges = [{"from": a, "to": b, "label": lbl, "kind": k} for a, b, lbl, k in FLOWS if a in pos and b in pos]
    if "kafka" not in present and "log-pipeline" in pos and "wazuh-server" in pos:
        edges.append({"from": "log-pipeline", "to": "wazuh-server", "label": "direct 514 (no queue)", "kind": "log"})
    return {"width": max(width, 600), "height": height + 20, "boxes": boxes, "edges": edges,
            "columns": [t for _c, t, rs in COLUMNS if any(r in present for r in rs)],
            "host_side": [ROLE_BY_ID[r]["label"] for r in host_side], "state": st["state"],
            "cluster_name": st["cluster_name"]}


COLORS = {"healthy": "#16a34a", "installed": "#0284c7", "installing": "#d97706", "registered": "#d97706",
          "unhealthy": "#dc2626", "failed": "#dc2626", "planned": "#64748b", "existing": "#7c3aed",
          "external": "#475569"}
EDGE_COLORS = {"log": "#2563eb", "agent": "#0891b2", "query": "#64748b", "archive": "#9333ea",
               "integration": "#ea580c", "monitor": "#16a34a"}


def svg(t: dict) -> str:
    """Self-contained SVG of the map (no script, no external font), for the report and the handover package."""
    W, H = t["width"], t["height"]
    pos = {b["id"]: b for b in t["boxes"]}
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
           'font-family="Helvetica, Arial, sans-serif" font-size="12">',
           '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
           'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="context-stroke"/></marker></defs>',
           f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
           f'<text x="20" y="28" font-size="16" font-weight="bold" fill="#0f172a">{escape(t["cluster_name"] or "SIEM")}: '
           f'cluster map ({escape(t["state"])})</text>']
    used: list[tuple[float, float]] = []
    labels: list[str] = []
    for e in t["edges"]:
        a, b = pos[e["from"]], pos[e["to"]]
        c = EDGE_COLORS.get(e["kind"], "#64748b")
        if b["x"] > a["x"] + a["w"]:
            x1, y1, x2, y2 = a["x"] + a["w"], a["y"] + a["h"] / 2, b["x"], b["y"] + b["h"] / 2
        elif a["x"] > b["x"] + b["w"]:
            x1, y1, x2, y2 = a["x"], a["y"] + a["h"] / 2, b["x"] + b["w"], b["y"] + b["h"] / 2
        elif b["y"] > a["y"]:
            x1, y1, x2, y2 = a["x"] + a["w"] / 2, a["y"] + a["h"], b["x"] + b["w"] / 2, b["y"]
        else:
            x1, y1, x2, y2 = a["x"] + a["w"] / 2, a["y"], b["x"] + b["w"] / 2, b["y"] + b["h"]
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        horiz = abs(x2 - x1) > abs(y2 - y1)
        d = (f"M{x1:.0f},{y1:.0f} C{mx:.0f},{y1:.0f} {mx:.0f},{y2:.0f} {x2:.0f},{y2:.0f}" if horiz else
             f"M{x1:.0f},{y1:.0f} C{x1:.0f},{my:.0f} {x2:.0f},{my:.0f} {x2:.0f},{y2:.0f}")
        dash = ' stroke-dasharray="5 4"' if e["kind"] in ("integration", "monitor", "query") else ""
        out.append(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="1.6"{dash} marker-end="url(#arr)"/>')
        while any(abs(lx - mx) < 70 and abs(ly - my) < 12 for lx, ly in used):   # keep labels apart
            my += 13
        used.append((mx, my))
        labels.append(f'<text x="{mx:.0f}" y="{my - 4:.0f}" text-anchor="middle" font-size="10" fill="{c}" '
                      f'stroke="#ffffff" stroke-width="3" paint-order="stroke">{escape(e["label"])}</text>')
    for b in t["boxes"]:
        c = COLORS.get(b["status"], "#64748b")
        out.append(f'<g><rect x="{b["x"]}" y="{b["y"]}" width="{b["w"]}" height="{b["h"]}" rx="10" fill="#f8fafc" '
                   f'stroke="{c}" stroke-width="2"/>')
        out.append(f'<rect x="{b["x"]}" y="{b["y"]}" width="6" height="{b["h"]}" rx="3" fill="{c}"/>')
        out.append(f'<text x="{b["x"] + 14}" y="{b["y"] + 20}" font-weight="bold" fill="#0f172a">{escape(b["label"][:28])}</text>')
        sub = (f"{len(b['instances'])}/{b['planned']} machines, {b['status']}" if b["kind"] == "role" and b["planned"]
               else b["status"] if b["kind"] != "role" else f"{len(b['instances'])} hosts")
        out.append(f'<text x="{b["x"] + 14}" y="{b["y"] + 37}" font-size="11" fill="{c}">{escape(sub)}</text>')
        for i, inst in enumerate(b["instances"][:3]):
            ic = COLORS.get(inst["status"], "#64748b")
            out.append(f'<circle cx="{b["x"] + 18}" cy="{b["y"] + 54 + i * 14}" r="4" fill="{ic}"/>'
                       f'<text x="{b["x"] + 27}" y="{b["y"] + 58 + i * 14}" font-size="10" fill="#334155">'
                       f'{escape(inst["name"])} {escape(inst["ip"])}</text>')
        if len(b["instances"]) > 3:
            out.append(f'<text x="{b["x"] + 27}" y="{b["y"] + 58 + 3 * 14}" font-size="10" fill="#64748b">'
                       f'+{len(b["instances"]) - 3} more</text>')
        elif b["kind"] != "role":
            out.append(f'<text x="{b["x"] + 14}" y="{b["y"] + 58}" font-size="10" fill="#475569">{escape(b["desc"][:34])}</text>')
        out.append("</g>")
    out += labels
    if t["host_side"]:
        out.append(f'<text x="20" y="{H - 6}" font-size="11" fill="#475569">On monitored hosts: '
                   f'{escape(", ".join(t["host_side"]))}</text>')
    out.append("</svg>")
    return "\n".join(out)
