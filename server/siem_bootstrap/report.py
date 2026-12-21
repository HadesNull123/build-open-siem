"""Final deployment report (Markdown + HTML). Built only from non-secret data: inventory, roles, ports,
public facts published by nodes, health checks, hardening results and integration flow results."""
from __future__ import annotations

import html
import json
import re
import time
from typing import Any

from .config import PHASES, ROLE_BY_ID

STATE_TEXT = {
    "COMPLETE": "Hoàn tất: mọi node và mọi luồng tích hợp đã đạt",
    "VERIFYING": "Đang xác minh", "INSTALLING": "Đang cài", "FAILED": "Có lỗi",
    "WAITING_NODES": "Đang chờ node", "WAITING": "Chưa có node",
}
INT_TEXT = {"verified": "đã kiểm chứng", "failed": "chưa thông", "pending": "đang chờ", "manual": "cần làm tay"}


def _t(ts: Any) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)) if ts else "-"


def _mid(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def mermaid(state: dict) -> str:
    """Sơ đồ ai nói chuyện với ai: node, luồng log, luồng tích hợp."""
    lines = ["flowchart LR"]
    for n in state["nodes"]:
        roles = ", ".join(r["name"] for r in n["roles"] if r["role"] not in ("common",))
        lines.append(f'  {_mid(n["hostname"])}["{n["hostname"]}<br/>{n["ip"]}<br/>{roles}"]')
    by_role: dict[str, list[str]] = {}
    for n in state["nodes"]:
        for r in n["roles"]:
            by_role.setdefault(r["role"], []).append(_mid(n["hostname"]))
    edges = set()
    for n in state["nodes"]:
        me = _mid(n["hostname"])
        ls = (n.get("opts") or {}).get("log_shipping") or {}
        roles = {r["role"]: r for r in n["roles"]}
        if "wazuh-agent" in roles:
            for m in by_role.get("wazuh-server", []):
                edges.add((me, m, "Wazuh agent 1514/tcp"))
        if "log-shipper" in roles and ls.get("via"):
            for x in state["nodes"]:
                if any(r["name"] == ls["via"] for r in x["roles"]):
                    edges.add((me, _mid(x["hostname"]), f"syslog TLS -> {ls['via']}"))
    for src, dst, label in (("log-pipeline", "wazuh-server", "syslog 514/tcp"),
                            ("wazuh-server", "wazuh-indexer", "Filebeat 9200"),
                            ("wazuh-dashboard", "wazuh-indexer", "9200"),
                            ("wazuh-server", "dfir-iris", "alerts API"),
                            ("misp", "wazuh-server", "IOC -> CDB list"),
                            ("k8s", "wazuh-server", "Falcosidekick syslog"),
                            ("keycloak", "monitoring", "OIDC SSO"),
                            ("velociraptor-client", "velociraptor", "8000/tcp"),
                            ("selftest", "kafka", "mTLS 9092"),
                            ("log-pipeline", "kafka", "consume siem-logs")):
        for a in by_role.get(src, []):
            for b in by_role.get(dst, []):
                if a != b:
                    edges.add((a, b, label))
    for a, b, label in sorted(edges):
        lines.append(f"  {a} -->|{label}| {b}")
    return "\n".join(lines)


def build_markdown(state: dict, inventory: dict, facts: dict, redact) -> str:
    out = []
    out.append(f"# Báo cáo triển khai cụm SIEM `{state.get('cluster_name')}`\n")
    out.append(f"- Trạng thái: **{state['state']}** ({STATE_TEXT.get(state['state'], '')})")
    out.append(f"- Hoàn tất lúc: {_t(state.get('completed_at'))}")
    out.append(f"- Lập báo cáo lúc: {_t(time.time())}")
    out.append(f"- Vân tay CA nội bộ (SHA-256): `{inventory.get('ca_sha256_fingerprint')}`")
    out.append("- Báo cáo này không chứa mật khẩu, khoá hay token.\n")

    out.append("## Sơ đồ kết nối và luồng log\n")
    out.append("```mermaid\n" + mermaid(state) + "\n```\n")

    out.append("## Vai trò theo kế hoạch\n")
    out.append("| Giai đoạn | Vai trò | Kế hoạch | Đã đăng ký | Đạt |")
    out.append("|---|---|---|---|---|")
    for s in sorted(state["summary"], key=lambda x: (PHASES.get(x["role"], 9), x["role"])):
        out.append(f"| {PHASES.get(s['role'], '-')} | {s['role']} | {s['planned'] or 'tự thêm'} | "
                   f"{s['total']} | {s['healthy']} |")
    out.append("")

    out.append("## Các node\n")
    for n in state["nodes"]:
        o = n.get("opts") or {}
        h = o.get("hardening") or {}
        ls = o.get("log_shipping") or {}
        out.append(f"### {n['hostname']} ({n['ip']})\n")
        out.append(f"- Hệ điều hành: {n.get('os') or '-'}")
        out.append(f"- Cách cài: {o.get('deploy_mode', '-')}")
        out.append(f"- Hardening: {'CIS Level ' + str(h.get('level')) if h.get('enabled') else 'không áp dụng'}")
        out.append(f"- Log về SIEM: {('qua ' + ls['via']) if ls.get('enabled') and ls.get('via') != 'direct' else ('thẳng về Wazuh' if ls.get('enabled') else 'không gửi')}")
        out.append(f"- Đăng ký: {_t(n['registered_at'])}; kết thúc: {_t(n.get('finalized_at'))}")
        ports = sorted({p for r in n["roles"] for p in ROLE_BY_ID[r["role"]]["ports"]})
        out.append(f"- Cổng mở: {', '.join(map(str, ports)) or 'không'}\n")
        out.append("| Node | Vai trò | Trạng thái | Kiểm tra sức khoẻ |")
        out.append("|---|---|---|---|")
        for r in n["roles"]:
            checks = "<br>".join(("✔ " if c["ok"] else "✘ ") + c["name"] for c in r["checks"]) or "-"
            out.append(f"| {r['name']} | {r['role']} | {r['status']} | {checks} |")
        if n["ports"]:
            out.append("\nMáy chủ chung thử kết nối: " + ", ".join(
                f"{p['port']} {'đạt' if p['ok'] else 'không được'}" for p in n["ports"]))
        host_facts = {k.split("/", 2)[2]: v for k, v in facts.items() if k.startswith(f"inventory/{n['hostname']}/")}
        if host_facts:
            out.append("\nThông tin truy cập và phiên bản:\n")
            for k, v in sorted(host_facts.items()):
                out.append(f"- **{k}**: {redact(v)}")
        out.append("")

    out.append("## Luồng tích hợp\n")
    if state.get("integrations"):
        out.append("| Luồng | Từ | Tới | Kết quả | Chi tiết |")
        out.append("|---|---|---|---|---|")
        for i in state["integrations"]:
            out.append(f"| {i['name']} | {i.get('source') or '-'} | {i.get('target') or '-'} | "
                       f"{INT_TEXT.get(i['status'], i['status'])} | {redact(i.get('detail') or '').replace('|', '/')} |")
    else:
        out.append("Không có luồng tích hợp nào được kiểm tra.")
    out.append("")

    hard = {k: v for k, v in facts.items() if k.startswith("hardening/")}
    if hard:
        out.append("## Điểm Lynis\n")
        out.append("| Máy | Trước | Sau |")
        out.append("|---|---|---|")
        hosts = sorted({k.split("/")[1] for k in hard})
        for h in hosts:
            out.append(f"| {h} | {hard.get(f'hardening/{h}/lynis_before', '-')} | {hard.get(f'hardening/{h}/lynis_after', '-')} |")
        out.append("\nChi tiết từng mục CIS (áp dụng hoặc bỏ qua kèm lý do) nằm trong "
                   "`/var/lib/siem-installer/hardening/controls.tsv` trên từng máy và trong nhật ký cài.")
    return "\n".join(out) + "\n"


def build_html(md: str, title: str) -> str:
    """HTML tự chứa: bảng và danh sách chuyển từ Markdown đơn giản; sơ đồ vẽ bằng Mermaid."""
    body, in_table, in_code, code = [], False, False, []
    for line in md.splitlines():
        if line.startswith("```"):
            if in_code:
                body.append('<pre class="mermaid">' + html.escape("\n".join(code)) + "</pre>")
                code, in_code = [], False
            else:
                in_code = True
            continue
        if in_code:
            code.append(line)
            continue
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if set("".join(cells)) <= set("-"):
                continue
            if not in_table:
                body.append("<table>")
                in_table = True
                body.append("<tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr>")
            else:
                body.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if line.startswith("### "):
            body.append(f"<h3>{_inline(line[4:])}</h3>")
        elif line.startswith("## "):
            body.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            body.append(f"<h1>{_inline(line[2:])}</h1>")
        elif line.startswith("- "):
            body.append(f"<li>{_inline(line[2:])}</li>")
        elif line.strip():
            body.append(f"<p>{_inline(line)}</p>")
    if in_table:
        body.append("</table>")
    return f"""<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#1f2328}}
table{{border-collapse:collapse;width:100%;margin:8px 0 16px}}th,td{{border:1px solid #d0d7de;padding:5px 8px;text-align:left;vertical-align:top}}
th{{background:#f6f8fa}}code{{background:#f6f8fa;padding:1px 4px;border-radius:4px}}h2{{border-bottom:1px solid #d0d7de;padding-bottom:4px;margin-top:28px}}
pre.mermaid{{background:#fff;border:1px solid #d0d7de;padding:8px}}</style>
<script type="module">import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";mermaid.initialize({{startOnLoad:true}});</script>
</head><body>{"".join(body)}</body></html>"""


def _inline(s: str) -> str:
    s = html.escape(s).replace("&lt;br&gt;", "<br>")
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"`(.+?)`", r"<code>\1</code>", s)
    return s


def generate(app) -> tuple[str, str]:
    st = app.state.compute_state()
    inv = app.state.build_inventory()
    db = app.state.db
    facts = {r["key"]: r["value"] for r in db.q(
        "SELECT key,value FROM kv WHERE key LIKE 'inventory/%' OR key LIKE 'hardening/%'")}
    md = build_markdown(st, inv, facts, db.redact)
    return md, build_html(md, f"SIEM {st.get('cluster_name')} report")


def to_json(state: dict) -> str:
    return json.dumps(state, indent=2, ensure_ascii=False, default=str)
