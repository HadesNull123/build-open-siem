"""Setup wizard: the cluster is declared stage by stage (core -> queue -> HA -> modules), each stage checked and
locked before the next opens. The design is plain JSON with no secrets: credentials of existing components
(brownfield) live in the encrypted vault under external/<component>/<field>.
"""
from __future__ import annotations

import copy
import time
from typing import Optional

from .config import (COLOCATE_GROUPS, DEDICATED_ROLES, EXISTING, GROUPS, HIDDEN_ROLES, HOST_ROLES, INTEGRATES,
                     NOT_CLUSTERED,
                     MINIMAL_ROLES, MINIMAL_WHY, NEEDS_YOU, PACKAGES, PRESETS, REQUIRES, RESOURCES, ROLE_BY_ID,
                     ROLES, SHARED_MACHINE, STAGES, TIER_SCALE)

STAGE_IDS = [s["id"] for s in STAGES]
TIERS = ["lab", "small", "medium", "large"]
CORE_ROLES = STAGES[0]["roles"]
QUEUE_ROLES = STAGES[1]["roles"]


def module_roles() -> list[str]:
    """Roles that may appear in the modules stage (one machine each or more)."""
    skip = set(CORE_ROLES) | set(QUEUE_ROLES) | HIDDEN_ROLES | set(HOST_ROLES)
    return [r["id"] for r in ROLES if r["id"] not in skip and not r.get("test_only") and not r.get("auto")]


def selectable_host_roles() -> list[str]:
    return [r for r in HOST_ROLES if r not in ("wazuh-agent", "wazuh-queue-consumer")]


def default_count(tier: str, role: str) -> int:
    n = PRESETS.get(tier, PRESETS["small"]).get(role)
    if n is not None:
        return n
    return 1


def package_counts(tier: str, package: str, current: Optional[dict] = None) -> dict[str, int]:
    """Module counts for a package. Custom keeps the current choice (or starts from Minimal)."""
    mods = module_roles()
    if package == "full":
        return {r: max(1, default_count(tier, r)) for r in mods}
    if package == "custom" and current is not None:
        return {r: int(current.get(r, 0)) for r in mods}
    return {r: (default_count(tier, r) if r in MINIMAL_ROLES else 0) for r in mods}


def new_design(tier: str = "small", package: str = "minimal") -> dict:
    tier = tier if tier in TIERS else "small"
    package = package if package in PACKAGES else "minimal"
    counts = {r: default_count(tier, r) for r in CORE_ROLES + QUEUE_ROLES}
    if tier == "lab":
        counts.update({"kafka": 1, "log-pipeline": 1, "object-store": 0})
    counts.update(package_counts(tier, package))
    return {"version": 1, "tier": tier, "package": package, "counts": counts,
            "host_roles": selectable_host_roles() if package == "full" else [],
            "existing": {}, "existing_secrets": {}, "checks": {}, "accepted_spof": [],
            "locked": {s: False for s in STAGE_IDS}, "applied_at": None, "updated_at": time.time()}


def from_plan(plan: dict, tier: str = "small") -> dict:
    """Design matching an existing plan.json (non-interactive init): every stage locked and applied."""
    d = new_design(tier, "custom")
    roles = plan.get("roles", {})
    for r in list(d["counts"]):
        d["counts"][r] = int(roles.get(r, 0))
    d["package"] = plan.get("package", "custom")
    d["host_roles"] = [r for r in selectable_host_roles() if r in plan.get("open_roles", [])]
    d["accepted_spof"] = [s["id"] for s in spofs(d)]
    d["locked"] = {s: True for s in STAGE_IDS}
    d["applied_at"] = time.time()
    return d


# ------------------------------------------------------------------------------------------------ helpers
def external(d: dict, comp: str) -> bool:
    return comp in d.get("existing", {})


def replaced(d: dict) -> set[str]:
    out: set[str] = set()
    for comp in d.get("existing", {}):
        out.update(EXISTING[comp]["replaces"])
    return out


def count(d: dict, role: str) -> int:
    return 0 if role in replaced(d) else int(d["counts"].get(role, 0))


def has(d: dict, role: str) -> bool:
    """Role present in the cluster: installed by us or already run by the user."""
    return count(d, role) > 0 or role in replaced(d) or role in d.get("host_roles", [])


def stage_of(role: str) -> str:
    for s in STAGES:
        if role in s["roles"]:
            return s["id"]
    return "modules"


def resolve_requires(d: dict) -> list[str]:
    """Add every required role that is missing (Custom). Returns the roles added, with the reason."""
    added = []
    changed = True
    while changed:
        changed = False
        for role in list(d["counts"]) + list(d.get("host_roles", [])):
            if not has(d, role):
                continue
            for req in REQUIRES.get(role, []):
                if has(d, req):
                    continue
                if req in HOST_ROLES:
                    d.setdefault("host_roles", []).append(req)
                else:
                    d["counts"][req] = max(1, d["counts"].get(req, 0))
                added.append(f"{ROLE_BY_ID[req]['label']} (needed by {ROLE_BY_ID[role]['label']})")
                changed = True
    return added


def spofs(d: dict) -> list[dict]:
    """Components that stop the SIEM, or lose data, if one machine fails."""
    out = []

    def add(cid: str, label: str, n: int, need: int, why: str) -> None:
        if n < need:
            out.append({"id": cid, "label": label, "count": n, "need": need, "why": why})

    if not external(d, "wazuh"):
        add("wazuh-indexer", "Wazuh indexer", count(d, "wazuh-indexer"), 3,
            "With fewer than 3 indexers, losing one machine loses data or stops searches.")
        add("wazuh-server", "Wazuh manager", count(d, "wazuh-server"), 2,
            "With one manager, agents and the queue stop being processed while it is down (the queue keeps the logs).")
        add("wazuh-dashboard", "Wazuh dashboard", count(d, "wazuh-dashboard"), 2,
            "With one dashboard, analysts have no console while it is down (detection keeps running).")
    if not external(d, "kafka"):
        add("kafka", "Kafka", count(d, "kafka"), 3,
            "With fewer than 3 brokers the queue has no replica: losing the broker loses queued logs.")
    add("log-pipeline", "Forwarders", count(d, "log-pipeline"), 2,
        "With one forwarder, syslog sources have no second destination.")
    if not external(d, "object-store") and count(d, "object-store") == 0:
        out.append({"id": "object-store", "label": "Archive and snapshots", "count": 0, "need": 3,
                    "why": "No object storage: no raw log archive and no indexer snapshots, unless you set a "
                           "snapshot directory (NFS) or an existing S3 later."})
    if not external(d, "object-store") and count(d, "object-store") == 1:
        add("object-store", "Archive and snapshots", 1, 3,
            "One SeaweedFS machine keeps one copy of every file: losing its disk loses the archive and snapshots.")
    if count(d, "openbao") == 1:
        add("openbao", "OpenBao", 1, 3, "One OpenBao node: secrets are unavailable while it is down.")
    return out


# What a Wazuh 5 cluster does differently, shown when the core stage is checked
WAZUH5_NOTES = [
    "Wazuh 5.0: managers, indexers and dashboards need Ubuntu 24.04 or 26.04 (the Wazuh 5 installer supports no "
    "other system this installer uses); agents run on Ubuntu 20.04 to 26.04 and Debian 10 to 13",
    "Wazuh 5.0: each agent connects to one manager (Wazuh 5 agents have no list of managers to fail over to); the "
    "Kafka log path is not affected, any healthy manager reads the queue",
    "Wazuh 5.0: rules are Sigma rules kept in the indexer; the installer's own rules for Falco, OpenCanary and MISP "
    "IOCs are Wazuh 4 rules and are not installed (their events are still indexed)",
]


def vip_warnings(d: dict) -> list[str]:
    """Roles with several machines but one address used from outside: without a floating address, devices and
    people keep using the first machine and the others only take over if someone changes the address."""
    out = []
    vips = d.get("vips") or {}
    if count(d, "log-pipeline") >= 2 and not vips.get("intake_vip"):
        out.append(f"{count(d, 'log-pipeline')} forwarders, but syslog devices and HTTP senders point at one address: set "
                   "the floating address intake_vip (Networks and floating addresses, or siemctl design option intake_vip=10.x.x.x) so they fail over "
                   "(the log-shipper role on Linux already knows every forwarder)")
    if not external(d, "wazuh") and count(d, "wazuh-dashboard") >= 2 and not vips.get("dashboard_vip"):
        out.append(f"{count(d, 'wazuh-dashboard')} dashboards without a shared address: set dashboard_vip so analysts "
                   "reach a healthy one at the same URL (Networks and floating addresses, or siemctl design option dashboard_vip=10.x.x.x)")
    return out


# ------------------------------------------------------------------------------------------------ checks
def _existing_problems(d: dict, comp: str) -> list[str]:
    errs = []
    params = d["existing"].get(comp, {})
    secrets_set = set(d.get("existing_secrets", {}).get(comp, []))
    for f in EXISTING[comp]["fields"]:
        if not f.get("required"):
            continue
        present = f["id"] in secrets_set if f["type"] == "secret" else bool(params.get(f["id"]))
        if not present:
            errs.append(f"{EXISTING[comp]['title']}: {f['label']} is required")
    chk = d.get("checks", {}).get(comp)
    if not errs and not (chk and chk.get("ok")):
        errs.append(f"{EXISTING[comp]['title']}: run the connection check and fix it until it passes")
    return errs


def validate(d: dict, stage: str) -> tuple[list[str], list[str]]:
    errs: list[str] = []
    warns: list[str] = []
    idx = STAGE_IDS.index(stage)
    for prev in STAGE_IDS[:idx]:
        if not d["locked"].get(prev):
            errs.append(f"Lock the stage '{STAGES[STAGE_IDS.index(prev)]['title']}' first")
    if errs:
        return errs, warns
    c = lambda r: count(d, r)  # noqa: E731
    w5 = str(d.get("wazuh_major") or "4.14").startswith("5")
    if stage == "core":
        if w5:
            warns += WAZUH5_NOTES
        if external(d, "wazuh") and w5:
            errs.append("Existing Wazuh 5 managers are not supported yet: the queue consumer adds a log reader to a "
                        "Wazuh 4 manager. Install the Wazuh 5 cluster with the installer, or set wazuh_major to 4.14")
        if external(d, "wazuh"):
            errs += _existing_problems(d, "wazuh")
            warns.append("The queue consumer must be installed on each of your Wazuh managers (role "
                         "wazuh-queue-consumer); the integration settings list the steps.")
        else:
            if c("wazuh-indexer") < 1:
                errs.append("At least 1 Wazuh indexer is needed")
            elif c("wazuh-indexer") == 2:
                errs.append("2 indexers cannot keep a quorum when one fails: use 1 (lab) or 3 or more")
            elif c("wazuh-indexer") > 3 and c("wazuh-indexer") % 2 == 0:
                warns.append("An odd number of indexers keeps the cluster-manager vote clean")
            if c("wazuh-server") < 1:
                errs.append("At least 1 Wazuh manager is needed")
            if c("wazuh-dashboard") < 1:
                errs.append("At least 1 Wazuh dashboard is needed")
            if d["tier"] == "large" and c("wazuh-server") < 6:
                warns.append("The large tier is sized for 6 managers: about 300 GB/day averages 11,600 events/s, and peaks above that need headroom (about 4,500 events/s per 4-vCPU manager)")
    elif stage == "queue":
        if external(d, "kafka"):
            errs += _existing_problems(d, "kafka")
        elif c("kafka") == 0:
            errs.append("Every log goes through the Kafka queue: add brokers (3 or more) or describe your existing Kafka")
        elif c("kafka") == 2:
            errs.append("2 brokers cannot keep min.insync.replicas=2 when one fails: use 1 (lab) or 3 or more")
        elif c("kafka") == 1:
            warns.append("1 broker: the queue has no replica (lab only)")
        if c("log-pipeline") < 1:
            errs.append("At least 1 forwarder is needed to receive syslog and HTTP logs")
        if external(d, "object-store"):
            errs += _existing_problems(d, "object-store")
        elif c("object-store") == 2:
            errs.append("2 SeaweedFS machines cannot keep a master quorum when one fails: use 1 (one copy of every "
                        "file), or 3 or more")
        elif c("object-store") == 1:
            warns.append("1 SeaweedFS machine: one copy of every archived file and no failover (fine for a lab or a "
                         "small site; use 3 for a second copy)")
        elif c("object-store") == 0:
            warns.append("No object storage: no raw log archive and no snapshots (an NFS snapshot directory "
                         "can be set in the options, it is not protected against deletion)")
        if d["tier"] in ("lab", "small") and not external(d, "kafka"):
            warns.append("Kafka, the forwarders and SeaweedFS can share the same 3 machines at this size")
        if w5 and d.get("log_path") == "direct":
            errs.append("Wazuh 5 managers have no syslog listener: log_path 'direct' (forwarder to manager) cannot work. "
                        "Use log_path auto or kafka, so every log goes through the queue")
    elif stage == "ha":
        warns += vip_warnings(d)
        if count(d, "openbao") == 2:
            errs.append("2 OpenBao nodes cannot keep a Raft quorum when one fails: use 1 or 3")
        for role, why in NOT_CLUSTERED.items():
            if count(d, role) > 1:
                warns.append(f"{count(d, role)} {ROLE_BY_ID[role]['label']} machines run as independent copies, each "
                             f"with {why}: the installer does not cluster them")
        for s in spofs(d):
            if s["id"] not in d.get("accepted_spof", []):
                errs.append(f"{s['label']}: {s['count']} of {s['need']}. {s['why']} Go back to add machines or accept it "
                            f"(siemctl design accept-spof {s['id']}, or all).")
    elif stage == "modules":
        if d["package"] not in PACKAGES:
            errs.append("Pick a package: minimal, full or custom")
        for role, reqs in REQUIRES.items():
            if has(d, role):
                for r in reqs:
                    if not has(d, r):
                        errs.append(f"{ROLE_BY_ID[role]['label']} needs {ROLE_BY_ID[r]['label']}")
        for role, mates in INTEGRATES.items():
            if has(d, role):
                miss = [ROLE_BY_ID[m]["label"] for m in mates if not has(d, m)]
                if miss:
                    warns.append(f"{ROLE_BY_ID[role]['label']} integrates with {', '.join(miss)}, which is not in the plan")
        if c("openbao") == 2:
            errs.append("OpenBao (Raft) needs 1 or 3 nodes, not 2")
        for comp, meta in EXISTING.items():
            if meta["stage"] == "modules" and external(d, comp):
                errs += _existing_problems(d, comp)
        if w5:
            if has(d, "cloud-logs") or "cloud-logs" in d.get("host_roles", []):
                errs.append("Cloud log sources (cloud-logs) use modules that a Wazuh 5 manager no longer runs: remove "
                            "the role or set wazuh_major to 4.14")
            manual = [ROLE_BY_ID[r]["label"] for r in ("dfir-iris", "misp", "shuffle") if has(d, r)]
            if manual:
                warns.append(f"With Wazuh 5 the installer does not wire {', '.join(manual)} into Wazuh (Wazuh 5 replaced "
                             "integration scripts and CDB lists with alerting monitors and its content manager): the "
                             "report lists the manual steps")
        for role in module_roles():
            if c(role) and role in NEEDS_YOU:
                warns.append(f"{ROLE_BY_ID[role]['label']} needs {NEEDS_YOU[role]}")
    return errs, warns


def lock(d: dict, stage: str) -> tuple[bool, list[str], list[str]]:
    errs, warns = validate(d, stage)
    if errs:
        return False, errs, warns
    d["locked"][stage] = True
    d["updated_at"] = time.time()
    return True, [], warns


def unlock(d: dict, stage: str) -> None:
    for s in STAGE_IDS[STAGE_IDS.index(stage):]:
        d["locked"][s] = False
    d["applied_at"] = None
    d["updated_at"] = time.time()


def editable(d: dict, role_or_stage: str) -> bool:
    stage = role_or_stage if role_or_stage in STAGE_IDS else stage_of(role_or_stage)
    return not d["locked"].get(stage)


# --------------------------------------------------------------------------------------------- presentation
def catalogue() -> list[dict]:
    """Every tool grouped by category, with its name and one-line description."""
    out = []
    for gid, gtitle in GROUPS:
        tools = [{"id": r["id"], "label": r["label"], "desc": r["desc"], "stage": stage_of(r["id"]),
                  "host_role": r["id"] in HOST_ROLES, "needs_you": NEEDS_YOU.get(r["id"]),
                  "minimal": r["id"] in MINIMAL_ROLES, "why": MINIMAL_WHY.get(r["id"])}
                 for r in ROLES if r.get("group") == gid and r["id"] not in HIDDEN_ROLES and not r.get("test_only")]
        if tools:
            out.append({"id": gid, "title": gtitle, "tools": tools})
    return out


def tool_list(d: dict) -> list[dict]:
    """What this design installs (or integrates), grouped by category: the list shown before confirming."""
    rep = replaced(d)
    out = []
    for g in catalogue():
        tools = []
        for t in g["tools"]:
            rid = t["id"]
            if rid in rep:
                tools.append({**t, "count": 0, "mode": "existing"})
            elif rid in HOST_ROLES:
                on = rid == "wazuh-agent" or rid in d.get("host_roles", []) or \
                    (rid == "wazuh-queue-consumer" and external(d, "wazuh") and has(d, "kafka"))
                if on:
                    tools.append({**t, "count": None, "mode": "on-hosts"})
            elif count(d, rid):
                tools.append({**t, "count": count(d, rid), "mode": "install"})
        if tools:
            out.append({"id": g["id"], "title": g["title"], "tools": tools})
    out.append({"id": "base", "title": "Base and hardening (every machine)", "tools": [
        {"id": "common", "label": "Base packages", "desc": ROLE_BY_ID["common"]["desc"], "count": None, "mode": "on-hosts"},
        {"id": "hardening", "label": "CIS hardening", "desc": ROLE_BY_ID["hardening"]["desc"], "count": None, "mode": "on-hosts"},
    ]})
    return out


def _scaled(tier: str, role: str) -> tuple[float, float, float]:
    cpu, ram, disk = RESOURCES.get(role, (1, 1, 10))
    k = TIER_SCALE.get(tier, {}).get(role, 1)
    if role == "object-store":
        return cpu, ram, disk * k
    return max(1, round(cpu * min(k, 2))), max(1, round(ram * k)), round(disk * k)


def estimate(d: dict) -> dict:
    """Suggested machines: heavy roles alone, the queue roles together on small sizes, light tools packed onto
    shared machines without port clashes and without two copies of the same tool on one machine."""
    tier = d["tier"]
    machines: list[dict] = []

    def new(roles: list[str]) -> dict:
        m = {"name": f"vm-{len(machines) + 1}", "roles": [], "vcpu": 0, "ram_gb": 0, "disk_gb": 0, "ports": set()}
        machines.append(m)
        for r in roles:
            put(m, r)
        return m

    def put(m: dict, r: str) -> None:
        cpu, ram, disk = _scaled(tier, r)
        m["roles"].append(r)
        m["vcpu"] += cpu
        m["ram_gb"] += ram
        m["disk_gb"] += disk
        m["ports"].update(ROLE_BY_ID[r]["ports"])

    def fits(m: dict, r: str) -> bool:
        cpu, ram, _ = _scaled(tier, r)
        return (r not in m["roles"] and not (m["ports"] & set(ROLE_BY_ID[r]["ports"]))
                and m["vcpu"] + cpu <= SHARED_MACHINE[0] and m["ram_gb"] + ram <= SHARED_MACHINE[1]
                and not (set(m["roles"]) & DEDICATED_ROLES) and m.get("shared", True))

    order = [r["id"] for r in ROLES]
    wanted = {r: count(d, r) for r in order if count(d, r) and r not in HOST_ROLES}
    # queue roles share machines on lab/small, one instance of each per machine
    colocate = tier in ("lab", "small")
    for group in COLOCATE_GROUPS:
        members = [r for r in order if r in group and wanted.get(r)]
        if colocate and members:
            for i in range(max(wanted[r] for r in members)):
                m = new([r for r in members if i < wanted[r]])
                m["shared"] = False
            for r in members:
                wanted.pop(r)
    for r in order:
        n = wanted.get(r, 0)
        for _ in range(n):
            cpu, ram, _ = _scaled(tier, r)
            if r in DEDICATED_ROLES or cpu > SHARED_MACHINE[0] / 2 or ram > SHARED_MACHINE[1] / 2 or r in QUEUE_ROLES:
                new([r])["shared"] = False
                continue
            spot = next((m for m in machines if fits(m, r)), None)
            if spot:
                put(spot, r)
            else:
                new([r])
    out = []
    for m in machines:
        out.append({"name": m["name"], "roles": m["roles"], "labels": [ROLE_BY_ID[r]["label"] for r in m["roles"]],
                    "vcpu": int(m["vcpu"]), "ram_gb": int(m["ram_gb"]), "disk_gb": int(m["disk_gb"])})
    return {"machines": out, "count": len(out), "vcpu": sum(m["vcpu"] for m in out),
            "ram_gb": sum(m["ram_gb"] for m in out), "disk_gb": sum(m["disk_gb"] for m in out),
            "note": "An estimate for planning: measure with your real log volume. Agents, hardening and host-side "
                    "tools run on machines you already have."}


def to_plan(d: dict) -> dict:
    """roles/open_roles/external for plan.json (no secrets)."""
    roles = {r: count(d, r) for r in d["counts"] if count(d, r) > 0}
    open_roles = sorted(set(d.get("host_roles", [])) | {"wazuh-agent"})
    if external(d, "wazuh") and has(d, "kafka"):
        open_roles.append("wazuh-queue-consumer")
    ext = {comp: {k: v for k, v in params.items()} for comp, params in d.get("existing", {}).items()}
    return {"roles": roles, "open_roles": sorted(set(open_roles)), "external": ext, "package": d["package"],
            "tier": d["tier"]}


def public(d: dict) -> dict:
    """Design for the UI and siemctl, with validation results and derived views."""
    v = copy.deepcopy(d)
    v["stages"] = []
    for s in STAGES:
        errs, warns = validate(d, s["id"])
        v["stages"].append({**s, "locked": d["locked"].get(s["id"], False), "errors": errs, "warnings": warns,
                            "existing": [{"id": k, **{x: m[x] for x in ("title", "fields", "replaces")}}
                                         for k, m in EXISTING.items() if m["stage"] == s["id"]]})
    v["spofs"] = spofs(d)
    v["module_roles"] = module_roles()
    v["host_role_choices"] = selectable_host_roles()
    v["tools"] = tool_list(d)
    v["estimate"] = estimate(d)
    v["packages"] = PACKAGES
    v["tiers"] = TIERS
    v["minimal_why"] = MINIMAL_WHY
    v["ready_to_apply"] = all(d["locked"].values())
    return v
