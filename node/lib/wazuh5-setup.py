#!/usr/bin/env python3
"""Write the Wazuh 5 indexer setup-plugin files that Build Open SIEM changes.

Wazuh 5 creates its index templates and retention (ISM) policies from the configuration directory of its setup
plugin (/etc/wazuh-indexer/wazuh-indexer-setup), read when the cluster initialises. Its defaults suit one node and
keep events only until their 20 GB index rolls over plus one hour (findings 90 days). This sets, the same way on
every indexer:
  - events and findings: SHARDS primary shards (replicas keep auto_expand_replicas 0-1),
  - events and findings: a new backing index every day or every 20 GB per primary shard, deleted DAYS days after it
    rolled over (the retention of the Wazuh 4 daily indices, plan option hot_retention_days).

Usage: wazuh5-setup.py DIR DAYS SHARDS
"""
import json
import os
import re
import sys
import time

POLICIES = ("stream-events-policy", "stream-findings-policy")
BEGIN = "# siem-installer BEGIN (written by Build Open SIEM, replaced on every run)"
END = "# siem-installer END"


def edit_policy(path: str, days: int, now_ms: int) -> None:
    doc = json.load(open(path))
    pol = doc.get("policy", doc)
    for st in pol["states"]:
        for a in st.get("actions", []):
            if "rollover" in a:
                a["rollover"]["min_index_age"] = "1d"
        for t in st.get("transitions", []):
            if t.get("state_name") == "delete":
                t["conditions"] = {"min_rollover_age": f"{days}d"}
    pol["description"] = (f"siem-installer: a new backing index every day or every 20 GB per primary shard, deleted "
                          f"{days} days after it rolled over (plan option hot_retention_days)")
    # never in the future (the plugin refuses that), and newer than the default so a later look shows which runs
    pol["last_updated_time"] = now_ms
    tmp = path + ".new"
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=2)
    keep_owner(tmp, path)
    os.replace(tmp, path)


def keep_owner(tmp: str, path: str) -> None:
    """Give the new file the owner and mode of the one it replaces, so the indexer can still read it."""
    if os.path.exists(path):
        st = os.stat(path)
        os.chmod(tmp, st.st_mode & 0o7777)
        if os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)


def edit_setup(path: str, shards: int) -> None:
    s = open(path).read() if os.path.exists(path) else ""
    s = re.sub(r"\n?" + re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", "\n", s, flags=re.S)
    keys = [f"templates.streams.events.settings.index.number_of_shards: {shards}",
            f"templates.streams.findings.settings.index.number_of_shards: {shards}"]
    keys += [f"policies.{p}.custom: true" for p in POLICIES]
    # a key may be set only once in setup.yml: refuse if the operator already uncommented one of ours
    for k in keys:
        name = k.split(":")[0]
        if re.search(r"^\s*" + re.escape(name) + r"\s*:", s, re.M):
            sys.exit(f"{path} already sets {name}: remove that line, the installer sets it")
    s = s.rstrip("\n") + "\n\n" + BEGIN + "\n" + "\n".join(keys) + "\n" + END + "\n"
    tmp = path + ".new"
    with open(tmp, "w") as f:
        f.write(s)
    keep_owner(tmp, path)
    os.replace(tmp, path)


def main() -> int:
    d, days, shards = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    if days < 1 or shards < 1:
        sys.exit("DAYS and SHARDS must be 1 or more")
    now = int(time.time() * 1000) - 60000
    for p in POLICIES:
        f = os.path.join(d, p + ".json")
        if not os.path.exists(f):
            sys.exit(f"{f} is missing: not a Wazuh 5 indexer setup directory")
        edit_policy(f, days, now)
    edit_setup(os.path.join(d, "setup.yml"), shards)
    return 0


if __name__ == "__main__":
    sys.exit(main())
