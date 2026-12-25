#!/usr/bin/env python3
"""Small edits of Wazuh 5 XML configuration files, safe to run again.

  wazuh5-conf.py legacy-off FILE     manager: <remote><legacy><enabled>no</enabled> (closes 1514 and, with it, 1515)
  wazuh5-conf.py agent-batch FILE    agent: <agent><batch> 16M / 5s (the default 1 MB filled the agent buffer while
                                     the manager restarted and lines were lost; measured with the official images)
"""
import re
import sys


def legacy_off(s: str) -> str:
    m = re.search(r"<legacy>.*?</legacy>", s, re.S)
    if not m:
        return s          # no legacy block: the 4.x channel is off already
    block = m.group(0)
    if re.search(r"<enabled>.*?</enabled>", block, re.S):
        new = re.sub(r"<enabled>.*?</enabled>", "<enabled>no</enabled>", block, count=1, flags=re.S)
    else:
        new = block.replace("<legacy>", "<legacy>\n      <enabled>no</enabled>", 1)
    return s.replace(block, new, 1)


def agent_batch(s: str) -> str:
    if "</agent>" not in s:
        sys.exit("no <agent> block: not a Wazuh 5 agent configuration")
    s = re.sub(r"\s*<batch>.*?</batch>", "", s, count=1, flags=re.S)
    return s.replace("</agent>", "  <batch>\n      <size>16M</size>\n      <interval>5s</interval>\n    </batch>\n  </agent>", 1)


def main() -> int:
    op, path = sys.argv[1], sys.argv[2]
    s = open(path).read()
    fn = {"legacy-off": legacy_off, "agent-batch": agent_batch}.get(op)
    if not fn:
        sys.exit(__doc__)
    new = fn(s)
    if new != s:
        with open(path, "w") as f:
            f.write(new)
    return 0


if __name__ == "__main__":
    sys.exit(main())
