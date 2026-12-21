# Contributing to Build Open SIEM

Thank you for helping. The most valuable contributions right now are **lab results on real VMs** for roles that
could not be tested in CI, fixes for upstream changes (versions, URLs, config keys), English localisation, and new
integrations with an end-to-end check.

## Ground rules

- Only open-source, actively maintained components. Note the licence in the README table.
- No secret may ever be written in clear text to the bootstrap database, events, reports or the repository.
- Every role must be idempotent: re-running `install.sh` skips finished steps and resumes failed ones.
- Every role needs a `role_health` that proves the service works, and, where it feeds another tool,
  an `hc_int` end-to-end check using a synthetic event.
- Keep changes reviewable: one role or one feature per pull request.

## Adding a role

1. Create `node/roles/<id>.sh` with `STEPS=(...)`, one `s_<step>` function per step and `role_health`.
2. Use the helpers in `node/lib/common.sh`: `need_secret`, `kv_put/kv_wait`, `peers`, `ensure_node_cert`,
   `agent_dropin` (declare log files for the SIEM), `svc_start`, `hc`, `hc_int`, `publish_fact`.
3. Register the role in `server/siem_bootstrap/config.py` (`ROLES`, ports, phase, optional preset counts).
4. Pin versions in `node/versions.env`.
5. Run the checks below and describe how you tested it in the pull request.

## Checks

```bash
for f in node/install.sh node/lib/*.sh node/roles/*.sh server/setup-bootstrap.sh; do bash -n "$f"; done
shellcheck -x -s bash -e SC1091,SC2153,SC2155,SC2016 -S warning node/install.sh node/lib/*.sh node/roles/*.sh
python -m pyflakes server/siemctl server/siem_bootstrap
bash tests/e2e-containers.sh   # three Ubuntu containers against a local bootstrap server
```

## Commit messages

Use the imperative mood ("Add Harbor role"), reference issues, and keep the first line under 72 characters.
