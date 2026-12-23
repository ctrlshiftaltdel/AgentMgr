# Nextcloud B2 gateway ops assets (Issue #116)

> [ADR-012](../../docs/architecture/ADR-012-independent-hub-entry.md) · Legacy B2 compatibility templates only. The original same-origin rollout remains paused. Do not deploy from this directory.

- `ajaimgr-nextcloud-gateway.service` — systemd **template** for the
  Nextcloud governed-resource gateway, deployed on the Nextcloud host itself.
  Replace every `<placeholder>`; do not install or start it from a code change.
- `nextcloud-gateway.env.example` — environment-file example with **no real
  secrets** (secret values are placeholders only). Missing required
  configuration fails startup closed.
- `preflight.py` — fail-closed `ExecStartPre` check: validates the application's
  own non-secret configuration loaders plus explicit DB DSN / Host allow-list;
  a missing `AJAIMGR_NEXTCLOUD_RECHECK_SALT` disables the cache and is **not**
  a startup failure.
- `verify_templates.py` — equivalent static check for environments without
  `systemd-analyze` (structural unit checks, env-example hygiene, preflight
  fail-closed cases, and Markdown relative-link checks).
- Full runbook: [`docs/operations/nextcloud-gateway.md`](../../docs/operations/nextcloud-gateway.md).

Run the static check with the pinned Python environment:

```bash
uv run --no-sync python ops/nextcloud/verify_templates.py
```

This directory contains templates and documentation only. Issue #116 performs
no deployment; host reverse-proxy interception and the actual deployment belong
to Issue #117, and baseline configuration belongs to Issue #118.
