#!/usr/bin/env python3
"""Equivalent static checks for the Nextcloud B2 gateway templates (Issue #116).

Used where ``systemd-analyze verify`` cannot run (for example a non-Linux
delivery host).  Checks, without printing any environment value:

* unit template structure and required hard boundaries (dedicated user,
  loopback bind, single instance, resource ceilings, hardening, preflight);
* environment-file example hygiene (required keys, placeholder-only secrets,
  default-unproven bypass switch);
* preflight fail-closed cases via subprocesses (valid config passes; missing
  required config fails; missing recheck salt still passes; invalid TTL fails;
  unedited placeholders fail; failure output contains no values);
* relative Markdown links in the runbook and ops README resolve to files.

Exit code 0 = all checks pass; 1 = at least one failure.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

OPS = Path(__file__).resolve().parent
REPO = OPS.parents[1]
UNIT = OPS / "ajaimgr-nextcloud-gateway.service"
ENV_EXAMPLE = OPS / "nextcloud-gateway.env.example"
PREFLIGHT = OPS / "preflight.py"
DOC = REPO / "docs" / "operations" / "nextcloud-gateway.md"
README = OPS / "README.md"
RUNBOOK_PATH = "docs/operations/nextcloud-gateway.md"

ENV_LINE = re.compile(r"^([A-Z][A-Z0-9_]*)=(.*)$")
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")

REQUIRED_ENV = (
    "AJAIMGR_DB_URL",
    "AJAIMGR_ENV",
    "AJAIMGR_ENABLE_NEXTCLOUD_B2",
    "AJAIMGR_ENABLE_NEXTCLOUD_AWEB",
    "AJAIMGR_B2_ALLOWED_HOSTS",
    "AJAIMGR_NEXTCLOUD_UPSTREAM_URL",
    "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
    "AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID",
    "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI",
    "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET",
)
SHOWN_ENV = REQUIRED_ENV + (
    "AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS",
    "AJAIMGR_NEXTCLOUD_READ_RETRIES",
    "AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES",
    "AJAIMGR_NEXTCLOUD_RECHECK_SALT",
    "AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS",
    "AJAIMGR_NEXTCLOUD_B2_DATA_CLASSIFICATIONS",
    "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_CALLS",
    "AJAIMGR_NEXTCLOUD_B2_RATE_LIMIT_WINDOW_SECONDS",
    "AJAIMGR_NEXTCLOUD_B2_AUTH_FAILURE_THRESHOLD",
    "AJAIMGR_NEXTCLOUD_B2_AUTH_BACKOFF_SECONDS",
    "AJAIMGR_NEXTCLOUD_B2_AUTH_BAN_SECONDS",
    "AJAIMGR_NEXTCLOUD_B2_TRUSTED_PAGE_BASE_URL",
    "AJAIMGR_TRUSTED_PAGE_SESSION_TTL_SECONDS",
    "AJAIMGR_TRUSTED_PAGE_STATE_TTL_SECONDS",
    "AJAIMGR_TRUSTED_PAGE_TOKEN_TIMEOUT_SECONDS",
    "AJAIMGR_IDENTITY_HASH_SALT",
)
PLACEHOLDER_ONLY = (
    "AJAIMGR_NEXTCLOUD_RECHECK_SALT",
    "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET",
    "AJAIMGR_IDENTITY_HASH_SALT",
)


def parse_unit(text: str) -> tuple[dict[str, list[tuple[str, str]]], list[str]]:
    errors: list[str] = []
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    if "\r" in text:
        errors.append("unit: CRLF line endings present")
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if raw[:1].isspace():
            errors.append(f"unit: unexpected continuation at line {number}")
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            if not current:
                errors.append(f"unit: empty section at line {number}")
            sections.setdefault(current, [])
            continue
        if current is None:
            errors.append(f"unit: key outside section at line {number}")
            continue
        if "=" not in line:
            errors.append(f"unit: malformed directive at line {number}")
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key):
            errors.append(f"unit: invalid directive name at line {number}")
            continue
        sections[current].append((key, value.strip()))
    return sections, errors


def unit_values(
    sections: dict[str, list[tuple[str, str]]], section: str
) -> dict[str, str]:
    values: dict[str, str] = {}
    for key, value in sections.get(section, []):
        values.setdefault(key, value)
    return values


def check_unit(failures: list[str]) -> None:
    if not UNIT.is_file():
        failures.append("unit: missing file")
        return
    sections, errors = parse_unit(UNIT.read_text(encoding="utf-8"))
    failures.extend(errors)
    for section in ("Unit", "Service", "Install"):
        if section not in sections:
            failures.append(f"unit: missing [{section}]")

    unit = unit_values(sections, "Unit")
    service = unit_values(sections, "Service")
    install = unit_values(sections, "Install")

    if unit.get("Documentation") != f"file://<repo-root>/{RUNBOOK_PATH}":
        failures.append("unit: Documentation must point at the runbook placeholder path")
    elif not DOC.is_file():
        failures.append("unit: Documentation target does not exist in repo")

    checks = (
        ("Type", "simple"),
        ("User", "<gateway-user>"),
        ("Group", "<gateway-group>"),
        ("WorkingDirectory", "<repo-root>"),
        ("EnvironmentFile", "<nextcloud-gateway-env-file>"),
        ("RuntimeDirectory", "ajaimgr-nextcloud-gateway"),
        ("RuntimeDirectoryMode", "0700"),
        ("Restart", "on-failure"),
        ("UMask", "0077"),
        ("NoNewPrivileges", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateDevices", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectHostname", "yes"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("IPAddressAllow", "localhost"),
        ("IPAddressDeny", "any"),
        ("RestrictNamespaces", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("RemoveIPC", "yes"),
        ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""),
        ("SystemCallArchitectures", "native"),
        ("SystemCallFilter", "@system-service"),
    )
    for key, expected in checks:
        if service.get(key) != expected:
            failures.append(f"unit: Service {key} must be {expected!r}")

    for key in (
        "MemoryHigh",
        "MemoryMax",
        "TasksMax",
        "CPUQuota",
        "LimitNOFILE",
        "MemoryAccounting",
    ):
        if key not in service:
            failures.append(f"unit: Service missing resource limit {key}")
    if not re.fullmatch(r"\d+M", service.get("MemoryMax", "")):
        failures.append("unit: MemoryMax must be an explicit size")
    if not re.fullmatch(r"\d+%", service.get("CPUQuota", "")):
        failures.append("unit: CPUQuota must be an explicit percentage")
    if service.get("User") in {"", "root", "www-data", "nginx"}:
        failures.append("unit: User must be a dedicated non-root placeholder")

    families = service.get("RestrictAddressFamilies", "")
    for family in ("AF_UNIX", "AF_INET", "AF_INET6"):
        if family not in families.split():
            failures.append(f"unit: RestrictAddressFamilies missing {family}")

    exec_start = service.get("ExecStart", "")
    required_exec = (
        "/usr/bin/flock -n /run/ajaimgr-nextcloud-gateway/gateway.lock",
        "<gateway-venv>/bin/python -m uvicorn "
        "app.integrations.nextcloud_b2.factory:relay_asgi_app --factory",
        "--host 127.0.0.1",
        "--port <gateway-port>",
        "--workers 1",
        "--no-access-log",
        "--no-proxy-headers",
    )
    for fragment in required_exec:
        if fragment not in exec_start:
            failures.append(f"unit: ExecStart missing {fragment!r}")
    if "0.0.0.0" in exec_start or "--host ::" in exec_start:
        failures.append("unit: ExecStart must bind loopback only")

    exec_pre = service.get("ExecStartPre", "")
    if "<gateway-venv>/bin/python <repo-root>/ops/nextcloud/preflight.py" != exec_pre:
        failures.append("unit: ExecStartPre must run preflight.py with the service venv")
    if service.get("Environment") != "PYTHONDONTWRITEBYTECODE=1":
        failures.append("unit: Service must set PYTHONDONTWRITEBYTECODE=1")
    if install.get("WantedBy") != "multi-user.target":
        failures.append("unit: Install WantedBy must be multi-user.target")


def parse_env_example(text: str) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    errors: list[str] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ENV_LINE.match(line)
        if not match:
            errors.append(f"env example: malformed line {number}")
            continue
        key, value = match.groups()
        if key in values:
            errors.append(f"env example: duplicate key {key}")
        values[key] = value
    return values, errors


def check_env_example(failures: list[str]) -> dict[str, str]:
    if not ENV_EXAMPLE.is_file():
        failures.append("env example: missing file")
        return {}
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    if "\r" in text:
        failures.append("env example: CRLF line endings present")
    values, errors = parse_env_example(text)
    failures.extend(errors)
    for key in SHOWN_ENV:
        if key not in values:
            failures.append(f"env example: missing key {key}")
    for key in PLACEHOLDER_ONLY:
        value = values.get(key, "")
        if not re.fullmatch(r"<[^<>]+>", value):
            failures.append(f"env example: {key} must be a single placeholder")
    if values.get("AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN") != "false":
        failures.append("env example: bypass-proven switch must default to false")
    if "<nextcloud-host>" not in values.get("AJAIMGR_B2_ALLOWED_HOSTS", ""):
        failures.append("env example: allowed hosts must use the <nextcloud-host> placeholder")
    if "<upstream-internal-base-url>" not in values.get(
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL", ""
    ):
        failures.append("env example: upstream URL must use the internal-entry placeholder")
    if "<nextcloud-url>" not in values.get(
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL", ""
    ):
        failures.append("env example: resource metadata URL must use <nextcloud-url>")
    if "AJAIMGR_INTERNAL_TOKEN=" in values:
        failures.append("env example: must not include the B1 internal token")
    return values


def _preflight_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AJAIMGR_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_preflight(overrides: dict[str, str]) -> subprocess.CompletedProcess[str]:
    env = _preflight_env()
    env.update(overrides)
    return subprocess.run(
        [sys.executable, str(PREFLIGHT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def check_preflight(failures: list[str], example: dict[str, str]) -> None:
    if not PREFLIGHT.is_file():
        failures.append("preflight: missing file")
        return
    base = {
        "AJAIMGR_DB_URL": "postgresql+psycopg://gateway:example@127.0.0.1:5432/ajaimgr_test",
        "AJAIMGR_ENABLE_NEXTCLOUD_B2": "true",
        "AJAIMGR_B2_ALLOWED_HOSTS": "nextcloud.example",
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": "http://127.0.0.1:18080/apps/mcp/",
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL": (
            "https://nextcloud.example/apps/mcp/.well-known/oauth-protected-resource"
        ),
        "AJAIMGR_TRUSTED_PAGE_OAUTH_AUTHORIZE_URL": (
            "https://nextcloud.example/apps/mcp/oauth/authorize"
        ),
        "AJAIMGR_TRUSTED_PAGE_OAUTH_TOKEN_URL": (
            "https://nextcloud.example/apps/mcp/oauth/token"
        ),
        "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID": "example-public-client",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_REDIRECT_URI": (
            "https://agentmgr.example/admin/governance/oauth/callback"
        ),
        "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET": (
            "example-session-secret-0123456789abcdef"
        ),
    }

    valid = _run_preflight(base)
    if valid.returncode != 0:
        failures.append(
            f"preflight: valid sample configuration failed rc={valid.returncode}"
        )
    # Missing recheck salt => cache disabled, NOT a startup failure.
    if "AJAIMGR_NEXTCLOUD_RECHECK_SALT" in base:
        failures.append("preflight: test fixture must omit recheck salt")
    with_salt = _run_preflight(
        {**base, "AJAIMGR_NEXTCLOUD_RECHECK_SALT": "example-recheck-salt"}
    )
    if with_salt.returncode != 0:
        failures.append("preflight: optional recheck salt must not fail startup")

    for key in (
        "AJAIMGR_DB_URL",
        "AJAIMGR_B2_ALLOWED_HOSTS",
        "AJAIMGR_NEXTCLOUD_UPSTREAM_URL",
        "AJAIMGR_NEXTCLOUD_B2_RESOURCE_METADATA_URL",
        "AJAIMGR_TRUSTED_PAGE_OAUTH_CLIENT_ID",
        "AJAIMGR_TRUSTED_PAGE_SESSION_SECRET",
    ):
        env = dict(base)
        env.pop(key)
        result = _run_preflight(env)
        if result.returncode == 0:
            failures.append(f"preflight: missing {key} must fail closed")
        if "configuration_invalid:" not in result.stderr:
            failures.append(f"preflight: missing {key} must emit a stable code")
        if base[key] in result.stdout or base[key] in result.stderr:
            failures.append(f"preflight: failure for {key} leaked its value")

    invalid_ttl = _run_preflight(
        {**base, "AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS": "61"}
    )
    if invalid_ttl.returncode == 0:
        failures.append("preflight: TTL over 60 must fail closed")
    if (
        "AJAIMGR_NEXTCLOUD_RECHECK_CACHE_TTL_SECONDS" not in invalid_ttl.stderr
        or base["AJAIMGR_DB_URL"] in invalid_ttl.stdout
    ):
        failures.append("preflight: invalid TTL must report only the variable name")

    b2_off = _run_preflight({**base, "AJAIMGR_ENABLE_NEXTCLOUD_B2": "false"})
    if b2_off.returncode == 0 or "AJAIMGR_ENABLE_NEXTCLOUD_B2" not in b2_off.stderr:
        failures.append("preflight: disabled B2 switch must fail closed")

    # A-Web is a second switch: B2 alone needs no relay configuration (the
    # valid sample above), enabling it requires the relay redirect URI.
    aweb = {**base, "AJAIMGR_ENABLE_NEXTCLOUD_AWEB": "true"}
    if _run_preflight(aweb).returncode == 0:
        failures.append("preflight: A-Web without redirect URI must fail closed")
    aweb["AJAIMGR_NEXTCLOUD_AWEB_OAUTH_REDIRECT_URI"] = (
        "https://agentmgr.example/aweb/nextcloud/oauth/callback"
    )
    if _run_preflight(aweb).returncode != 0:
        failures.append("preflight: valid A-Web sample configuration failed")

    bad_hosts = _run_preflight(
        {**base, "AJAIMGR_B2_ALLOWED_HOSTS": "https://nextcloud.example/apps/mcp"}
    )
    if bad_hosts.returncode == 0 or "AJAIMGR_B2_ALLOWED_HOSTS" not in bad_hosts.stderr:
        failures.append("preflight: malformed allowed hosts must fail closed")

    bad_bypass = _run_preflight(
        {**base, "AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN": "maybe"}
    )
    if bad_bypass.returncode == 0:
        failures.append("preflight: invalid bypass switch must fail closed")

    userinfo = _run_preflight(
        {
            **base,
            "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": (
                "http://user:secret-sentinel@127.0.0.1:18080/apps/mcp/"
            ),
        }
    )
    if userinfo.returncode == 0:
        failures.append("preflight: upstream URL userinfo must fail closed")
    if "secret-sentinel" in userinfo.stdout or "secret-sentinel" in userinfo.stderr:
        failures.append("preflight: upstream URL userinfo value leaked")

    # Copying the example file unedited must fail (placeholders detected),
    # without echoing any placeholder value.
    if example:
        placeholder_env = {
            key: value
            for key, value in example.items()
            if key.startswith("AJAIMGR_")
        }
        unedited = _run_preflight(placeholder_env)
        if unedited.returncode == 0:
            failures.append("preflight: unedited env example must fail closed")
        if "placeholder_not_replaced" not in unedited.stderr:
            failures.append("preflight: unedited env example must report placeholder")
        if "<db-password>" in unedited.stdout or "<db-password>" in unedited.stderr:
            failures.append("preflight: placeholder value leaked in output")


def check_links(failures: list[str]) -> None:
    for path in (DOC, README):
        if not path.is_file():
            failures.append(f"links: missing file {path.name}")
            continue
        text = path.read_text(encoding="utf-8")
        for target in LINK.findall(text):
            cleaned = target.strip().split()[0].strip("<>")
            if cleaned.startswith(("http://", "https://", "mailto:", "#")):
                continue
            resolved = (path.parent / cleaned.split("#", 1)[0]).resolve()
            if not resolved.exists():
                failures.append(
                    f"links: {path.name} -> {cleaned.split('#', 1)[0]} does not exist"
                )


def check_runbook(failures: list[str]) -> None:
    if not DOC.is_file():
        failures.append("runbook: missing file")
        return
    text = DOC.read_text(encoding="utf-8")
    for placeholder in ("<nextcloud-url>", "<nextcloud-host>", "<agentmgr-host>"):
        if placeholder not in text:
            failures.append(f"runbook: missing placeholder {placeholder}")
    for topic in (
        "systemd-analyze verify",
        "governed_bypass_possible",
        "AJAIMGR_NEXTCLOUD_B2_GOVERNED_BYPASS_PROVEN",
        "带内",
        "回滚",
        "前置条件",
        "trusted_proxies",
        "X-Forwarded-For $remote_addr",
        "checkout",
        "内部非拦截",
    ):
        if topic not in text:
            failures.append(f"runbook: missing required topic {topic!r}")


def main() -> int:
    failures: list[str] = []
    check_unit(failures)
    example = check_env_example(failures)
    check_preflight(failures, example)
    check_links(failures)
    check_runbook(failures)
    if failures:
        print("verify_templates: FAILED")
        for item in failures:
            print(f"- {item}")
        return 1
    print("verify_templates: PASS")
    print("- unit: structure, dedicated user, loopback bind, resource caps, hardening, preflight")
    print("- env example: required keys present; secrets are placeholders; bypass defaults false")
    print("- preflight: valid passes; missing required/unedited example fail closed; missing salt passes")
    print("- links: runbook and ops README relative links resolve")
    print("- runbook: required placeholders and sections present")
    print("- systemd-analyze verify: not executed here (not available on this host)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
