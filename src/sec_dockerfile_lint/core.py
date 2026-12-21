"""Static Dockerfile security linting."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

SECRET_ARG = re.compile(
    r"(?i)(?:^|[_-])(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)(?:$|[_-])"
)
APT_CACHE = re.compile(r"apt-get\s+update(?![^\n]*rm\s+-rf\s+/var/lib/apt/lists)")
CHMOD_WORLD = re.compile(r"(?i)\bchmod\b[^\n;&|]*(?:\b0?777\b|\ba\+rwx\b)")


@dataclass(frozen=True, slots=True)
class Finding:
    line: int
    rule: str
    severity: str
    message: str

    def to_dict(self):
        return {
            "line": self.line,
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
        }


def _logical_lines(text):
    lines = text.splitlines()
    result = []
    buf = ""
    start = 1
    for index, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if not buf:
            start = index
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += stripped
        result.append((start, buf))
        buf = ""
    if buf:
        result.append((start, buf))
    return result


def _is_root_user(spec: str) -> bool:
    uid = spec.split(":", 1)[0].strip().lower()
    return uid in {"root", "0"}


def lint_dockerfile(text):
    findings = []
    lines = _logical_lines(text)
    stage_users: dict[str, str | None] = {}
    current_user: str | None = None
    current_alias: str | None = None
    any_user = False
    has_healthcheck = False
    stages = 0
    for lineno, line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        if upper.startswith("FROM "):
            stages += 1
            tokens = [t for t in stripped.split() if not t.startswith("--platform")]
            image = tokens[1] if len(tokens) > 1 else ""
            current_user = stage_users.get(image.lower())
            current_alias = None
            if len(tokens) >= 4 and tokens[2].upper() == "AS":
                current_alias = tokens[3].lower()
                stage_users[current_alias] = current_user
            if image.endswith(":latest") or (
                ":" not in image.split("/")[-1]
                and "@" not in image
                and image not in {"scratch"}
                and image.lower() not in stage_users
            ):
                findings.append(
                    Finding(lineno, "unpinned_base", "medium", f"base image is not pinned: {image}")
                )
            if (
                image.split(":")[0].split("/")[-1] in {"python", "node", "alpine"}
                and "@sha256:" not in image
            ):
                findings.append(
                    Finding(lineno, "prefer_digest_pin", "low", f"consider digest-pinning {image}")
                )
        elif upper.startswith("ARG "):
            rest = stripped[4:].strip()
            name = rest.split("=")[0].strip()
            if SECRET_ARG.search(name):
                findings.append(
                    Finding(
                        lineno,
                        "secret_build_arg",
                        "high",
                        f"secret-like build arg {name} can leak into image history",
                    )
                )
        elif upper.startswith("USER "):
            user_val = stripped[5:].strip()
            current_user = user_val
            any_user = True
            if current_alias:
                stage_users[current_alias] = user_val
        elif upper.startswith("HEALTHCHECK"):
            has_healthcheck = True
        if APT_CACHE.search(stripped):
            findings.append(
                Finding(
                    lineno,
                    "apt_cache_not_cleaned",
                    "low",
                    "clean /var/lib/apt/lists in the same RUN layer",
                )
            )
        if re.search(r"(?i)\b(curl|wget)\b.*\|\s*(sh|bash)", stripped):
            findings.append(
                Finding(
                    lineno, "pipe_to_shell", "high", "piping remote scripts to a shell is unsafe"
                )
            )
        if CHMOD_WORLD.search(stripped):
            findings.append(Finding(lineno, "world_writable", "medium", "avoid chmod 777"))
    if stages < 2:
        findings.append(Finding(1, "single_stage", "medium", "use a multi-stage build"))
    if not any_user and current_user is None:
        findings.append(
            Finding(
                max(1, len(text.splitlines())),
                "runs_as_root",
                "high",
                "no USER instruction; container runs as root",
            )
        )
    elif current_user is None or _is_root_user(current_user):
        findings.append(
            Finding(
                max(1, len(text.splitlines())), "runs_as_root", "high", "final stage runs as root"
            )
        )
    if not has_healthcheck:
        findings.append(
            Finding(
                max(1, len(text.splitlines())), "missing_healthcheck", "low", "add a HEALTHCHECK"
            )
        )
    findings.sort(key=lambda f: (f.line, f.rule))
    return findings


def lint_file(path):
    return lint_dockerfile(Path(path).read_text(encoding="utf-8"))
