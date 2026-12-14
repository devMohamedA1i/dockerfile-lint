# sec-dockerfile-lint

Static Dockerfile auditor flagging root users, `:latest` tags, leaked secret args, missing healthchecks, apt caches, and pipe-to-shell installs.
Written in Python for application security and software supply-chain safety, it runs locally and its test suite is fully testable offline.

## Problem

Dockerfile mistakes bake into every image layer. This linter catches the security-relevant patterns statically before build.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Lint a Dockerfile:

```bash
sec-dockerfile-lint Dockerfile --fail-on-findings
```

3. Emit JSON:

```bash
sec-dockerfile-lint Dockerfile --format json > findings.json
```

## Architecture

Logical lines join continuations. Rules inspect FROM pinning/multi-stage shape, ARG names, final USER, HEALTHCHECK presence, apt cache cleanup, remote-script piping, and world-writable chmod.

## Usage

```python
from sec_dockerfile_lint import lint_file

for finding in lint_file("Dockerfile"):
    print(finding.rule, finding.message)
```

CLI flags: positional `path`, `--format {text,json}`, and `--fail-on-findings`.

## License

Apache-2.0. See [LICENSE](LICENSE).
