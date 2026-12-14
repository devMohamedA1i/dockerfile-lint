from sec_dockerfile_lint import lint_dockerfile
from sec_dockerfile_lint.cli import main


def rules(text):
    return {f.rule for f in lint_dockerfile(text)}


def test_bad_dockerfile():
    text = "FROM python\nARG API_KEY=abc\nRUN apt-get update && apt-get install -y curl\nCOPY . .\n"
    found = rules(text)
    assert "unpinned_base" in found
    assert "secret_build_arg" in found
    assert "runs_as_root" in found
    assert "missing_healthcheck" in found


def test_good_dockerfile():
    text = """FROM python:3.12-slim AS builder
WORKDIR /build
COPY . .
FROM python:3.12-slim AS runtime
USER app
HEALTHCHECK CMD python -c "import sys; sys.exit(0)"
"""
    found = rules(text)
    assert "runs_as_root" not in found
    assert "single_stage" not in found


def test_cli(tmp_path, capsys):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python\n")
    assert main([str(dockerfile), "--format", "json", "--fail-on-findings"]) == 1
    assert '"rule"' in capsys.readouterr().out
