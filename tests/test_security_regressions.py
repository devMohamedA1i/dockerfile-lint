from sec_dockerfile_lint.core import lint_dockerfile


def test_catches_prefixed_secret_args_and_chmod_flags():
    df = """
FROM python:3.12-slim AS build
ARG GITHUB_TOKEN
RUN chmod -R 0777 /app
USER app
FROM python:3.12-slim
USER ROOT
HEALTHCHECK CMD true
"""
    rules = {f.rule for f in lint_dockerfile(df)}
    assert "secret_build_arg" in rules
    assert "world_writable" in rules
    assert "runs_as_root" in rules


def test_final_stage_without_user_flagged_as_root():
    df = """
FROM python:3.12-slim AS build
USER app
FROM python:3.12-slim
HEALTHCHECK CMD true
"""
    rules = {f.rule for f in lint_dockerfile(df)}
    assert "runs_as_root" in rules
