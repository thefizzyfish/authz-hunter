"""Tests for policy loading and scope checking."""

import os
import pytest

from authz_hunter.policy import load_program, is_in_scope, is_url_in_scope

EXAMPLES_DIR = os.path.join(os.path.dirname(__file__), os.pardir, "examples")


def test_load_program_yaml():
    data = load_program(os.path.join(EXAMPLES_DIR, "program.yaml"))
    assert data["scope"]["allow"]
    assert "deny" in data["scope"]
    assert "rps" in data["limits"]


def test_load_program_missing_keys(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("program:\n  name: X\n")
    with pytest.raises(ValueError, match="Missing required policy keys"):
        load_program(str(bad))


# ── is_in_scope ─────────────────────────────────────────────────────────────


def test_wildcard_allows_subdomain():
    assert is_in_scope("a.example.com", ["*.example.com"], []) is True


def test_wildcard_rejects_bare_domain():
    assert is_in_scope("example.com", ["*.example.com"], []) is False


def test_wildcard_allows_deep_subdomain():
    assert is_in_scope("b.c.example.com", ["*.example.com"], []) is True


def test_deny_overrides_allow():
    assert is_in_scope("admin.example.com", ["*.example.com"], ["admin.example.com"]) is False


def test_exact_host_allow():
    assert is_in_scope("example.com", ["example.com"], []) is True


def test_empty_allow_returns_false():
    assert is_in_scope("anything.com", [], []) is False


def test_case_insensitive():
    assert is_in_scope("A.Example.COM", ["*.example.com"], []) is True


def test_trailing_dot_normalized():
    assert is_in_scope("a.example.com.", ["*.example.com"], []) is True


# ── is_url_in_scope ─────────────────────────────────────────────────────────


def test_url_in_scope():
    assert is_url_in_scope("https://api.example.com/v1/users", ["*.example.com"], []) is True


def test_url_denied():
    assert is_url_in_scope("https://admin.example.com/", ["*.example.com"], ["admin.example.com"]) is False


def test_url_not_in_scope():
    assert is_url_in_scope("https://evil.com/", ["*.example.com"], []) is False
