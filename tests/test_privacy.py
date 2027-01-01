"""Tests for privacy scanning: identifiers, emails, and local paths."""

from __future__ import annotations

from pathlib import Path

import pytest

from gitwarden.config import parse_config
from gitwarden.privacy import (
    IdentifiersFileError,
    load_identifiers,
    scan_emails,
    scan_identifiers,
    scan_local_paths,
    scan_privacy,
)


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


def _fake_email(local: str = "alice", domain: str = "example.com") -> str:
    return local + "@" + domain


def _fake_local_path() -> str:
    return "C:/Users/" + "alice" + "/project/file.txt"


def test_load_identifiers_ignores_comments_and_blank_lines(isolated_home: Path) -> None:
    path = isolated_home / ".config" / "gitwarden" / "identifiers.txt"
    path.parent.mkdir(parents=True)
    path.write_text("# comment\n\n  Realname  \nSecondId\n", encoding="utf-8")
    config = parse_config({"paths": {"allow": ["README.md"]}}).privacy
    assert load_identifiers(config) == ["Realname", "SecondId"]


def test_load_identifiers_missing_file_raises(isolated_home: Path) -> None:
    config = parse_config({"paths": {"allow": ["README.md"]}}).privacy
    with pytest.raises(IdentifiersFileError, match="missing"):
        load_identifiers(config)


def test_load_identifiers_custom_path(isolated_home: Path) -> None:
    custom = isolated_home / "custom.txt"
    custom.write_text("TermOne\n", encoding="utf-8")
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {"identifiers_file": str(custom)},
        }
    ).privacy
    assert load_identifiers(config) == ["TermOne"]


def test_scan_identifiers_case_insensitive_and_masked() -> None:
    term = "SecretRealname"
    text = f"line one\nAuthor: {term.upper()}\n"
    findings = scan_identifiers(text, [term], path="README.md")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule == "privacy.identifier"
    assert finding.path == "README.md"
    assert finding.line == 2
    assert finding.blocking is True
    assert term not in finding.message
    assert term.upper() not in finding.message
    assert "identifiers_allowlist" in finding.message


def test_scan_identifiers_allowlist() -> None:
    term = "AllowedTerm"
    assert scan_identifiers(f"value {term}", [term], allowlist=[term.casefold()]) == []


def test_scan_identifiers_multiple_lines_deduplicated_per_line() -> None:
    term = "ProjectAlias"
    findings = scan_identifiers(f"{term} and {term}\n{term}\n", [term])
    assert [f.line for f in findings] == [1, 2]


def test_scan_emails_detects_and_masks() -> None:
    email = _fake_email()
    findings = scan_emails(f"contact: {email}\n", path="docs/contact.md")
    assert len(findings) == 1
    assert findings[0].rule == "privacy.email"
    assert findings[0].line == 1
    assert email not in findings[0].message
    assert "emails_allowlist" in findings[0].message


def test_scan_emails_allowlist_is_case_insensitive() -> None:
    email = _fake_email()
    assert scan_emails(f"contact: {email}", allowlist=[email.upper()]) == []


def test_scan_local_paths_placeholders_not_flagged() -> None:
    text = "\n".join(
        [
            "C:/Users/me/project/file.txt",
            "C:\\Users\\user\\project\\file.txt",
            "/home/username/project/file.txt",
            "/Users/yourname/project/file.txt",
        ]
    )
    findings = scan_local_paths(text, placeholder_users=("me", "user", "username", "yourname"))
    assert findings == []


def test_scan_local_paths_flags_real_windows_and_posix_paths() -> None:
    win_path = _fake_local_path()
    posix_path = "/" + "home/" + "alice" + "/repo"
    findings = scan_local_paths(f"{win_path}\n{posix_path}\n", placeholder_users=("me",))
    assert len(findings) == 2
    assert all(f.rule == "privacy.local-path" for f in findings)
    assert [f.line for f in findings] == [1, 2]
    assert all("alice" not in f.message for f in findings)
    assert "local_paths_allowlist" in findings[0].message


def test_scan_local_paths_windows_backslashes_and_macos_users() -> None:
    backslash_path = "D:\\Users\\" + "alice" + "\\work"
    macos_path = "/" + "Users/" + "alice" + "/work"
    findings = scan_local_paths(f"{backslash_path}\n{macos_path}\n", placeholder_users=("me",))
    assert len(findings) == 2


def test_scan_local_paths_allowlist_prefix() -> None:
    allowed_root = "D:/Users/" + "alice"
    text = allowed_root + "/project/file.txt"
    findings = scan_local_paths(text, placeholder_users=("me",), allowlist=[allowed_root])
    assert findings == []


def test_scan_privacy_respects_disabled_categories(isolated_home: Path) -> None:
    email = _fake_email()
    path = _fake_local_path()
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {
                "block_identifiers": False,
                "block_emails": False,
                "block_local_paths": True,
            },
        }
    ).privacy
    findings = scan_privacy(f"{email}\n{path}\n", config, identifiers=["Realname"])
    assert [f.rule for f in findings] == ["privacy.local-path"]


def test_scan_privacy_config_allowlist_applies() -> None:
    email = _fake_email()
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {"emails_allowlist": [email]},
        }
    ).privacy
    assert scan_privacy(f"contact {email}\n", config) == []


def test_scan_privacy_runs_identifiers_when_enabled() -> None:
    config = parse_config({"paths": {"allow": ["README.md"]}}).privacy
    findings = scan_privacy("by Realname\n", config, identifiers=["Realname"], path="a.txt")
    assert [f.rule for f in findings] == ["privacy.identifier"]
