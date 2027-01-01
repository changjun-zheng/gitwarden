"""Tests for `.gitwarden.toml` loading and validation."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from gitwarden.config import (
    CONFIG_FILENAME,
    DEFAULT_IDENTIFIERS_FILE,
    DEFAULT_PLACEHOLDER_USERS,
    ConfigError,
    load_config,
    load_repo_config,
    parse_config,
)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / CONFIG_FILENAME
    path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
    return path


def test_minimal_config_applies_safe_defaults(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md", "src/**/*.py"]
        """,
    )

    config = load_config(path)

    assert config.project.name == ""
    assert config.project.visibility == "public"
    assert config.paths.allow == ("README.md", "src/**/*.py")
    assert config.privacy.block_identifiers is True
    assert config.privacy.identifiers_file == DEFAULT_IDENTIFIERS_FILE
    assert config.privacy.block_emails is True
    assert config.privacy.block_local_paths is True
    assert config.privacy.allow_placeholder_users == DEFAULT_PLACEHOLDER_USERS
    assert config.secrets.builtin is True
    assert config.secrets.gitleaks == "auto"
    assert config.checks.pre_push == ()


def test_full_config_parses_every_field(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [project]
        name = "my-repo"
        visibility = "public"

        [paths]
        allow = ["README.md", "tests/**/*.py"]

        [privacy]
        block_identifiers = false
        identifiers_file = "~/custom/identifiers.txt"
        block_emails = false
        block_local_paths = false
        allow_placeholder_users = ["me", "demo"]

        [secrets]
        builtin = false
        gitleaks = "required"

        [checks]
        pre_push = ["ruff check .", "pytest -q"]

        [github]
        protect_default_branch = true
        """,
    )

    config = load_config(path)

    assert config.project.name == "my-repo"
    assert config.paths.allow == ("README.md", "tests/**/*.py")
    assert config.privacy.block_identifiers is False
    assert config.privacy.identifiers_file == "~/custom/identifiers.txt"
    assert config.privacy.block_emails is False
    assert config.privacy.block_local_paths is False
    assert config.privacy.allow_placeholder_users == ("me", "demo")
    assert config.secrets.builtin is False
    assert config.secrets.gitleaks == "required"
    assert config.checks.pre_push == ("ruff check .", "pytest -q")


def test_load_repo_config_reads_from_repo_root(tmp_path: Path) -> None:
    _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]
        """,
    )

    config = load_repo_config(tmp_path)

    assert config.paths.allow == ("README.md",)


@pytest.mark.parametrize("mode", ["auto", "required", "off"])
def test_all_gitleaks_modes_are_accepted(tmp_path: Path, mode: str) -> None:
    path = _write(
        tmp_path,
        f"""
        [paths]
        allow = ["README.md"]

        [secrets]
        gitleaks = "{mode}"
        """,
    )

    assert load_config(path).secrets.gitleaks == mode


def test_allow_placeholder_users_may_be_empty(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]

        [privacy]
        allow_placeholder_users = []
        """,
    )

    assert load_config(path).privacy.allow_placeholder_users == ()


def test_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")


def test_malformed_toml_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "[paths\nallow = [")

    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(path)


def test_invalid_utf8_raises_config_error(tmp_path: Path) -> None:
    path = tmp_path / CONFIG_FILENAME
    path.write_bytes(b"\xff\xfe[paths]\n")

    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(path)


def test_missing_allow_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [project]
        name = "my-repo"
        """,
    )

    with pytest.raises(ConfigError, match=r"\[paths\] allow is required"):
        load_config(path)


def test_empty_allow_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = []
        """,
    )

    with pytest.raises(ConfigError, match=r"paths\.allow must not be empty"):
        load_config(path)


@pytest.mark.parametrize(
    "snippet",
    [
        'allow = "README.md"',
        'allow = [""]',
        "allow = [1]",
        'allow = ["README.md", "   "]',
    ],
)
def test_allow_must_be_array_of_non_empty_strings(tmp_path: Path, snippet: str) -> None:
    path = _write(
        tmp_path,
        f"""
        [paths]
        {snippet}
        """,
    )

    with pytest.raises(ConfigError, match=r"paths\.allow"):
        load_config(path)


def test_unknown_top_level_key_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]

        [tool]
        something = true
        """,
    )

    with pytest.raises(ConfigError, match=r"unknown top-level key\(s\): tool"):
        load_config(path)


def test_unknown_nested_key_raises_config_error(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]

        [privacy]
        block_emial = true
        """,
    )

    with pytest.raises(ConfigError, match=r"unknown key\(s\) in \[privacy\]: block_emial"):
        load_config(path)


def test_non_table_section_raises_config_error(tmp_path: Path) -> None:
    path = _write(tmp_path, 'paths = "oops"')

    with pytest.raises(ConfigError, match=r"\[paths\] must be a table"):
        load_config(path)


@pytest.mark.parametrize(
    "snippet",
    [
        'block_identifiers = "yes"',
        "block_emails = 1",
        "block_local_paths = []",
    ],
)
def test_boolean_options_reject_non_booleans(tmp_path: Path, snippet: str) -> None:
    path = _write(
        tmp_path,
        f"""
        [paths]
        allow = ["README.md"]

        [privacy]
        {snippet}
        """,
    )

    with pytest.raises(ConfigError, match="must be a boolean"):
        load_config(path)


def test_gitleaks_rejects_unknown_mode(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]

        [secrets]
        gitleaks = "always"
        """,
    )

    with pytest.raises(ConfigError, match="secrets.gitleaks must be one of"):
        load_config(path)


def test_visibility_must_be_public(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [project]
        visibility = "private"

        [paths]
        allow = ["README.md"]
        """,
    )

    with pytest.raises(ConfigError, match="project.visibility must be 'public'"):
        load_config(path)


def test_project_name_must_be_non_empty_when_present(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [project]
        name = "  "

        [paths]
        allow = ["README.md"]
        """,
    )

    with pytest.raises(ConfigError, match="project.name must not be empty"):
        load_config(path)


def test_identifiers_file_must_be_non_empty(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]

        [privacy]
        identifiers_file = ""
        """,
    )

    with pytest.raises(ConfigError, match="privacy.identifiers_file"):
        load_config(path)


def test_pre_push_must_be_array_of_strings(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        [paths]
        allow = ["README.md"]

        [checks]
        pre_push = "pytest -q"
        """,
    )

    with pytest.raises(ConfigError, match="checks.pre_push must be an array of strings"):
        load_config(path)


def test_github_must_be_a_table_when_present(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
        github = true

        [paths]
        allow = ["README.md"]
        """,
    )

    with pytest.raises(ConfigError, match=r"\[github\] must be a table"):
        load_config(path)


def test_allowlist_fields_default_to_empty() -> None:
    config = parse_config({"paths": {"allow": ["README.md"]}})
    assert config.privacy.identifiers_allowlist == ()
    assert config.privacy.emails_allowlist == ()
    assert config.privacy.local_paths_allowlist == ()
    assert config.secrets.allowlist == ()


def test_allowlist_fields_are_parsed() -> None:
    email = "maintainer" + "@" + "example.org"
    local_path = "D:/Users/" + "example" + "/"
    config = parse_config(
        {
            "paths": {"allow": ["README.md"]},
            "privacy": {
                "identifiers_allowlist": ["Alias"],
                "emails_allowlist": [email],
                "local_paths_allowlist": [local_path],
            },
            "secrets": {"allowlist": ["EXAMPLE"]},
        }
    )
    assert config.privacy.identifiers_allowlist == ("Alias",)
    assert config.privacy.emails_allowlist == (email,)
    assert config.privacy.local_paths_allowlist == (local_path,)
    assert config.secrets.allowlist == ("EXAMPLE",)


def test_allowlist_fields_must_be_string_arrays() -> None:
    with pytest.raises(ConfigError, match="privacy.emails_allowlist"):
        parse_config(
            {
                "paths": {"allow": ["README.md"]},
                "privacy": {"emails_allowlist": "not-a-list"},
            }
        )
    with pytest.raises(ConfigError, match="secrets.allowlist"):
        parse_config(
            {
                "paths": {"allow": ["README.md"]},
                "secrets": {"allowlist": [1]},
            }
        )
