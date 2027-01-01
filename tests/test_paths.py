"""Tests for path normalization and allowlist matching."""

from __future__ import annotations

import pytest

from gitwarden.paths import PathPolicy, normalize_path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("README.md", "README.md"),
        ("./docs/plan.md", "docs/plan.md"),
        ("src\\app\\main.py", "src/app/main.py"),
        ("tests//unit/./test_a.py", "tests/unit/./test_a.py"),
        ("docs/", "docs"),
        (".\\src\\lib\\a.py", "src/lib/a.py"),
    ],
)
def test_normalize_path(raw: str, expected: str) -> None:
    assert normalize_path(raw) == expected


def test_exact_allow_match() -> None:
    policy = PathPolicy.from_patterns(["README.md", "src/app/__init__.py"])
    assert policy.is_allowed("README.md") is True
    assert policy.is_allowed("./src/app/__init__.py") is True
    assert policy.is_allowed("src/app/main.py") is False


def test_directory_prefix_allow_match() -> None:
    policy = PathPolicy.from_patterns(["tests", "src/app/"])
    assert policy.is_allowed("tests/test_cli.py") is True
    assert policy.is_allowed("tests/unit/test_paths.py") is True
    assert policy.is_allowed("src/app/main.py") is True
    assert policy.is_allowed("src/application/main.py") is False
    assert policy.is_allowed("testsuite/test_a.py") is False


def test_single_star_matches_one_segment() -> None:
    policy = PathPolicy.from_patterns(["src/*.py"])
    assert policy.is_allowed("src/main.py") is True
    assert policy.is_allowed("src/nested/main.py") is False
    assert policy.is_allowed("src/main.txt") is False


def test_double_star_matches_any_depth() -> None:
    policy = PathPolicy.from_patterns(["src/**/*.py"])
    assert policy.is_allowed("src/main.py") is True
    assert policy.is_allowed("src/a/b/main.py") is True
    assert policy.is_allowed("tests/main.py") is False


def test_trailing_double_star_matches_directory_tree() -> None:
    policy = PathPolicy.from_patterns(["tests/**"])
    assert policy.is_allowed("tests/test_cli.py") is True
    assert policy.is_allowed("tests/unit/data.json") is True
    assert policy.is_allowed("tests_extra/a.py") is False


def test_leading_double_star_matches_root_and_nested() -> None:
    policy = PathPolicy.from_patterns(["**/*.md"])
    assert policy.is_allowed("README.md") is True
    assert policy.is_allowed("docs/requirements.md") is True
    assert policy.is_allowed("docs/requirements.txt") is False


def test_backslash_path_is_normalized_before_matching() -> None:
    policy = PathPolicy.from_patterns(["src/**/*.py"])
    assert policy.is_allowed("src\\pkg\\module.py") is True


def test_disallowed_ignores_deleted_paths_and_duplicates() -> None:
    policy = PathPolicy.from_patterns(["README.md"])
    paths = ["README.md", "docs/plan.md", "docs/plan.md", "notes.txt", "temp.txt"]
    result = policy.disallowed(paths, deleted=["temp.txt"])
    assert result == ["docs/plan.md", "notes.txt"]


def test_deleted_path_is_allowed_even_if_disallowed() -> None:
    policy = PathPolicy.from_patterns(["README.md"])
    assert policy.disallowed(["openspec/plan.md"], deleted=["openspec\\plan.md"]) == []


def test_empty_paths_are_ignored() -> None:
    policy = PathPolicy.from_patterns(["**"])
    assert policy.disallowed(["", "   "]) == []
    assert policy.is_allowed("") is False
