"""Integration tests for the Git data access layer using temporary repositories."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from gitwarden.git import (
    ZERO_SHA,
    AddedLine,
    ChangedPath,
    GitError,
    PushUpdate,
    added_lines,
    all_commits,
    changed_paths,
    commits_in_push,
    common_git_dir,
    find_repo_root,
    git_dir,
    index_entries,
    index_files,
    parse_push_updates,
    read_blobs,
    read_worktree_files,
    repo_hooks_dir,
    run_git,
    tracked_paths,
    tree_entries,
    tree_files,
)


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert completed.returncode == 0, f"git {args} failed: {completed.stderr}"
    return completed.stdout.strip()


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test" + "@" + "example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "config", "core.autocrlf", "false")
    return repo


def _commit_files(repo: Path, files: dict[str, str], message: str = "commit") -> str:
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def test_find_repo_root_from_subdirectory(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    nested = repo / "src" / "pkg"
    nested.mkdir(parents=True)
    assert find_repo_root(nested).resolve() == repo.resolve()


def test_find_repo_root_outside_repository_raises(tmp_path: Path) -> None:
    outside = tmp_path / "not-a-repo"
    outside.mkdir()
    with pytest.raises(GitError, match="not inside a Git repository"):
        find_repo_root(outside)


def test_git_dirs(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert git_dir(repo).resolve() == (repo / ".git").resolve()
    assert common_git_dir(repo) == (repo / ".git").resolve()
    assert repo_hooks_dir(repo) == (repo / ".git" / "hooks").resolve()


def test_index_files_reflect_staged_tree(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    c1 = _commit_files(repo, {"a.txt": "version-one\n"})
    (repo / "a.txt").write_bytes(b"version-two\n")
    (repo / "docs").mkdir()
    (repo / "docs" / "b.txt").write_bytes(b"new file\n")
    (repo / "untracked.txt").write_bytes(b"ignore me\n")
    _git(repo, "add", "a.txt", "docs/b.txt")

    assert tracked_paths(repo) == ["a.txt", "docs/b.txt"]
    assert index_files(repo) == {"a.txt": b"version-two\n", "docs/b.txt": b"new file\n"}
    assert tree_files(repo, c1) == {"a.txt": b"version-one\n"}
    assert {entry.path for entry in index_entries(repo)} == {"a.txt", "docs/b.txt"}
    assert {entry.path for entry in tree_entries(repo, c1)} == {"a.txt"}


def test_read_blobs_missing_object_raises(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    with pytest.raises(GitError):
        read_blobs(repo, [ZERO_SHA])


def test_read_worktree_files_skips_missing(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _commit_files(repo, {"present.txt": "hello\n"})
    files = read_worktree_files(repo, ["present.txt", "missing.txt"])
    assert files == {"present.txt": b"hello\n"}


def test_changed_paths_for_root_and_modification_commit(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    c1 = _commit_files(repo, {"a.txt": "a\n", "b.txt": "b\n"}, "initial")
    root_changes = changed_paths(repo, c1)
    assert {(change.path, change.status) for change in root_changes} == {
        ("a.txt", "A"),
        ("b.txt", "A"),
    }

    (repo / "a.txt").write_bytes(b"a changed\n")
    (repo / "b.txt").unlink()
    c2 = _commit_files(repo, {}, "modify and delete")
    assert set(changed_paths(repo, c2)) == {
        ChangedPath("a.txt", "M"),
        ChangedPath("b.txt", "D"),
    }


def test_added_lines_root_commit(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    c1 = _commit_files(repo, {"src/file.py": "alpha\nbeta\n"})
    assert added_lines(repo, c1) == [
        AddedLine("src/file.py", 1, "alpha"),
        AddedLine("src/file.py", 2, "beta"),
    ]


def test_added_lines_tracks_new_file_line_numbers(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _commit_files(repo, {"notes.txt": "one\ntwo\nthree\n"}, "base")
    c2 = _commit_files(
        repo,
        {"notes.txt": "one\ninserted\ntwo\n++ plus line\n@@ literal\nthree\n"},
        "modify",
    )
    lines = added_lines(repo, c2)
    assert lines == [
        AddedLine("notes.txt", 2, "inserted"),
        AddedLine("notes.txt", 4, "++ plus line"),
        AddedLine("notes.txt", 5, "@@ literal"),
    ]


def test_parse_push_updates() -> None:
    local_sha = "a" * 40
    remote_sha = "b" * 40
    text = f"refs/heads/main {local_sha} refs/heads/main {remote_sha}\n\n"
    updates = parse_push_updates(text)
    assert updates == [PushUpdate("refs/heads/main", local_sha, "refs/heads/main", remote_sha)]


def test_parse_push_updates_rejects_malformed_line() -> None:
    with pytest.raises(GitError, match="invalid pre-push input line"):
        parse_push_updates("only two fields\n")


def test_commits_in_push_existing_branch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    origin = tmp_path / "origin.git"
    origin.mkdir()
    _git(origin, "init", "--bare")
    _git(repo, "remote", "add", "origin", str(origin))
    c1 = _commit_files(repo, {"a.txt": "a\n"}, "c1")
    _git(repo, "push", "-u", "origin", "main")
    c2 = _commit_files(repo, {"a.txt": "a2\n"}, "c2")
    updates = [PushUpdate("refs/heads/main", c2, "refs/heads/main", c1)]
    assert commits_in_push(repo, updates) == [c2]


def test_commits_in_push_new_branch_and_deletion(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    origin = tmp_path / "origin.git"
    origin.mkdir()
    _git(origin, "init", "--bare")
    _git(repo, "remote", "add", "origin", str(origin))
    c1 = _commit_files(repo, {"a.txt": "a\n"}, "c1")
    _git(repo, "push", "-u", "origin", "main")
    _git(repo, "checkout", "-b", "feature")
    c2 = _commit_files(repo, {"feature.txt": "f\n"}, "c2")
    new_branch = [PushUpdate("refs/heads/feature", c2, "refs/heads/feature", ZERO_SHA)]
    assert commits_in_push(repo, new_branch) == [c2]
    deletion = [PushUpdate("refs/heads/feature", ZERO_SHA, "refs/heads/feature", c2)]
    assert commits_in_push(repo, deletion) == []
    assert c1  # silence unused variable warnings without affecting assertions


def test_all_commits_oldest_first(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    assert all_commits(repo) == []
    c1 = _commit_files(repo, {"a.txt": "1\n"}, "first")
    c2 = _commit_files(repo, {"a.txt": "2\n"}, "second")
    assert all_commits(repo) == [c1, c2]


def test_run_git_raises_on_failure(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    with pytest.raises(GitError, match="failed"):
        run_git(repo, ["rev-parse", "--verify", "does-not-exist"])
