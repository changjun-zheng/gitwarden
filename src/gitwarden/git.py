"""Git data access layer used by hooks and audit."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

ZERO_SHA = "0" * 40

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class GitError(Exception):
    """Raised when a Git command fails or a repository cannot be inspected."""


@dataclass(frozen=True)
class TreeEntry:
    """A blob entry in an index or tree."""

    path: str
    sha: str


@dataclass(frozen=True)
class PushUpdate:
    """One ref update line received on stdin by the pre-push hook."""

    local_ref: str
    local_sha: str
    remote_ref: str
    remote_sha: str


@dataclass(frozen=True)
class ChangedPath:
    """A path changed by a commit with its status letter."""

    path: str
    status: str


@dataclass(frozen=True)
class AddedLine:
    """An added line in a commit diff."""

    path: str
    line: int
    text: str


@dataclass(frozen=True)
class CommitIdentity:
    """Author and committer email metadata for one commit."""

    author_email: str
    committer_email: str


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _run_git_bytes(
    repo: Path, args: Sequence[str], *, input_bytes: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=repo,
            input=input_bytes,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise GitError(f"failed to run git: {exc}") from exc


def _failure(completed: subprocess.CompletedProcess[bytes], args: Sequence[str]) -> GitError:
    stderr = _decode(completed.stderr).strip()
    detail = stderr or f"exit code {completed.returncode}"
    return GitError(f"git {' '.join(args)} failed: {detail}")


def run_git(repo: Path, args: Sequence[str], *, input_text: str | None = None) -> str:
    """Run a Git command and return decoded stdout.

    Args:
        repo: Working directory for the command.
        args: Git arguments after the executable name.
        input_text: Optional text piped to stdin.

    Returns:
        Command stdout decoded as UTF-8 (invalid bytes replaced).

    Raises:
        GitError: If Git cannot be started or exits non-zero.
    """
    input_bytes = input_text.encode("utf-8") if input_text is not None else None
    completed = _run_git_bytes(repo, args, input_bytes=input_bytes)
    if completed.returncode != 0:
        raise _failure(completed, args)
    return _decode(completed.stdout)


def find_repo_root(cwd: Path | None = None) -> Path:
    """Locate the Git repository root containing ``cwd``.

    Raises:
        GitError: If ``cwd`` is not inside a Git repository.
    """
    completed = _run_git_bytes(cwd or Path.cwd(), ["rev-parse", "--show-toplevel"])
    if completed.returncode != 0:
        raise GitError("not inside a Git repository")
    path_text = _decode(completed.stdout).strip()
    if not path_text:
        raise GitError("not inside a Git repository")
    return Path(path_text)


def git_dir(repo: Path) -> Path:
    """Return the absolute Git directory for ``repo``."""
    path_text = run_git(repo, ["rev-parse", "--absolute-git-dir"]).strip()
    return Path(path_text)


def common_git_dir(repo: Path) -> Path:
    """Return the absolute common Git directory (shared by worktrees)."""
    raw = run_git(repo, ["rev-parse", "--git-common-dir"]).strip()
    path = Path(raw)
    if not path.is_absolute():
        path = repo / path
    return path.resolve()


def repo_hooks_dir(repo: Path) -> Path:
    """Return the repository-local hooks directory (``.git/hooks``)."""
    return common_git_dir(repo) / "hooks"


def index_entries(repo: Path) -> list[TreeEntry]:
    """Return staged (index) blob entries at stage 0."""
    args = ["ls-files", "--stage", "-z"]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    entries: list[TreeEntry] = []
    for record in _decode(completed.stdout).split("\0"):
        if not record:
            continue
        meta, separator, path = record.partition("\t")
        if not separator:
            continue
        parts = meta.split()
        if len(parts) < 3 or parts[2] != "0":
            continue
        entries.append(TreeEntry(path=path, sha=parts[1]))
    return entries


def tree_entries(repo: Path, rev: str) -> list[TreeEntry]:
    """Return blob entries in a commit or tree object."""
    args = ["ls-tree", "-r", "-z", rev]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    entries: list[TreeEntry] = []
    for record in _decode(completed.stdout).split("\0"):
        if not record:
            continue
        meta, separator, path = record.partition("\t")
        if not separator:
            continue
        parts = meta.split()
        if len(parts) < 3 or parts[1] != "blob":
            continue
        entries.append(TreeEntry(path=path, sha=parts[2]))
    return entries


def read_blobs(repo: Path, shas: Sequence[str]) -> dict[str, bytes]:
    """Read raw blob contents with ``git cat-file --batch``.

    Args:
        repo: Repository root.
        shas: Blob object names to read.

    Returns:
        Mapping of requested object name to raw bytes.

    Raises:
        GitError: If Git fails or an object is missing or malformed.
    """
    unique: list[str] = []
    seen: set[str] = set()
    for sha in shas:
        if sha not in seen:
            seen.add(sha)
            unique.append(sha)
    if not unique:
        return {}

    input_bytes = ("\n".join(unique) + "\n").encode("ascii")
    args = ["cat-file", "--batch"]
    completed = _run_git_bytes(repo, args, input_bytes=input_bytes)
    if completed.returncode != 0:
        raise _failure(completed, args)
    output = completed.stdout
    offset = 0
    result: dict[str, bytes] = {}
    for requested in unique:
        newline = output.find(b"\n", offset)
        if newline < 0:
            raise GitError(f"unexpected git cat-file output for {requested}")
        header = output[offset:newline].decode("utf-8", errors="replace").strip()
        offset = newline + 1
        parts = header.split()
        if len(parts) < 3 or parts[-2] != "blob":
            raise GitError(f"missing or non-blob object: {requested}")
        try:
            size = int(parts[-1])
        except ValueError as exc:
            raise GitError(f"invalid git cat-file size for {requested}") from exc
        content = output[offset : offset + size]
        if len(content) != size:
            raise GitError(f"truncated git cat-file output for {requested}")
        offset += size
        if offset < len(output) and output[offset : offset + 1] == b"\n":
            offset += 1
        result[requested] = content
    return result


def index_files(repo: Path) -> dict[str, bytes]:
    """Return the staged file tree as a path-to-bytes mapping."""
    entries = index_entries(repo)
    blobs = read_blobs(repo, [entry.sha for entry in entries])
    return {entry.path: blobs[entry.sha] for entry in entries}


def tree_files(repo: Path, rev: str) -> dict[str, bytes]:
    """Return a commit tree as a path-to-bytes mapping."""
    entries = tree_entries(repo, rev)
    blobs = read_blobs(repo, [entry.sha for entry in entries])
    return {entry.path: blobs[entry.sha] for entry in entries}


def tracked_paths(repo: Path) -> list[str]:
    """Return all paths currently tracked in the index."""
    args = ["ls-files", "-z"]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    return [path for path in _decode(completed.stdout).split("\0") if path]


def read_worktree_files(repo: Path, paths: Sequence[str]) -> dict[str, bytes]:
    """Read existing working-tree files, skipping missing or unreadable paths."""
    result: dict[str, bytes] = {}
    for path in paths:
        file_path = repo / Path(path)
        try:
            if file_path.is_file():
                result[path] = file_path.read_bytes()
        except OSError:
            continue
    return result


def parse_push_updates(text: str) -> list[PushUpdate]:
    """Parse pre-push hook stdin lines.

    Raises:
        GitError: If a non-empty line does not have four fields.
    """
    updates: list[PushUpdate] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) != 4:
            raise GitError(f"invalid pre-push input line: {stripped}")
        updates.append(PushUpdate(*parts))
    return updates


def _commit_exists(repo: Path, rev: str) -> bool:
    completed = _run_git_bytes(repo, ["cat-file", "-e", f"{rev}^{{commit}}"])
    return completed.returncode == 0


def commits_in_push(repo: Path, updates: Sequence[PushUpdate]) -> list[str]:
    """Return commit SHAs being pushed, oldest first.

    New branches are compared against all remote-tracking refs; branch deletions
    produce no commits.
    """
    commits: list[str] = []
    seen: set[str] = set()
    for update in updates:
        if update.local_sha == ZERO_SHA:
            continue
        if update.remote_sha != ZERO_SHA and _commit_exists(repo, update.remote_sha):
            args = ["rev-list", "--reverse", f"{update.remote_sha}..{update.local_sha}"]
        elif update.remote_sha != ZERO_SHA:
            args = ["rev-list", "--reverse", update.local_sha]
        else:
            args = ["rev-list", "--reverse", update.local_sha, "--not", "--remotes"]
        for sha in run_git(repo, args).splitlines():
            stripped = sha.strip()
            if stripped and stripped not in seen:
                seen.add(stripped)
                commits.append(stripped)
    return commits


def all_commits(repo: Path) -> list[str]:
    """Return all commits reachable from any ref, oldest first."""
    args = ["rev-list", "--all", "--reverse"]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        stderr = _decode(completed.stderr)
        if "does not have any commits" in stderr or "bad default revision" in stderr:
            return []
        raise _failure(completed, args)
    return [line.strip() for line in _decode(completed.stdout).splitlines() if line.strip()]


def changed_paths(repo: Path, commit: str) -> list[ChangedPath]:
    """Return changed paths for a commit (including root commits)."""
    args = [
        "diff-tree",
        "--root",
        "--no-commit-id",
        "-r",
        "--name-status",
        "--no-renames",
        commit,
    ]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    changes: list[ChangedPath] = []
    for line in _decode(completed.stdout).splitlines():
        if not line.strip():
            continue
        status, separator, path = line.partition("\t")
        if not separator:
            continue
        changes.append(ChangedPath(path=path, status=status[:1]))
    return changes


def added_lines(repo: Path, commit: str) -> list[AddedLine]:
    """Return added lines (with new-file line numbers) for a commit diff."""
    args = [
        "diff-tree",
        "--root",
        "--no-commit-id",
        "-r",
        "-p",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
        commit,
    ]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    return _parse_added_lines(_decode(completed.stdout))


def staged_paths(repo: Path) -> list[str]:
    """Return added or modified paths staged in the index (deletions excluded)."""
    args = [
        "diff",
        "--cached",
        "--name-only",
        "--diff-filter=ACMR",
        "-z",
        "--no-renames",
    ]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    return [path for path in _decode(completed.stdout).split("\0") if path]


def commit_identity(repo: Path, commit: str) -> CommitIdentity:
    """Return author and committer emails for a commit.

    Args:
        repo: Repository root.
        commit: Commit SHA or revision.

    Returns:
        The parsed commit identity metadata.

    Raises:
        GitError: If Git fails or the output is malformed.
    """
    output = run_git(repo, ["show", "-s", "--format=%ae%x1f%ce", commit])
    parts = output.rstrip("\r\n").split("\x1f")
    if len(parts) != 2:
        raise GitError(f"unexpected git show output for commit identity: {commit}")
    return CommitIdentity(author_email=parts[0], committer_email=parts[1])


def staged_added_lines(repo: Path) -> list[AddedLine]:
    """Return added lines in the staged diff (used by non-strict pre-commit checks)."""
    args = [
        "diff",
        "--cached",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
    ]
    completed = _run_git_bytes(repo, args)
    if completed.returncode != 0:
        raise _failure(completed, args)
    return _parse_added_lines(_decode(completed.stdout))


def _parse_added_lines(diff_text: str) -> list[AddedLine]:
    lines: list[AddedLine] = []
    current_path: str | None = None
    new_line = 0
    in_hunk = False
    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            current_path = None
            in_hunk = False
            continue
        if not in_hunk and raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current_path = None
            else:
                if target.startswith("b/"):
                    target = target[2:]
                current_path = target.strip('"')
            continue
        if raw.startswith("@@"):
            match = _HUNK_RE.match(raw)
            if match:
                new_line = int(match.group(1))
                in_hunk = True
            else:
                in_hunk = False
            continue
        if not in_hunk or current_path is None:
            continue
        if raw.startswith("+"):
            lines.append(AddedLine(path=current_path, line=new_line, text=raw[1:]))
            new_line += 1
        elif raw.startswith(" "):
            new_line += 1
        elif raw.startswith("-") or raw.startswith("\\"):
            continue
        else:
            in_hunk = False
    return lines
