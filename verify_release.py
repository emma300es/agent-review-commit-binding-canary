#!/usr/bin/env python3
"""Verify an exact standalone candidate without depending on git."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from pathlib import Path, PurePosixPath

SCHEMA = "review-commit-binding-release-manifest/1"
VERSION = "0.1.0-rc3"
SOURCE_COMMIT = "d6a5bbd04bf22780986e0029fc7368cda837983d"
SOURCE_SET_SHA256 = (
    "90f3b59dcfa8247fc7976385f69d6caff7b101b773e2befcddaa2f10058a9cf7"
)
LICENSE_BLOB = "1bf1f55e6d1736b499ded961ec6b94bfebb17aec"
MANIFEST_NAME = "RELEASE_MANIFEST.json"
REQUIRED_FILES = {
    "CLAIMS.md",
    "FAILURE_HISTORY.md",
    "LICENSE",
    "README.md",
    "SOURCE_PINS.json",
    "THIRD_PARTY_NOTICES.md",
    "commit_binding_canary.py",
    "expected/demo-receipt.json",
    "fixtures/corrected.json",
    "fixtures/misleading-inline-post.json",
    "fixtures/pinned-visible-risk.json",
    "test_candidate.py",
    "verify_release.py",
}
ALLOWED_DIRS = {"expected", "fixtures"}
# Filled after original rights/claims files are frozen, before first verifier execution.
EXPECTED_LICENSE_SHA256 = (
    "15a402f64de97bd4569c1c74b1dd1e390877d21290348b24a3ecf99e38ee4937"
)
EXPECTED_NOTICES_SHA256 = (
    "8376321b38a12abbc37d91a4cfaa98d52deb0026293855998ce1d56188a40896"
)
EXPECTED_CLAIMS_SHA256 = (
    "3f8033e6c8e03b09ca9a4a2cb30c929da874252a0dd9126712a448ed68679190"
)
EXPECTED_FAILURE_HISTORY_SHA256 = (
    "393f0416410d81735b3ff519da2254f157358983595f08daaeae3dc0c60733d9"
)


class VerificationError(ValueError):
    """Candidate violates the frozen release contract."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def exact_json(path: Path) -> object:
    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise VerificationError(f"duplicate key in {path.name}")
            result[key] = value
        return result

    try:
        return json.loads(path.read_text("utf-8"), object_pairs_hook=no_duplicates)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationError(f"invalid JSON: {path.name}") from exc


def validate_relpath(value: object) -> str:
    if type(value) is not str:
        raise VerificationError("manifest path must be a string")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or not path.parts
        or any(part in {"", ".", ".."} for part in path.parts)
        or value.startswith(".")
    ):
        raise VerificationError("unsafe manifest path")
    return value


def verify(root: Path) -> dict[str, object]:
    if root.is_symlink() or not root.is_dir():
        raise VerificationError("release root must be a non-symlink directory")
    root_git = root / ".git"
    try:
        root_git_info = root_git.lstat()
    except FileNotFoundError:
        has_root_git = False
    else:
        if not stat.S_ISDIR(root_git_info.st_mode):
            raise VerificationError("release-root .git must be a real directory")
        has_root_git = True
    manifest_path = root / MANIFEST_NAME
    manifest = exact_json(manifest_path)
    if type(manifest) is not dict or set(manifest) != {
        "candidate_version",
        "files",
        "schema",
        "source_commit",
        "source_set_sha256",
    }:
        raise VerificationError("manifest fields mismatch")
    if manifest["schema"] != SCHEMA or manifest["candidate_version"] != VERSION:
        raise VerificationError("manifest schema/version mismatch")
    if (
        manifest["source_commit"] != SOURCE_COMMIT
        or manifest["source_set_sha256"] != SOURCE_SET_SHA256
    ):
        raise VerificationError("manifest source binding mismatch")
    if type(manifest["files"]) is not list:
        raise VerificationError("manifest files must be a list")

    records: dict[str, dict[str, object]] = {}
    ordered: list[str] = []
    for record in manifest["files"]:
        if type(record) is not dict or set(record) != {
            "mode",
            "path",
            "sha256",
            "size",
        }:
            raise VerificationError("manifest record fields mismatch")
        path = validate_relpath(record["path"])
        if path in records:
            raise VerificationError("duplicate manifest path")
        if type(record["size"]) is not int or record["size"] < 0:
            raise VerificationError("invalid manifest size")
        if record["mode"] != "0644":
            raise VerificationError("invalid manifest mode")
        digest = record["sha256"]
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise VerificationError("invalid manifest digest")
        records[path] = record
        ordered.append(path)
    if ordered != sorted(ordered):
        raise VerificationError("manifest paths are not sorted")
    if set(records) != REQUIRED_FILES:
        raise VerificationError("manifest file set mismatch")

    actual_files: set[str] = set()
    actual_dirs: set[str] = set()
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(directory)
        if base == root and has_root_git:
            if ".git" not in dirnames:
                raise VerificationError("release-root .git traversal mismatch")
            dirnames.remove(".git")
        for name in list(dirnames):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise VerificationError("symlink directory rejected")
            actual_dirs.add(relative)
        for name in filenames:
            path = base / name
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise VerificationError("non-regular file rejected")
            if stat.S_IMODE(info.st_mode) not in {0o644, 0o664}:
                raise VerificationError("unsafe file mode")
            actual_files.add(relative)
    if actual_dirs != ALLOWED_DIRS:
        raise VerificationError("directory set mismatch")
    if actual_files != REQUIRED_FILES | {MANIFEST_NAME}:
        raise VerificationError("release file set mismatch")

    for path, record in records.items():
        actual = root / path
        if actual.stat().st_size != record["size"] or sha256(actual) != record["sha256"]:
            raise VerificationError("file digest or size mismatch")

    critical = {
        "LICENSE": EXPECTED_LICENSE_SHA256,
        "THIRD_PARTY_NOTICES.md": EXPECTED_NOTICES_SHA256,
        "CLAIMS.md": EXPECTED_CLAIMS_SHA256,
        "FAILURE_HISTORY.md": EXPECTED_FAILURE_HISTORY_SHA256,
    }
    for path, expected in critical.items():
        if sha256(root / path) != expected:
            raise VerificationError("rights/claims/failure-history drift")

    pins = exact_json(root / "SOURCE_PINS.json")
    if (
        type(pins) is not dict
        or pins.get("candidate_version") != VERSION
        or pins.get("source_commit") != SOURCE_COMMIT
        or pins.get("source_set_sha256") != SOURCE_SET_SHA256
        or type(pins.get("license")) is not dict
        or pins["license"].get("spdx") != "MIT"
        or pins["license"].get("git_blob_sha1") != LICENSE_BLOB
    ):
        raise VerificationError("source or license pin drift")

    manifest_sha256 = sha256(manifest_path)
    return {
        "candidate_version": VERSION,
        "classification": "RELEASE_CANDIDATE_VERIFIED",
        "file_count": len(actual_files),
        "manifest_sha256": manifest_sha256,
        "schema": "review-commit-binding-release-verification/1",
        "source_commit": SOURCE_COMMIT,
        "source_set_sha256": SOURCE_SET_SHA256,
    }


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) > 1:
        print('{"classification":"INVALID_RELEASE","reason_code":"ARGUMENT_ERROR"}')
        return 2
    root = Path(args[0]) if args else Path(__file__).resolve().parent
    try:
        receipt = verify(root)
    except (VerificationError, OSError) as exc:
        print(
            json.dumps(
                {
                    "classification": "INVALID_RELEASE",
                    "reason_code": type(exc).__name__,
                    "schema": "review-commit-binding-release-verification/1",
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 2
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
