#!/usr/bin/env python3
"""Standalone candidate and release-verifier adversarial tests."""

from __future__ import annotations

import copy
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

import commit_binding_canary as canary
import verify_release

ROOT = Path(__file__).resolve().parent


class CanaryTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "commit_binding_canary.py"), *args],
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )

    def test_demo_matches_expected_byte_for_byte(self) -> None:
        result = self.run_cli("demo")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        expected = (ROOT / "expected/demo-receipt.json").read_text()
        self.assertEqual(result.stdout, expected)

    def test_assess_controls(self) -> None:
        expected = {
            "corrected.json": "CORRECTED_EXACT_BINDING",
            "misleading-inline-post.json": "UNSAFE_PARTIAL_CONTROL",
            "pinned-visible-risk.json": "DOCUMENTED_STALE_REVIEW_RISK",
        }
        for name, classification in expected.items():
            result = self.run_cli("assess", str(ROOT / "fixtures" / name))
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)["classification"], classification)

    def test_duplicate_keys_fail_closed(self) -> None:
        original = (ROOT / "fixtures/corrected.json").read_text()
        duplicate = original.replace(
            '{"checkout_binding":',
            '{"schema":"misleading","checkout_binding":',
            1,
        )
        self.assert_invalid_fixture(duplicate)

    def test_oversized_fixture_fails_closed(self) -> None:
        self.assert_invalid_fixture("{" + " " * (canary.MAX_FIXTURE_BYTES + 1))

    def test_case_abbreviation_extra_nested_and_type_confusion_fail(self) -> None:
        source = json.loads((ROOT / "fixtures/corrected.json").read_text())
        mutations = []
        for value in (
            canary.SOURCE_COMMIT[:7],
            canary.SOURCE_COMMIT.upper(),
            "g" * 40,
        ):
            changed = copy.deepcopy(source)
            changed["source_commit"] = value
            mutations.append(changed)
        changed = copy.deepcopy(source)
        changed["unexpected"] = "CORRECTED_EXACT_BINDING"
        mutations.append(changed)
        mutations.append({"fixture": source})
        changed = copy.deepcopy(source)
        changed["post_time_head_read"] = 1
        mutations.append(changed)
        for value in mutations:
            self.assert_invalid_fixture(json.dumps(value))

    def test_library_receipts_are_deterministic(self) -> None:
        value = json.loads((ROOT / "fixtures/corrected.json").read_text())
        receipts = [canary.assess(value).to_json() for _ in range(100)]
        self.assertEqual(len(set(receipts)), 1)

    def assert_invalid_fixture(self, content: str) -> None:
        with tempfile.TemporaryDirectory(prefix="canary-input-", dir=ROOT.parent) as temp:
            path = Path(temp) / "input.json"
            path.write_text(content)
            result = self.run_cli("assess", str(path))
            self.assertEqual(result.returncode, 2)
            receipt = json.loads(result.stdout)
            self.assertEqual(receipt["classification"], "INVALID_FIXTURE")
            self.assertEqual(result.stderr, "")


class ReleaseVerifierTests(unittest.TestCase):
    def test_pristine_release_and_normal_parent_git_admin_pass(self) -> None:
        self.assertEqual(verify_release.verify(ROOT)["classification"], "RELEASE_CANDIDATE_VERIFIED")
        with self.candidate_copy() as copied:
            clone = copied.parent / "normal-clone"
            clone.mkdir()
            (clone / ".git").mkdir()
            nested = clone / "standalone-candidate"
            shutil.copytree(copied, nested)
            self.assertEqual(
                verify_release.verify(nested)["classification"],
                "RELEASE_CANDIDATE_VERIFIED",
            )
        with self.candidate_copy() as copied:
            for path in copied.rglob("*"):
                if path.is_file():
                    path.chmod(0o664)
            self.assertEqual(
                verify_release.verify(copied)["classification"],
                "RELEASE_CANDIDATE_VERIFIED",
            )
        with self.candidate_copy() as copied:
            git_admin = copied / ".git"
            (git_admin / "objects").mkdir(parents=True)
            (git_admin / "refs").mkdir()
            (git_admin / "config").write_text("[core]\n\trepositoryformatversion = 0\n")
            (git_admin / "HEAD").write_text("ref: refs/heads/main\n")
            (git_admin / "objects" / "administrative").write_text("not release content")
            (git_admin / "config").chmod(0o600)
            self.assertEqual(
                verify_release.verify(copied)["classification"],
                "RELEASE_CANDIDATE_VERIFIED",
            )

    def test_extra_missing_digest_and_rights_drift_rejected(self) -> None:
        mutations = (
            lambda root: (root / "extra.txt").write_text("extra"),
            lambda root: (root / "README.md").unlink(),
            lambda root: (root / "README.md").write_text("changed"),
            lambda root: (root / "LICENSE").write_text("MIT-ish"),
            lambda root: (root / "THIRD_PARTY_NOTICES.md").write_text("relicensed"),
            lambda root: (root / "CLAIMS.md").write_text("prevents all races"),
            lambda root: (root / "SOURCE_PINS.json").write_text("{}"),
        )
        for mutation in mutations:
            with self.subTest(mutation=repr(mutation)), self.candidate_copy() as root:
                mutation(root)
                self.assert_rejected(root)

    def test_symlink_special_and_unsafe_modes_rejected(self) -> None:
        with self.candidate_copy() as root:
            target = root / "README.md"
            target.unlink()
            target.symlink_to("CLAIMS.md")
            self.assert_rejected(root)
        with self.candidate_copy() as root:
            (root / "README.md").chmod(0o755)
            self.assert_rejected(root)
        with self.candidate_copy() as root:
            (root / "README.md").chmod(0o666)
            self.assert_rejected(root)
        if hasattr(os, "mkfifo"):
            with self.candidate_copy() as root:
                path = root / "README.md"
                path.unlink()
                os.mkfifo(path)
                self.assert_rejected(root)

    def test_cache_and_symlink_directory_rejected(self) -> None:
        with self.candidate_copy() as root:
            (root / "__pycache__").mkdir()
            self.assert_rejected(root)
        with self.candidate_copy() as root:
            (root / "linked").symlink_to("fixtures", target_is_directory=True)
            self.assert_rejected(root)

    def test_manifest_record_attacks_rejected(self) -> None:
        def mutate(root: Path, action: str) -> None:
            path = root / "RELEASE_MANIFEST.json"
            manifest = json.loads(path.read_text())
            if action == "extra":
                manifest["files"].append(copy.deepcopy(manifest["files"][0]))
                manifest["files"][-1]["path"] = "extra.txt"
            elif action == "duplicate":
                manifest["files"].append(copy.deepcopy(manifest["files"][0]))
            elif action == "traversal":
                manifest["files"][0]["path"] = "../escape"
            elif action == "digest":
                manifest["files"][0]["sha256"] = "0" * 64
            elif action == "size":
                manifest["files"][0]["size"] += 1
            elif action == "mode":
                manifest["files"][0]["mode"] = "0755"
            elif action == "source":
                manifest["source_commit"] = "a" * 40
            path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")))

        for action in ("extra", "duplicate", "traversal", "digest", "size", "mode", "source"):
            with self.subTest(action=action), self.candidate_copy() as root:
                mutate(root, action)
                self.assert_rejected(root)

    def test_root_symlink_rejected(self) -> None:
        with self.candidate_copy() as root:
            link = root.parent / "candidate-link"
            link.symlink_to(root, target_is_directory=True)
            self.assert_rejected(link)

    def test_release_root_git_non_directory_shapes_rejected(self) -> None:
        with self.candidate_copy() as root:
            (root / ".git").write_text("gitdir: elsewhere")
            self.assert_rejected(root)
        with self.candidate_copy() as root:
            (root / ".git").symlink_to("fixtures", target_is_directory=True)
            self.assert_rejected(root)
        if hasattr(os, "mkfifo"):
            with self.candidate_copy() as root:
                os.mkfifo(root / ".git")
                self.assert_rejected(root)

    def test_nested_git_paths_rejected(self) -> None:
        with self.candidate_copy() as root:
            (root / "fixtures" / ".git").mkdir()
            self.assert_rejected(root)
        with self.candidate_copy() as root:
            (root / "fixtures" / ".git").symlink_to("../expected", target_is_directory=True)
            self.assert_rejected(root)

    def assert_rejected(self, root: Path) -> None:
        with self.assertRaises((verify_release.VerificationError, OSError)):
            verify_release.verify(root)

    def candidate_copy(self) -> tempfile.TemporaryDirectory[Path]:
        temporary = tempfile.TemporaryDirectory(prefix="release-test-", dir=ROOT.parent)
        parent = Path(temporary.name)
        copied = parent / "candidate"

        def ignore_source_artifacts(
            directory: str, names: list[str]
        ) -> set[str]:
            ignored = set(
                shutil.ignore_patterns("__pycache__", "*.pyc")(directory, names)
            )
            if Path(directory).resolve() == ROOT:
                ignored.add(".git")
            return ignored

        shutil.copytree(ROOT, copied, ignore=ignore_source_artifacts)

        class Context:
            def __enter__(self) -> Path:
                return copied

            def __exit__(self, *args: object) -> None:
                temporary.cleanup()

        return Context()  # type: ignore[return-value]


if __name__ == "__main__":
    unittest.main()
