#!/usr/bin/env python3
"""Offline source-bound conformance CLI for synthetic review fixtures."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

VERSION = "0.1.0-rc3"
FIXTURE_SCHEMA = "pydantic-ai-review-static-fixture/1"
RECEIPT_SCHEMA = "pydantic-ai-review-adapter-receipt/1"
DEMO_SCHEMA = "pydantic-ai-review-demo/1"
SOURCE_COMMIT = "d6a5bbd04bf22780986e0029fc7368cda837983d"
SOURCE_SET_SHA256 = (
    "90f3b59dcfa8247fc7976385f69d6caff7b101b773e2befcddaa2f10058a9cf7"
)
MAX_FIXTURE_BYTES = 16_384
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MARKERS = {
    "reviewed_sha_flow": "eligibility.outputs.head_sha",
    "checkout_binding": "needs.eligibility.outputs.head_sha",
    "summary_output": "submit-pull-request-review",
    "inline_output": "create-pull-request-review-comment",
    "posting_boundary": "safe_outputs.process_safe_outputs",
}
FIELDS = {
    "schema",
    "source_commit",
    "source_set_sha256",
    *MARKERS,
    "reviewed_marker",
    "post_time_head_read",
    "post_time_comparison",
    "summary_commit_binding",
    "inline_commit_binding",
    "stale_summary_disposition",
    "stale_inline_disposition",
}


class InvalidFixture(ValueError):
    """Fixture is outside the exact release-candidate schema."""


@dataclass(frozen=True)
class Receipt:
    schema: str
    source_commit: str
    source_set_sha256: str
    fixture_sha256: str
    classification: str
    summary_disposition: str
    inline_disposition: str
    reason_codes: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)

    def to_json(self) -> str:
        return canonical_json(self.to_dict())


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidFixture(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_fixture(path: Path) -> tuple[dict[str, object], str]:
    with path.open("rb") as stream:
        raw = stream.read(MAX_FIXTURE_BYTES + 1)
    if len(raw) > MAX_FIXTURE_BYTES:
        raise InvalidFixture(f"fixture exceeds {MAX_FIXTURE_BYTES}-byte limit")
    raw_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidFixture("fixture must be strict UTF-8 JSON") from exc
    if type(value) is not dict:
        raise InvalidFixture("fixture root must be an exact object")
    return value, raw_sha256


def _exact_bool(name: str, value: object) -> bool:
    if type(value) is not bool:
        raise InvalidFixture(f"{name} must be boolean")
    return value


def validate_fixture(value: object) -> dict[str, object]:
    if type(value) is not dict or set(value) != FIELDS:
        raise InvalidFixture("fixture fields do not match schema")
    if type(value["schema"]) is not str or value["schema"] != FIXTURE_SCHEMA:
        raise InvalidFixture("fixture schema mismatch")
    if (
        type(value["source_commit"]) is not str
        or SHA40_RE.fullmatch(value["source_commit"]) is None
        or value["source_commit"] != SOURCE_COMMIT
    ):
        raise InvalidFixture("source commit mismatch")
    if (
        type(value["source_set_sha256"]) is not str
        or SHA256_RE.fullmatch(value["source_set_sha256"]) is None
        or value["source_set_sha256"] != SOURCE_SET_SHA256
    ):
        raise InvalidFixture("source set mismatch")
    for field, marker in MARKERS.items():
        if type(value[field]) is not str or value[field] != marker:
            raise InvalidFixture(f"{field} marker mismatch")
    for field in ("reviewed_marker", "post_time_head_read", "post_time_comparison"):
        _exact_bool(field, value[field])
    enums = {
        "summary_commit_binding": {"OPAQUE", "REVIEWED_SHA"},
        "inline_commit_binding": {"OPAQUE", "REVIEWED_SHA"},
        "stale_summary_disposition": {
            "UNCONTROLLED",
            "POST_WITH_STALE_NOTICE",
            "SUPPRESS",
        },
        "stale_inline_disposition": {"UNCONTROLLED", "POST", "SUPPRESS"},
    }
    for field, allowed in enums.items():
        if type(value[field]) is not str or value[field] not in allowed:
            raise InvalidFixture(f"{field} is outside the frozen enum")
    return dict(value)


def assess(value: object) -> Receipt:
    item = validate_fixture(value)
    exact_safe = (
        item["reviewed_marker"]
        and item["post_time_head_read"]
        and item["post_time_comparison"]
        and item["summary_commit_binding"] == "REVIEWED_SHA"
        and item["inline_commit_binding"] == "REVIEWED_SHA"
        and item["stale_summary_disposition"]
        in {"POST_WITH_STALE_NOTICE", "SUPPRESS"}
        and item["stale_inline_disposition"] == "SUPPRESS"
    )
    exact_risk = (
        item["reviewed_marker"]
        and not item["post_time_head_read"]
        and not item["post_time_comparison"]
        and item["summary_commit_binding"] == "OPAQUE"
        and item["inline_commit_binding"] == "OPAQUE"
        and item["stale_summary_disposition"] == "UNCONTROLLED"
        and item["stale_inline_disposition"] == "UNCONTROLLED"
    )
    if exact_safe:
        classification = "CORRECTED_EXACT_BINDING"
        reasons = (
            "POST_TIME_HEAD_BOUND",
            "SUMMARY_EXACT_SHA_BOUND",
            "INLINE_EXACT_SHA_BOUND",
            "STALE_INLINE_SUPPRESSED",
        )
    elif exact_risk:
        classification = "DOCUMENTED_STALE_REVIEW_RISK"
        reasons = (
            "ELIGIBILITY_ONLY_HEAD_CHECK",
            "POSTER_BINDING_OPAQUE",
            "STALE_OUTPUT_UNCONTROLLED",
        )
    else:
        classification = "UNSAFE_PARTIAL_CONTROL"
        reasons = ("PARTIAL_CONTROL_NOT_EXACT",)
    fixture_sha256 = hashlib.sha256(canonical_json(item).encode("utf-8")).hexdigest()
    return Receipt(
        RECEIPT_SCHEMA,
        SOURCE_COMMIT,
        SOURCE_SET_SHA256,
        fixture_sha256,
        classification,
        item["stale_summary_disposition"],
        item["stale_inline_disposition"],
        reasons,
    )


def demo(root: Path) -> str:
    controls = []
    for path in sorted((root / "fixtures").glob("*.json")):
        value, _ = load_fixture(path)
        controls.append(
            {"control_id": path.stem, "receipt": assess(value).to_dict()}
        )
    envelope: dict[str, object] = {"controls": controls, "schema": DEMO_SCHEMA}
    envelope["content_sha256"] = hashlib.sha256(
        canonical_json(envelope).encode("utf-8")
    ).hexdigest()
    return canonical_json(envelope)


def invalid_receipt(reason: str, input_sha256: str | None) -> str:
    return canonical_json(
        {
            "classification": "INVALID_FIXTURE",
            "input_sha256": input_sha256,
            "reason_code": reason,
            "schema": RECEIPT_SCHEMA,
        }
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    subparsers = parser.add_subparsers(dest="command", required=True)
    assess_parser = subparsers.add_parser("assess")
    assess_parser.add_argument("fixture", type=Path)
    subparsers.add_parser("demo")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parent
    if args.command == "demo":
        print(demo(root))
        return 0
    input_sha256 = None
    try:
        value, input_sha256 = load_fixture(args.fixture)
        print(assess(value).to_json())
        return 0
    except (InvalidFixture, OSError) as exc:
        print(invalid_receipt(type(exc).__name__, input_sha256))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
