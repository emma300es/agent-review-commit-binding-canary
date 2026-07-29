# Review commit-binding canary — standalone candidate

Version `0.1.0-rc3` is an offline, standard-library-only conformance candidate for
synthetic review-posting shapes bound to one pinned Pydantic AI workflow source set.

It adds executable controls and deterministic receipts around an already documented
policy. It does not claim novelty or adoption.

Run:

```sh
python3 commit_binding_canary.py demo
python3 commit_binding_canary.py assess fixtures/corrected.json
python3 test_candidate.py
python3 verify_release.py
```

The candidate classifies only exact synthetic fixtures:

- the pinned visible shape as `DOCUMENTED_STALE_REVIEW_RISK`;
- the fully bound/suppressed shape as `CORRECTED_EXACT_BINDING`;
- misleading partial shapes as `UNSAFE_PARTIAL_CONTROL`.

This is not a security tool and does not prevent stale reviews. It does not parse or run
workflows, inspect GitHub requests, establish race frequency, prove runtime behavior,
or show production effectiveness. No maintainer adoption is known.

See `CLAIMS.md`, `FAILURE_HISTORY.md`, `SOURCE_PINS.json`, and
`THIRD_PARTY_NOTICES.md`.

The release verifier excludes only a real, non-symlink `.git` administrative directory
at the release root. Nested, linked, or non-directory `.git` paths remain invalid.
The test harness excludes source-root Git administration only when constructing isolated
candidate payload copies; it never mutates the real clone's `.git`.
