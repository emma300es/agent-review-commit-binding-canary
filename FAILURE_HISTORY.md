# Preserved failure history

Two fail-open lessons materially shaped this candidate:

1. An earlier JSON entry point accepted duplicate keys with last-key-wins behavior and
   read unbounded input before rejecting unexpected structure. This CLI uses a byte cap,
   strict UTF-8, duplicate-key rejection, and exact fields.
2. An earlier payload authorization helper trusted a directly constructed post plan.
   A fabricated plan could bypass sealed-bundle provenance. The corrected design
   rederived the plan from its sealed bundle. This static candidate likewise binds every
   receipt to the exact validated fixture and immutable source set.

The failures and amendments remain preserved in the parent private experiment. They are
not represented as successful original attempts.

The public `v0.1.0-rc1` prerelease exposed a third packaging failure: a normal standalone
clone places `.git` inside the release root, while its verifier allowed Git
administration only outside that root. The anonymous clone matched the exact public
commit, tree, tag target, and manifest, but pristine verification errored. rc2 excludes
only a real root `.git` directory and adds adversarial non-directory, symlink, special,
and nested `.git` controls. Public rc1 remains unchanged.

Private rc2 then exposed a test-harness-only failure in a genuine repository-root clone:
temporary payload copies included the clone's real `.git`, so tests that construct
synthetic `.git` shapes collided with existing administration. rc3 excludes only the
source root `.git` while making fixture copies, never mutates the real clone `.git`, and
retains every explicit root and nested `.git` verifier control. rc2 was not published.
