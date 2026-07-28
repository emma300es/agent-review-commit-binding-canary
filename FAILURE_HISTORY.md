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
