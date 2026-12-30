# Personal deployment overlay status

This branch tracks the official v2.0.287 Rust control plane for
xidongyuandong/vm2api.

The official release already contains the client-release gate, proxy IP search,
Claude OAuth/Rust gateway, Claude translation modes, recovery UI and Rust
slot-gate needed by the current control plane. The old legacy/node control
plane is intentionally not carried forward. KIN_LEGACY_NODE and other Node
ownership settings must be removed from the tencent-us deployment before the
release is used.

The personal recovery-v5 Astra worker, account-bans GitOps overlay, Cytoscape
KB graph and Node request-log evidence hooks are deferred from this release.
They remain a separate migration item and must not be treated as active after
this branch is deployed. The deployment evaluator must prove that the official
Rust control plane, PostgreSQL account records, Claude scheduling, node IDs and
slot bindings are unchanged before accepting a restart.

The verified-main-image workflow builds a Linux amd64 Actions artifact bound to
the exact merged main SHA. It does not publish an image, merge a PR, refresh
slots, replace workers or change production credentials.
