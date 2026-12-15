# A–U consolidated implementation delivery

Audit baseline: 15 December 2026.

This directory is the portable snapshot of the coordinated A–U Engine/Cloud work. It is a delivery record, not a claim that A–U has passed all release gates.

## Source repositories and review branches

- Public Engine: https://github.com/Proxima-Engine/proxima-engine
- Private Cloud source of truth: https://github.com/Agata-Proxima/Agata-proxima
- Engine implementation PR #97: https://github.com/Proxima-Engine/proxima-engine/pull/97
- Cloud implementation PR #306: https://github.com/Agata-Proxima/Agata-proxima/pull/306
- Engine A–U map PR #98: https://github.com/Proxima-Engine/proxima-engine/pull/98
- Cloud A–U map PR #307: https://github.com/Agata-Proxima/Agata-proxima/pull/307

## Directory contents

- engine/: snapshots of the Engine PostgreSQL disposable integration runner, revised integration test, CI acceptance wiring, opt-in DynamoDB live acceptance and A–U map.
- cloud/: snapshots of Cloud target lifecycle change, API contract, PostgreSQL integration runner, Rust/production smoke workflows, A–U map and Terraform status note.
- Source maps are included in both repositories at docs/A-U-IMPLEMENTATION-CLOSEOUT-MAP.md.

## Important status

The four PRs remain draft/unmerged. Current CI did not yield a successful full validation run. Rust workspace formatting/check/test/clippy, the Cloud Go/Node/frontend test matrix, migration execution and live 13-provider acceptance still need verification. The A–U map identifies which capabilities are already merged into main and which workstreams remain incomplete.

No secrets, cloud credentials or customer database credentials are included.
