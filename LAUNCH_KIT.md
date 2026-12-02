# ProofGate launch kit

Clean-room copy for Show HN, X (`@QuantBit_Realm`), and LinkedIn. No secrets. SanFire team size is stated as 47-person.

Repository: https://github.com/realmpastai-web/proofgate  
Product: https://sanfire.in/proof.html

## (a) Show HN

**Title**

Show HN: ProofGate – fail-closed release gates and SHA-256 receipts for AI agents

**Body**

ProofGate is a zero-dependency Python 3.10+ fail-closed release gate for AI agent changes. A run is certified (`exit 0`) only when all configured deterministic gates pass: `command` (eval/test scripts + JSON metric thresholds), `json_artifact` (required keys & numeric bounds), `leak_guard` (secret/API-key + custom blocklist scanner with redaction), and `diff_scope` (max changed files + protected path guard). Anything else fails closed (`exit 1`).

There is no model API key and no network call inside the check. `python3 -m proofgate check --config proofgate.json --receipt receipt.json` hashes every sealed file and writes a canonical SHA-256 tamper-evident receipt. Change one byte of a sealed file or the receipt and `proofgate verify` rejects it.

The same engine exposes a native stdio MCP server (`proofgate_check`, `proofgate_verify_receipt`, `proofgate_init`) for Antigravity, Claude Code, Grok Build, and Cursor, plus a drop-in GitHub Action that appends the Markdown receipt to the job summary.

The core is AGPL-3.0. Hosted PR dashboards, compliance receipt archival, and a managed QA desk from SanFire (a 47-person company) sit in separate commercial `/ee` modules.

Code: https://github.com/realmpastai-web/proofgate  
Product: https://sanfire.in/proof.html

## (b) X thread — `@QuantBit_Realm`

Five posts (every post verified strictly `<= 265` characters).

**Post 1**

```
Enterprise AI eval vendors want $30K/yr—and your private prompts—just to gate CI. So we open-sourced ProofGate: a local, fail-closed release gate with SHA-256 audit receipts in pure stdlib Python.
https://github.com/realmpastai-web/proofgate
```

**Post 2**

```
60 seconds to fail-closed agent CI:
python3 -m proofgate check --config proofgate.json --receipt receipt.json
4 deterministic gates: command/metric thresholds, JSON artifact bounds, secret leak_guard, and diff_scope. Change 1 byte & verify fails.
```

**Post 3**

```
Built so coding agents actually use it: native stdio MCP server (proofgate_check, proofgate_verify_receipt, proofgate_init) for Antigravity, Claude Code, Grok Build & Cursor. Any gate failure returns isError—fail closed right inside the agent loop.
```

**Post 4**

```
Drop-in GitHub Action in one step: installs Python 3.12, runs proofgate check, and appends a Markdown SHA-256 receipt table to your job summary. Failed gate = blocked PR. Zero API keys needed.
https://github.com/realmpastai-web/proofgate
```

**Post 5**

```
AGPL-3.0 core you can self-host forever. Hosted dashboards, compliance vaults, and managed golden evals live in /ee, backed by SanFire's 47-person QA team.
Code: https://github.com/realmpastai-web/proofgate
Product: https://sanfire.in/proof.html
```

## (c) LinkedIn — founder launch

We open-sourced ProofGate today.

When AI coding agents ship PRs fast, "tests passed" is not enough—a single unverified schema drift, secret leak, or out-of-scope file edit breaks production silently. ProofGate is a local, fail-closed release gate in pure Python 3.10+ stdlib: four deterministic checks (`command` with numeric metric thresholds, `json_artifact` schema/bounds, `leak_guard` secret & policy scanning, and `diff_scope` protected-path enforcement) plus a SHA-256 tamper-evident receipt that hashes your sealed files. Change one byte after certification and `proofgate verify` rejects it.

It runs locally as a CLI, as a drop-in GitHub Action writing a Markdown receipt into your PR job summary, and as a native stdio MCP server (`proofgate_check`, `proofgate_verify_receipt`, `proofgate_init`) for Antigravity, Claude Code, Grok Build, and Cursor.

We built this at SanFire (OPC) Private Limited (47-person engineering & QA operation). The engine is AGPL-3.0 so any team can self-host it free forever; ProofGate Cloud (hosted PR dashboard, SSO, 7-year compliance receipt vault) and our managed golden-dataset QA desk live in `/ee`.

Code: https://github.com/realmpastai-web/proofgate  
Product: https://sanfire.in/proof.html
