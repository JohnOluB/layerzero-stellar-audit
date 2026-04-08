# LayerZero Stellar Endpoint — Codebase Map

## Architecture

endpoint → message_lib → dvn/executor → utils/common-macros

## Entry Points

- EndpointV2 — main contract users interact with
- DVN — verifies cross-chain messages (workers/dvn)
- Executor — executes verified messages

## Key Files Audited

| File                            | Purpose                                    |
| ------------------------------- | ------------------------------------------ |
| `workers/dvn/src/storage.rs`    | DVN storage definitions including UsedHash |
| `common-macros/src/storage.rs`  | Macro that generates TTL extension logic   |
| `utils/src/ttl_configurable.rs` | set_ttl_configs and freeze_ttl_configs     |

## Protocol Constraints (from docs)

- TTL-based storage — entries expire if not extended
- Immutable contracts — no upgrades post-deploy
- Soroban read limit — 200 reads per transaction
- No reentrancy — pull-mode delivery used instead

## Threat Surface Identified

- TTL expiry on security-critical persistent storage
- Admin functions with irreversible effects
- Replay protection dependent on storage that can expire
