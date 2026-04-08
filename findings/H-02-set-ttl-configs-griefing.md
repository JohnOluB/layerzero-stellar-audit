DVN admin can permanently disable all persistent TTL extension via set_ttl_configs(None, None), causing all state including UsedHash to expire

Links to root cause

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/utils/src/ttl_configurable.rs#L120-L133

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/utils/src/ttl_configurable.rs#L143-L149

Vulnerability details

## Finding description and impact

`set_ttl_configs` accepts `None` for both `instance` and `persistent` parameters, which calls `set_or_remove_persistent(env, None)` — silently removing the TTL config entirely. Once removed, `extend_persistent_ttl` returns early with no extension, meaning every persistent storage entry in the DVN (including `UsedHash`, `DstConfig`, signers, threshold) will expire at its current TTL with no renewal.

An admin can then call `freeze_ttl_configs` immediately after, permanently locking the contract into a state where TTL extension is disabled forever. Since the DVN is immutable,this cannot be reversed — all persistent state will eventually expire, destroying the DVN.

Impact: complete and permanent loss of DVN functionality. All replay protection, signer state, and destination configs expire. The DVN can never be recovered.

## Recommended mitigation steps

Disallow `None` for persistent TTL config if the contract holds security-critical persistent storage. At minimum, `freeze_ttl_configs` should reject a freeze when the current persistent config is `None`, preventing an irrecoverable broken state.

## References

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/utils/src/ttl_configurable.rs#L120-L133

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/utils/src/ttl_configurable.rs#L143-L149

Proof of Concept
The attack requires two admin calls in sequence. No exploit contract needed — the vulnerability is in the contract's own privileged interface.

Step 1 — Remove TTL configs
rust// Admin calls set_ttl_configs with None for both params
client.set_ttl_configs(&None::<TtlConfig>, &None::<TtlConfig>);
Internally this hits set_or_remove_persistent(env, None) which calls env.storage().persistent().remove(&StorageKey::TtlConfig) — the config entry is silently deleted, not zeroed.

Step 2 — Freeze the broken state permanently
rustclient.freeze_ttl_configs();
After this call, is_ttl_configs_frozen returns true forever. The check at the top of set_ttl_configs will revert any future attempt to restore the config.

Step 3 — Observe extend_persistent_ttl becomes a no-op
With no persistent config stored, every call to extend_persistent_ttl hits the early return:
rustlet Some(config) = get_persistent_ttl_config(env) else { return };
// ^ returns None after step 1 — function exits immediately, no TTL extended

Step 4 — State expires across the entire DVN
All persistent entries now coast on their existing TTL with no renewal:
EntryEffect after expiryUsedHashReplay protection disabled (Finding #1 amplified)DstConfigDVN rejects all verifications for that dst chainSigners / ThresholdMultisig state gone — no valid quorum possibleAdminAdmin entry expires — contract becomes ownerless

At ~5s/ledger, all entries expire within ~30 days. At that point the DVN is permanently dead — immutability means no upgrade, no fix, no recovery.
Net result: A single compromised or malicious admin can brick the entire DVN with two transactions, with no on-chain recovery path.
