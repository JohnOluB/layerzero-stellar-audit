DVN UsedHash persistent storage expires, enabling replay attacks on signed verification payloads

Links to root cause

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/workers/dvn/src/storage.rs#L22-L25

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/common-macros/src/storage.rs#L125

Vulnerability details

## Finding description and impact

`UsedHash` entries in the DVN are stored as `#[persistent(bool)]` with `#[default(false)]`.
The auto-TTL extension in `common-macros/src/storage.rs` only fires on `is_some()` reads —
expired entries return `None` (defaulting to `false`), so no TTL extension occurs and the
entry is indistinguishable from "never used."

After ~30 days (the default TTL config), a previously consumed hash expires. An attacker
who captured a valid signed `TransactionAuthData` can replay it: the `used_hash` check
passes (reads `false`), and `verify_signatures` passes (signatures are still cryptographically
valid). This breaks the stated invariant: "DVN cannot suffer a replay attack."

Since the DVN is immutable post-deployment, this cannot be patched.

## Recommended mitigation steps

Use `Instance` or `Temporary` storage for `UsedHash` with an explicit bounded TTL tied to
the `expiration` field in `TransactionAuthData` — entries only need to live until the
payload's own expiration window closes. Alternatively, extend TTL unconditionally on write
regardless of whether the entry already exists.

## References

- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/workers/dvn/src/storage.rs#L22-L25
- https://github.com/code-423n4/2026-04-layerzero/blob/6b7b79281a84949b20f65046b6fdbc377e79caa3/contracts/protocol/stellar/contracts/common-macros/src/storage.rs#L125


Proof of concept
Step 1 — Attacker observes a valid verification on-chain
Any past verify call emits the TransactionAuthData payload publicly. Attacker captures it — no privileged access needed.

Step 2 — UsedHash is stored but TTL extension is broken
When the original verify call executes, UsedHash is written:
rustUsedHash { hash }.set(env, &true);
The macro generates a ttl_on_get hook, but it only fires on is_some():
rustlet ttl_on_get = extend_ttl.as_ref().map(|call| quote! {
if value.is_some() { #call }
});
Once the entry expires, reads return None → default false. The TTL extension never triggers on an expired entry — there's nothing to extend.

Step 3 — Wait ~518,400 ledgers (~30 days at 5s/ledger)
The entry silently expires. No transaction needed. No event emitted.

Step 4 — Replay the identical payload
rust// Attacker replays the exact same TransactionAuthData from Step 1
client.verify(&captured_transaction_auth_data);
Inside verify:
rustlet used = UsedHash { hash }.get(env);
// ^ expired entry returns None → defaults to false
// check passes as if hash was never seen

Step 5 — verify_signatures passes
rustverify_signatures(env, &auth_data, &signers, threshold);
// ^ signatures are still cryptographically valid — they haven't changed
// DVN accepts the duplicate verification

Net result: The stated invariant — "DVN cannot suffer a replay attack" — is broken with zero privileged access, just patience and a captured payload.
