# Publisher and Signing-Key Revocation Runbook (`sdk/registry`)

The registry models two immediate revocation paths backed by code and tests:

- **Publisher revocation**: `Registry::revoke_publisher(publisher, reason)` marks the publisher
  refused and records a `RevocationRecord { sequence, publisher, target: RevocationTarget::Publisher,
  reason }`.
- **Signing-key revocation**: `Registry::revoke_key(publisher, key_id, reason)` marks one key
  refused and records `target: RevocationTarget::SigningKey(key_id)`.

Revocations append to `Registry::revocation_log()` with a monotonic sequence starting at 1. Reasons
must be 1..=96 printable ASCII bytes; invalid reasons return `InvalidReason`. Repeating an already
revoked publisher or key returns `AlreadyRevoked`; unknown publishers/keys return
`UnknownPublisher`/`KeyNotFound`.

## Effects at Each Boundary

| Boundary | API | Revoked publisher | Revoked signing key |
| --- | --- | --- | --- |
| New publish | `Registry::publish` | `PublisherRevoked` | `SigningKeyRevoked` when the signature matches a revoked key |
| Registry release check | `Registry::verify_for_use` | `PublisherRevoked` | `SigningKeyRevoked` for releases signed by the revoked key |
| Fresh install | `Consumer::install` | Rejected via `verify_for_use` | Rejected via `verify_for_use` |
| Update | `Consumer::update` | Rejected via `verify_for_use`, even for releases accepted before revocation | Rejected if the candidate release was signed by the revoked key |
| Marketplace | `Marketplace::listings` / `search` / `skill_listings` | Listing hidden | Listing hidden |
| Audit | `Registry::revocation_log` | Record appended | Record appended |

All failure paths leave registry/consumer state unchanged. Revocation does not delete an already
installed local artifact; the consumer retains its installed record at the previous version and
state. Operators should quarantine/remove the local package separately when policy requires it.

## Key Rotation Before Revocation

`revoke_key` refuses to revoke the last active signing key (`LastSigningKey`) so a live publisher
cannot be stranded accidentally. Rotate first:

1. `add_publisher_key(publisher, new_key)` returns the new key id. Duplicate keys return
   `KeyExists`; revoked publishers return `PublisherRevoked`; unknown publishers return
   `UnknownPublisher`.
2. Publish the next release signed with the new key (version must increase; schema rules still
   apply).
3. `revoke_key(publisher, old_key_id, reason)`. Existing releases signed by the old key can no
   longer be installed/updated, while releases signed by the new key remain usable.
4. To retire an entire publisher identity, use `revoke_publisher(publisher, reason)` instead; this
   blocks all keys and releases regardless of key rotation.

## Procedure

1. Identify the affected publisher id or key id (`Release::signing_key_id()` on accepted releases
   and listing `signing_key_id` in marketplace output).
2. Choose scope:
   - Single key compromised but publisher still trusted and a replacement key is available: add the
     replacement key, publish the next release with it, then `revoke_key` the old key.
   - Publisher identity compromised, or no safe replacement key exists: call `revoke_publisher` with
     the publisher id.
3. Verify `is_publisher_revoked` / `is_signing_key_revoked`, inspect the returned `RevocationRecord`
   and `revocation_log()` tail, and confirm marketplace searches omit the publisher/package.
4. Confirm negative checks in tests or conformance: `revoked_publisher_cannot_publish_or_update` and
   `revoked_signing_key_and_rotation` in `ConformanceKit::run` must pass. New publishes/fresh
   installs/updates must return `PublisherRevoked` or `SigningKeyRevoked`.
5. Record the revocation reason, sequence, affected publisher/key id, and verification evidence in
   incident notes. Do not re-use revoked keys or publish a replacement under a revoked publisher.

## Limits

The revocation log is in-memory and ordered for deterministic verification; there is no network
propagation, CRL distribution, or durable backing store in this Release 4 fixture model. Already
installed consumer copies are not automatically uninstalled. Test keys in
`fixtures/test_keys.json` are throwaway fixture material and must never be used for real system
authority.
