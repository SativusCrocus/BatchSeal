# Commercial entitlement architecture

Core: free stateless inspection and CLI verification. Pro: desktop convenience, signed evidence,
guided verification and a commercial support offering when staffed. Practice: client management,
separate client keys/storage and operational reporting. All Apache-2.0 core source remains available.
No entitlement is consulted by the deterministic payment engine. Expiry never suppresses findings,
weakens trust requirements, changes a BLOCK/HOLD, or hides existing evidence.

The default dashboard is explicitly a synthetic pilot. `batchseal ui --licensed --vendor-key ...`
uses signed v2 entitlements to gate Practice client provisioning, restore and enrolment. Pro entitlements gate single-vault desktop enrolment and creation of new signed certificates;
Core preflight still returns every finding when certificate creation is unavailable. Existing
client inspection, verification, incident notes, backup and evidence access remain available after
expiry. This is a commercial convenience boundary, not DRM against a machine owner modifying code.
Single-vault CLI workflows remain in the open core. No paid support availability is asserted.

## Offline lifecycle

`batchseal license --state-dir ./licensing` creates a random 32-hex installation ID and reports
Core status. Supply that ID through the future commercial fulfilment channel, never payment files.
A separately held vendor Ed25519 key signs `batchseal.entitlement.v2`: licence ID, installation ID,
PRO/PRACTICE tier, monotonically increasing serial, issue/expiry/grace/refresh timestamps.
The trusted vendor public key comes from an independent distribution channel, never the licence.

`batchseal license --state-dir ./licensing --vendor-key /trusted/vendor-public.txt --activate licence.json`
activates or renews. Grace cannot exceed 30 days after expiry and the offline refresh window cannot
exceed 30 days after issue. Renewal requires a newer signed serial. Revocation import uses a signed
`batchseal.revocations.v1` document with increasing sequence and a cumulative deny list:
`batchseal license ... --revocations revoked.json`. Refund/cancellation policy must specify which
future entitlements to issue or revoke. Previously imported revoked IDs cannot be silently restored
by a renewal token; a new contract/ID requires commercial approval.

Offline devices cannot learn a new revocation until its signed list is imported or their offline
window expires. `last_seen` detects backward wall-clock movement relative to local activation state;
whole-state rollback/deletion by the OS owner remains possible. Device count enforcement and payment
confirmation belong at the fulfilment issuer. The client cannot enforce global device quotas offline.
Legacy v1 trial/grace helpers remain for compatibility tests, are bounded and refuse trial overwrite,
and are not trusted by licensed desktop mode.

## Freemius boundary

`batchseal/licensing/provider.py` constructs the documented App activation request only:
POST `https://api.freemius.com/v1/products/{product_id}/licenses/activate.json` with `uid`,
`license_key` and generic `title`. No hostname, client name, payee, account or payment bytes are sent.
There is deliberately no transport or merchant secret in the desktop/inspector. A provider response
never directly grants a signed offline entitlement; a separately authenticated fulfilment issuer
must validate the merchant product, plan, payment/refund state and device allocation first.

Official reference, reviewed 2026-12-09:
[Freemius App activation](https://freemius.com/help/documentation/saas/integrating-license-key-activation/).
Freemius supports App licensing, but suitability for BatchSeal remains contingent on actual merchant
approval, contract/tax review, private support and tested offline fulfilment. No sale was performed.

Unit tests use visibly synthetic IDs and fixtures for success-shape, expiry/error, tampering, replay,
wrong-device, grace, renewal, revocation and clock rollback. They are contract tests, not a Freemius
sandbox purchase. Live checkout remains false in both provider code and the hosted interest page.
Do not enable it until real sandbox purchase/refund/renewal testing and explicit commercial approval.
## Unavailable local commercial state

Unreadable, malformed, locked or unwritable licence state grants only Core inspection and
verification. Desktop verification still returns its full security findings; paid provisioning
and new signed evidence remain unavailable. Status reports
`LICENSE_STATE_UNAVAILABLE_REVIEW_REQUIRED`. Existing licence state is not reset or discarded:
investigate filesystem/lock health and restore an authentic state backup before reactivation.
Never delete the state or a live writer's lock to bypass serial or revocation controls.

