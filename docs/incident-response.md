# Incident response

Owner: pilot organisation designates a named incident lead before deployment.

On a BLOCK, unexplained beneficiary change, stale checkpoint, unexpected key rotation or
suspected local compromise: stop payment release in the existing banking process. Preserve
the original file bytes in approved local incident storage and record their SHA-256, client,
registry head, checkpoint source, rule IDs, tool version and time. Do not send financial data
to public issues or support. BatchSeal cannot recall transfers or freeze a bank account.

Use independent contact details to confirm beneficiary changes. Do not trust contact details
from the suspect message/file. If money may have moved, use the organisation's established bank
incident channel and response procedure. The incident lead decides reporting/escalation obligations
with qualified advisers; this document does not assert regulatory reporting rules or deadlines.

For host/key compromise, isolate the device under the incident plan, preserve evidence, inspect
external checkpoints, and recover on a clean device. Rotate the affected Maker/Approver using
Recovery plus the surviving key only after investigation. If Recovery or both roles are compromised,
establish new independent identities and re-enrol approved beneficiaries; do not silently reset trust.

Record investigation notes separately from immutable signed decisions. A note never converts
HOLD/BLOCK into PASS. Run a new verification after corrective action. Close the incident only after
independent confirmation and a tested recovery; retain relevant evidence under the agreed schedule.
