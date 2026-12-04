# BatchSeal Week 4 — Plain-Text Direct Outreach Templates (30-Buyer Gate)

Use concise plain-text emails (no HTML trackers, no attachments on email 1, zero request for real banking data).

---

## Template A — US Municipal Treasurers & School Business Officials (15 Contacts)

**Subject:** June 22 Nacha Phase 2 audit evidence for ACH batches (100% offline)

Hi [First Name],

Quick question as year-end Nacha compliance reviews come up: how is [Town / School District] documenting pre-payment fraud checks for the June 22, 2026 Nacha Phase 2 rule (Subsection 2.2.4) before uploading ACH files to your bank portal?

Most municipal finance offices already have dual approval inside the bank portal, but bank portals don't catch when a single vendor's routing or account number inside a 100-line NACHA file quietly changed since last month—nor do they emit dated, offline audit receipts for state auditors or cyber-insurance renewals.

I built **BatchSeal**, a 100% local, zero-cloud pre-flight checker (Apache-2.0 core) that checks outbound NACHA files in under a second against a dual-signed, privacy-blinded payee lockfile (zero raw bank accounts stored on disk) and produces a signed audit certificate.

Would you be open to a quick 10-minute demo using 100% synthetic sample files next week? (Zero real bank data needed.) You can also test our free browser-local Nacha 2026 PAYROLL checker here: [Landing Page URL]

Best,
Sulaiman Balogun

---

## Template B — UK & US Bookkeeping / CAS Accounting Partners (15 Contacts)

**Subject:** Stopping bank-detail swaps in client Bacs / ACH batch files (zero cloud)

Hi [First Name],

Quick question for your client payment runs at [Firm Name]: when you export bulk Bacs, NatWest Bankline `.txt`, or NACHA files from Xero, Sage, or QuickBooks before upload, how do you verify that a supplier's bank details haven't quietly changed since the prior run?

With UK Bacs and mid-market APP fraud largely excluded from mandatory PSR reimbursement—and US Nacha Phase 2 requiring auditable originator controls—I built **BatchSeal**, a local-first cryptographic pre-flight gate designed for accounting practices and payroll bureaus:

- Runs 100% locally (zero client bank data uploaded to the cloud, no SaaS DPAs needed)
- Catches normal-dollar BEC account swaps, payroll mule collisions, Cyrillic lookalikes, and Xero 14-digit CSV merges
- Emits signed, offline-verifiable client audit certificates for cyber insurers and auditors

Could I show you a 10-minute synthetic-file walkthrough next week?

Best,
Sulaiman Balogun

---

## Template C — Community Bank ACH Officers (ODFIs) & Cyber-Insurance Brokers

**Subject:** Free offline verifier for client Nacha 2.2.4 / callback audit certificates

Hi [First Name],

Under Nacha Subsection 2.2.3/2.2.4 and 2026 cyber-insurance renewals, proving that small originators actually ran pre-payment account-change and callback controls—without collecting their raw vendor bank lists—is a recurring headache.

We released **BatchSeal Core** (Apache-2.0) alongside a free standalone offline verifier (`batchseal verify-cert`). Any originator can run a local pre-flight check before uploading their NACHA or Bacs batch and hand you a signed JSON/PDF receipt binding the exact SHA-256 of the payment file to their dual-signed payee lockfile—containing zero raw account numbers.

Happy to send a 90-second video and sample certificate if useful for your originator oversight or renewal checklists.

Best,
Sulaiman Balogun
