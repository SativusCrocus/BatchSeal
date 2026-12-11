# Pilot deployment and independent audit checklist

- [ ] Review the exact branch commit, CI results, dependency audit, SBOM and artifact checksums.
- [ ] Independent reviewer assesses the cryptographic protocol, trust lifecycle and threat model.
- [ ] Validate ten parser profiles against authorised specifications and bank-approved test data.
- [ ] Verify UK modulus exceptions/substitution tables; current helper is not full conformance.
- [ ] Demonstrate PASS, new-payee HOLD, account-swap BLOCK, malformed-file BLOCK, stale pin BLOCK.
- [ ] Try registry replacement, rollback, old proposal replay, signer substitution and cross-client context.
- [ ] Exercise Maker/Approver rotation, interrupted rotation repair and legacy HMAC recovery limits.
- [ ] Test encrypted backup restore from a different machine with current independent checkpoint.
- [ ] Test macOS ARM64/M4, Intel wheel install, Windows 11 and supported Linux distributions.
- [ ] Confirm no remote requests from payment workflows and no raw file/account data in logs/history.
- [ ] Confirm customer retention schedule, access controls, support route and incident ownership.
- [ ] Commission browser/API penetration testing including local symlink races and resource exhaustion.
- [ ] Obtain code-signing certificates; verify Developer ID/notarisation and Authenticode separately.
- [ ] Configure real merchant product, vendor signing key custody and fulfilment; test genuine sandbox
      purchase, renewal, cancellation, refund, revocation, device replacement and offline expiry.
- [ ] Review commercial terms, privacy documentation and support obligations with qualified advisers.
- [ ] Obtain explicit production-release approval. Do not infer approval from this checklist or CI.

No FCA approval, bank certification, GDPR compliance, insurance eligibility or regulatory
permission is claimed. A synthetic pilot is not certification or acceptance for live payments.
