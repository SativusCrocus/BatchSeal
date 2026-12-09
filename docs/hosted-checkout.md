# Hosted checkout boundary

The browser inspector has no network connection permissions and contains no payment SDK or telemetry. The separate `web_inspector/pro.html` page has a public GitHub interest fallback (no personal contact details or payment data). It does not accept payments until checkout and fulfilment are explicitly enabled.

## Setup

1. In the Freemius developer dashboard, create an App product for BatchSeal. Configure the approved annual plan, currency, commercial terms and customer support details.
2. Use the plan's **Get Checkout** action to obtain a sandbox link. Test a sandbox purchase, receipt, cancellation/refund behaviour, entitlement delivery and renewal. Never publish a sandbox token or API secret.
3. Decide how to deliver the paid package and support. Signed v2 offline activation, renewal and revocation import are implemented (see licensing.md); there is no live Freemius transport or merchant purchase fulfilment. Keep checkout disabled until this works. No payment-file data should enter licensing or support workflows.
4. After confirming fulfilment and actual plan terms, set `FREEMIUS_CHECKOUT_URL` in `web_inspector/pro.html` to the real HTTPS hosted production checkout for this product and set `CHECKOUT_READY = true`. Update the copy to reflect the live offer accurately. No embedded payment SDK is needed.
5. Recompute the exact script SHA-256 pins in `web_inspector/vercel.json`; keep `connect-src 'none'`. Rebuild `SHA256SUMS.txt`, deploy only the inspector directory and verify the flow in a browser.

Official documentation: https://freemius.com/help/documentation/getting-started/making-your-first-sale/

This is an early-stage security prototype. Use synthetic payment samples only.
