# Changelog

All notable changes to this project are documented here.

## [Security release] – 2026-12-16

### Security

Fixed an unauthenticated payment-callback forgery in the PayerURL notify
handler (`payerurl_res.php`). **Severity: Medium (CVSS 5.3).**

**Reported by:** Naoki Kawahigashi (via the WPScan vulnerability disclosure
program).

#### The problem

The payment callback verified the incoming signature against the gateway's
stored Public Key and Secret Key without first checking that those settings
had actually been configured. Both settings are empty until the merchant
saves their API credentials, and the gateway does not need to be enabled.

On a store where the credentials had never been saved, the callback computed
its HMAC with an empty secret key and (because the public-key comparison was
commented out) accepted any public key. An unauthenticated visitor could
therefore sign a callback with an empty key and:

- mark any unpaid order as paid — including orders placed with other payment
  methods — by sending `status_code=200`; or
- cancel any existing order, including paid orders belonging to other
  customers, by sending a non-`200` status code.

This matches the issue confirmed in the WooCommerce build of the gateway
(`payerurl-crypto-currency-payment-gateway-for-woocommerce`, v1.8.9); the DHRU
Fusion handler in this repository shared the same signature-verification flaw.

#### The fix

`payerurl_res.php` was rewritten so that it:

- **Rejects every request while either credential is unset** (`HTTP 403`,
  status `2030`), instead of verifying against empty values.
- Verifies the Public Key with a constant-time `hash_equals()` comparison
  (the comparison is no longer commented out).
- Verifies the HMAC-SHA256 signature with `hash_equals()`.
- **Never cancels an order from a callback.** A non-`200` status is logged
  only; it can no longer transition a paid order to cancelled.
- Ignores a `transaction_id` that has already been processed (replay
  protection).
- Only credits an order through the hook once the invoice lookup
  (`payerurl_get_invoice()`) confirms the invoice is **unpaid, placed with
  this gateway, and for at least its total**. See the follow-up note below.
- Logs without secrets, signatures or raw POST data, outside the web root.

`payerurl.php` was also hardened: it refuses to create a payment when the API
keys are not configured, sends a fixed `cancel_url` instead of echoing
`REQUEST_URI`, and only renders a "Pay Now" link when the redirect target is
an `https` URL on `payerurl.com`.

#### Follow-up for integrators

`payerurl_get_invoice()` is currently a stub that returns `null`, so the
"this gateway / unpaid / sufficient amount" invoice checks are **skipped with
a warning** until it is wired to the DHRU Fusion invoice table. The signature,
credential and duplicate-transaction checks fully close the reported forgery
on their own, but integrators should connect `payerurl_get_invoice()` to
restore the per-invoice ownership and amount checks.

### Verified

- The pre-fix handler accepted an empty-key forged callback (auth bypass
  confirmed against the previous `payerurl_res.php`).
- The current handler rejects the same forged callback (`2030`) whether the
  gateway credentials are set or unset, and still accepts a genuinely signed
  callback.
- Live payment creation against the PayerURL API succeeds with configured
  credentials (`POST /api/payment` → `200`, valid `payerurl.com` checkout URL).
