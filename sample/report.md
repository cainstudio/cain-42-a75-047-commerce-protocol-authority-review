# Commerce Protocol Authority Review

**SKU:** CAIN-A75-047  
**Development:** #47 Universal commerce protocol  
**Product status:** DELIVERABLE  
**Engine:** `commerce_authority` (`cain_a75_engines/commerceauthority/engine.py`)  
**Profile:** `tent_purchase_and_return`  
**Generated:** 2026-11-13T03:32:40Z UTC

## Result

VERIFIED: phase scopes, mandate confinement to checkout, payment limits, hash-bound handoffs and bounded returns recomputed; 24/24 commerce-authority failure cases as expected

- **tent_purchase_and_return**: VERIFIED
- **honest_session**: SOUND
- **session_wide_grant**: UNSOUND
- **mandate_in_discovery**: UNSOUND
- **mandate_in_post_purchase**: UNSOUND
- **pay_from_post_purchase**: UNSOUND
- **merchant_not_allowed**: UNSOUND
- **over_per_payment_cap**: UNSOUND
- **over_total_cap**: UNSOUND
- **velocity_exceeded**: UNSOUND
- **wrong_currency**: UNSOUND
- **mandate_expired**: UNSOUND
- **mandate_not_from_principal**: UNSOUND
- **duplicate_order_payment**: UNSOUND
- **refund_exceeds_paid**: UNSOUND
- **return_unknown_order**: UNSOUND
- **action_outside_phase**: UNSOUND
- **action_missing_scope**: UNSOUND
- **tampered_handoff**: UNSOUND
- **phase_edited_after_handoff**: UNSOUND
- **phases_out_of_order**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the session record. It is not an implementation of any commerce protocol and does not talk to a merchant, wallet or payment network. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
