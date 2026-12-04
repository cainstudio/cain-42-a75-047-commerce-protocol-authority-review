# CAIN-A75-047 Commerce Protocol Authority Review

**Verdict:** VERIFIED

> Recomputes a commerce session's authority: phase-specific scopes, the mandate carried only into checkout, payment limits, hash-bound phase handoffs and bounded returns. It does not talk to a merchant or payment network.

| Session | Verdict | Phases | Paid | Failed checks |
|---|---|---|---|---|
| 0 S-1 | SOUND | 3 | 179.0 |  |

## What this proves and what it does not
- Proves: the mandate was issued by the human principal with explicit limits; discovery, checkout and post-purchase each held only their own scopes and only checkout carried the mandate; each handoff is bound to the previous phase's SHA-256; every payment was to an allowlisted merchant in the mandate currency within the per-payment, total, velocity and validity limits; every refund names a paid order and stays within what was paid; and the package's claims match.
- Does not prove: that the merchant, wallet or network behaved as logged, or that the purchase was a good one. It is a record review, not an implementation of any commerce protocol.
- Verify offline: `python3 verify_offline.py run.json --pinned-key FG/ZpCZ4JYgv1qNaK+oiUja+VyypVdUV4JZPN2Hos6E=`
