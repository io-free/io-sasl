---
cairn: delta
change: the-mechanisms-on-io-free
---

## MODIFIED Requirements

- coroutines: every requirement, the resume contract giving way to the `SaslExchange` request (Mechanism shape, The exchange request, Initial response, End of exchange, Unexpected challenge).
- server: every requirement, the state machine giving way to `sasl_server` over `SaslChallenge` and `SaslVerify`.
- mechanisms: naming, and how each mechanism opens and ends.
- scram: the nonce refusal and the name reported.
- testing: Contract properties, Vocabulary sweep, Fuzz targets.
- packaging: what `client` gates.

## REMOVED Requirements

- coroutines: State naming.
