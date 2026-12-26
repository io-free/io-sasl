---
cairn: log
change: the-mechanisms-on-io-free
landed: 2026-12-25
---

# The mechanisms on io-free

Every client mechanism is an `async fn` over one request, `SaslExchange`, and the server side one over `SaslChallenge` and `SaslVerify`. `SaslCoroutine`, `SaslServer` and their yields and args are gone, reversing the ruling of 2026-12-05 that left this crate on its own contract.

Payloads, checks, their order and the errors are unchanged: io-smtp, io-imap and io-managesieve run the new coroutines with their exchange tests untouched. Two errors only a broken caller could reach are gone, a wrong answer no longer type-checking.

Capabilities moved: coroutines, mechanisms, packaging, scram, server, testing.
