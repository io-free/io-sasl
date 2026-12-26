---
cairn: change
id: the-mechanisms-on-io-free
status: landed
created: 2026-12-25
---

# The mechanisms on io-free

## Why

The family's libraries run on io-free: a coroutine is an `async fn` taking `Io<V>` and asking requests. io-sasl was left on its own contract (`SaslCoroutine::resume`, `SaslCoroutineState`, `SaslYield`, `SaslArg`, and `SaslServer::resume` on the server side) by a ruling of 2026-12-05, since a mechanism does no I/O. The owner reversed it on 2026-12-25: no coroutine of the first generation stays in the libraries and applications before the `coroutine-v2` branches are merged.

## What changes

- A mechanism is an `async fn` over one request, `SaslExchange`: send this response (or nothing, for a mechanism speaking second), get what the peer says next, or that it ended the exchange. `sasl_plain(io, creds)`, `sasl_login`, `sasl_external`, `sasl_anonymous`, `sasl_cram_md5`, `sasl_xoauth2`, `sasl_oauthbearer`, `sasl_gssapi`, `sasl_gs2_krb5`, `sasl_scram::<D>(io, creds, opts)` and its three profiles.
- The server side is `sasl_server(io, mechanism, initial_response)` over two requests, `SaslChallenge` and `SaslVerify`, returning the identity proved.
- The protocol crate stays the owner of the wire: it runs the mechanism in a `Pump` as a layer, answering each exchange with its own framed write and read. Nothing reaches the application's host, so no `app!` module serves these requests.
- The payloads, the checks, their order, the errors and the log lines do not change.

## What goes

`SaslCoroutine`, `SaslCoroutineState`, `SaslYield`, `SaslArg`, the mechanism structs (`SaslPlain` and the others), `SaslServer`, `SaslServerArg`, `SaslServerState`, `SaslServerError::UnexpectedArg`: a request cannot be answered out of order, so nothing is left to refuse. `SaslGssapiError::OutOfOrder` and `SaslGs2Krb5Error` go for the same reason. `SaslScramDigest` goes too: the tag a mechanism runs under is read from `Sasl::mechanism`.

## Out of scope

The features, the credentials, SASLprep, the GS2 vocabulary, the security layer types of GSSAPI. The active change gssapi-protocol-framing is not started and keeps its meaning.
