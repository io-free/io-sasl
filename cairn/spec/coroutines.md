---
cairn: spec
capability: coroutines
status: current
---

# Coroutines

Every SASL mechanism is an I/O-free coroutine over io-free: an `async fn` computing the payloads the mechanism sends and checking the ones it receives. The protocol crate running it owns the socket, the framing and the transport encoding. The request every client mechanism asks lives in the crate-root `exchange` module.

### Requirement: Mechanism shape
Each client mechanism SHALL be an `async fn sasl_<mechanism><V: Yields<SaslExchange>>(io: Io<V>, creds, ..)` returning `Result<(), Error>` with its own failure type, or `()` when it cannot fail. `SaslExchange` SHALL be the only request a client mechanism asks, so that a protocol crate runs it in a `Pump` as a layer and no application host ever sees it.

### Requirement: The exchange request
`SaslExchange` SHALL take a `SaslResponse` and reply with a `SaslAnswer`. `SaslResponse` SHALL be `Send(Vec<u8>)`, raw, not yet base64-encoded bytes, or `Wait` when the mechanism has nothing to say because the peer speaks first; its `Debug` SHALL print the length of a payload, never its bytes. An empty `Send` after the first is an acknowledgement, which a protocol whose framing already ended the exchange MAY drop instead of writing.

`SaslAnswer` SHALL be `Input(Vec<u8>)`, or `Done` when the peer ended the exchange without speaking again. `Input` SHALL be named for its role rather than for its origin: for a mechanism computing its own payloads it carries the peer's challenge, base64-decoded by the protocol crate; for a relay, what the caller's own security context produced from it.

### Requirement: Initial response
A mechanism whose first request is `Send` has an initial response (RFC 4422); one whose first request is `Wait` is server-first. Whether the protocol carries the initial response inline, and whether it should against a given server, SHALL NOT be decided here.

### Requirement: End of exchange
The mechanisms performing no mutual authentication SHALL complete `Ok(())` on `Done`. A mechanism performing mutual authentication of its own SHALL complete `Err` on `Done` whenever its verification has not run, so a protocol cannot end an exchange early by omission. A relay SHALL complete, having verified nothing and having nothing to refuse for.

### Requirement: Unexpected challenge
A mechanism computing its own payloads SHALL complete `Err` when answered with a challenge it does not expect. A relay SHALL forward input it cannot judge rather than guess that it is stray.
