---
cairn: spec
capability: server
status: current
---

# Server

The `server` module, behind the `server` feature, is the server side of PLAIN and LOGIN: an I/O-free coroutine parsing what a client sends and asking the caller to verify the credentials. It checks no password itself.

### Requirement: Contract
`sasl_server(io, mechanism, initial_response)` SHALL run the exchange over two requests, bound together by `SaslServerIo` and gathered in the `SaslServerVocab` vocabulary: `SaslChallenge`, raw bytes the protocol base64-encodes, answered with a `SaslClientResponse` (`Response` with base64-decoded bytes, or `Cancel`), and `SaslVerify`, a `SaslServerCredentials` answered with whether it is right. It SHALL return a `SaslServerIdentity { authzid, authcid }` or a `SaslServerError`. An empty initial response SHALL be `Some(vec![])`.

### Requirement: PLAIN
PLAIN SHALL read one UTF-8 message `authzid NUL authcid NUL passwd` with exactly two NULs and a non-empty authcid and password, an empty authzid meaning none; anything else SHALL fail `Malformed`. Without an initial response it SHALL first ask an empty challenge.

### Requirement: LOGIN
LOGIN SHALL challenge `Username:` then `Password:`, an initial response standing for the username. Both answers SHALL be non-empty UTF-8, or the exchange fails `Malformed`. The authzid of LOGIN SHALL always be none.

### Requirement: Failures
A `Cancel` SHALL fail `Cancelled` and a `false` verdict SHALL fail `Rejected`. An identity SHALL only follow a `true` verdict on the credentials of the same exchange, asked exactly once.

### Requirement: Secrecy
The password SHALL travel as a `SecretString`, and neither the `Debug` output of a response or of the credentials nor the logs SHALL carry a response payload or a password.
