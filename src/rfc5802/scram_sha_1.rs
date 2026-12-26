//! The SCRAM-SHA-1 profile ([RFC 5802]), the original one.
//!
//! The exchange, the failure type and the credentials are the family's,
//! in [`crate::rfc5802`]; this module adds the digest and the two names
//! the profile is registered under, `SCRAM-SHA-1` and
//! `SCRAM-SHA-1-PLUS`.
//!
//! SHA-1 is broken for collision resistance, which SCRAM does not rest
//! on: the exchange uses HMAC-SHA-1 and PBKDF2-HMAC-SHA-1, neither of
//! which the published collisions break. It is still the weakest
//! profile of the three and exists for servers that never enabled
//! another, which is why it sits behind its own `scram-sha-1` cargo
//! feature rather than in the default set.
//!
//! # Example
//!
//! The exchange published in [RFC 5802 section 5], for the user `user`
//! with the password `pencil`.
//!
//! ```rust
//! use core::pin::pin;
//!
//! use io_free::{
//!     buffer::ReadBufferNone,
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_sasl::{
//!     exchange::*,
//!     rfc5801::SaslGs2ChannelBinding,
//!     rfc5802::{SaslScramCreds, SaslScramOptions, scram_sha_1::sasl_scram_sha_1},
//! };
//! use secrecy::SecretString;
//!
//! let creds = SaslScramCreds {
//!     username: "user".into(),
//!     password: SecretString::from("pencil"),
//!     nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
//!     channel_binding: SaslGs2ChannelBinding::Unsupported,
//! };
//!
//! let auth = pin!(sasl_scram_sha_1(
//!     Io::<SaslExchange>::new(),
//!     creds,
//!     SaslScramOptions::default(),
//! ));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(b"n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL".to_vec()));
//!
//! // The server extends the nonce and names its salt and iteration
//! // count; the mechanism answers with the proof it knows the password.
//! let server_first = concat!(
//!     "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,",
//!     "s=QSXCR+Q6sek8bf92,i=4096",
//! );
//! answer.reply(SaslAnswer::Input(server_first.into()));
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! let SaslResponse::Send(proof) = request else {
//!     panic!("expected the client-final-message");
//! };
//!
//! assert!(proof.ends_with(b"p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="));
//!
//! // The server proves itself in return: ending the exchange here instead
//! // would fail with ServerSignatureNotVerified.
//! let server_final = "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=";
//! answer.reply(SaslAnswer::Input(server_final.into()));
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(Vec::new()));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(result) = auth.resume() else {
//!     panic!("expected the exchange to end");
//! };
//!
//! result.unwrap();
//! ```
//!
//! [RFC 5802]: https://www.rfc-editor.org/rfc/rfc5802
//! [RFC 5802 section 5]: https://www.rfc-editor.org/rfc/rfc5802#section-5

use io_free::{io::Io, vocab::Yields};
use sha1::Sha1;

use crate::{
    exchange::*,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions, sasl_scram},
};

/// Runs SCRAM-SHA-1, or its `-PLUS` twin when the credentials
/// carry a channel binding.
pub async fn sasl_scram_sha_1<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslScramCreds,
    opts: SaslScramOptions,
) -> Result<(), SaslScramError> {
    sasl_scram::<Sha1, V>(io, creds, opts).await
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use secrecy::SecretString;

    use crate::{rfc5801::SaslGs2ChannelBinding, rfc5802::scram_sha_1::*};

    /// The published exchange of RFC 5802 section 5, for the user
    /// "user" with the password "pencil".
    const CLIENT_NONCE: &[u8] = b"fyko+d2lbbFgONRv9qkxdawL";
    const CLIENT_FIRST: &str = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL";
    const SERVER_FIRST: &str =
        "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";
    const CLIENT_FINAL: &str =
        "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=";
    const SERVER_FINAL: &str = "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=";

    #[test]
    fn the_exchange_matches_the_rfc_5802_test_vector() {
        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: CLIENT_NONCE.to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let script = [input(SERVER_FIRST), input(SERVER_FINAL), SaslAnswer::Done];
        let auth = |io| sasl_scram_sha_1(io, creds, SaslScramOptions::default());
        let (sent, outcome) = run(auth, script);

        assert_eq!(sent, [send(CLIENT_FIRST), send(CLIENT_FINAL), send(b"")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }
}
