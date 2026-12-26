//! The SCRAM-SHA-512 profile ([draft-melnikov-scram-sha-512]), which
//! never became an RFC.
//!
//! The exchange, the failure type and the credentials are the family's,
//! in [`crate::rfc5802`]; this module adds the digest and the two names
//! the profile is registered under, `SCRAM-SHA-512` and
//! `SCRAM-SHA-512-PLUS`. Both are in the IANA SASL mechanism registry,
//! which is what a server advertises against, so the missing RFC costs
//! interoperability nothing.
//!
//! The draft publishes no example exchange, so the one below was
//! derived from the [RFC 5802] algorithm by an implementation outside
//! this crate, checked against the published SHA-1 and SHA-256
//! exchanges first.
//!
//! # Example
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
//!     rfc5802::{SaslScramCreds, SaslScramOptions},
//!     scram_sha_512::sasl_scram_sha_512,
//! };
//! use secrecy::SecretString;
//!
//! let creds = SaslScramCreds {
//!     username: "user".into(),
//!     password: SecretString::from("pencil"),
//!     nonce: b"rOprNGfwEbeRWgbNEkqO".to_vec(),
//!     channel_binding: SaslGs2ChannelBinding::Unsupported,
//! };
//!
//! let auth = pin!(sasl_scram_sha_512(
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
//! assert_eq!(request, SaslResponse::Send(b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO".to_vec()));
//!
//! // The server extends the nonce and names its salt and iteration
//! // count; the mechanism answers with the proof it knows the password.
//! let server_first = concat!(
//!     "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,",
//!     "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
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
//! assert!(proof.starts_with(b"c=biws,r=rOprNGfwEbeRWgbNEkqO"));
//!
//! // The server proves itself in return: ending the exchange here instead
//! // would fail with ServerSignatureNotVerified.
//! let server_final = concat!(
//!     "v=ZQnYEgWQMFmmsM8aQMF0nDDCy/AgCzkwk8CmMZYcMg0v",
//!     "SVlKDanekLtifDSeVGT4+5ZxXnJq199RVG2rR7N7Zw==",
//! );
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
//! [draft-melnikov-scram-sha-512]: https://datatracker.ietf.org/doc/html/draft-melnikov-scram-sha-512
//! [RFC 5802]: https://www.rfc-editor.org/rfc/rfc5802

use io_free::{io::Io, vocab::Yields};
use sha2::Sha512;

use crate::{
    exchange::*,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions, sasl_scram},
};

/// Runs SCRAM-SHA-512, or its `-PLUS` twin when the credentials
/// carry a channel binding.
pub async fn sasl_scram_sha_512<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslScramCreds,
    opts: SaslScramOptions,
) -> Result<(), SaslScramError> {
    sasl_scram::<Sha512, V>(io, creds, opts).await
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use secrecy::SecretString;

    use crate::{rfc5801::SaslGs2ChannelBinding, scram_sha_512::*};

    /// The draft publishes no example, so this exchange was
    /// derived from the RFC 5802 algorithm by an implementation outside
    /// this crate, one that reproduces the published SHA-1 and SHA-256
    /// exchanges byte for byte. The nonces and the salt are the ones of
    /// the RFC 7677 exchange, so the two profiles differ here by their
    /// digest and by nothing else.
    const CLIENT_NONCE: &[u8] = b"rOprNGfwEbeRWgbNEkqO";
    const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CLIENT_FINAL: &str = concat!(
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,",
        "p=gMGXRcevScNtxZ6/8lQYpGtnsNAc3mGcmNomv+xnoOMw+3R2xNJdMNnzMlTN8PPC6wdp6dybEmDYXYTxwnYPJQ==",
    );
    const SERVER_FINAL: &str = concat!(
        "v=ZQnYEgWQMFmmsM8aQMF0nDDCy/AgCzkwk8CmMZYcMg0v",
        "SVlKDanekLtifDSeVGT4+5ZxXnJq199RVG2rR7N7Zw==",
    );

    #[test]
    fn the_exchange_matches_the_derived_test_vector() {
        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: CLIENT_NONCE.to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let script = [input(SERVER_FIRST), input(SERVER_FINAL), SaslAnswer::Done];
        let auth = |io| sasl_scram_sha_512(io, creds, SaslScramOptions::default());
        let (sent, outcome) = run(auth, script);

        assert_eq!(sent, [send(CLIENT_FIRST), send(CLIENT_FINAL), send(b"")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }
}
