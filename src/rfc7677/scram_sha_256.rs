//! The SCRAM-SHA-256 profile ([RFC 7677]), the one to prefer.
//!
//! The exchange, the failure type and the credentials are the family's,
//! in [`crate::rfc5802`]; this module adds the digest and the two names
//! the profile is registered under, `SCRAM-SHA-256` and
//! `SCRAM-SHA-256-PLUS`.
//!
//! # Example
//!
//! The exchange published in [RFC 7677 section 3], for the user `user`
//! with the password `pencil`. A real client draws its nonce from a
//! cryptographic source instead of hard-coding one.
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
//!     rfc7677::scram_sha_256::sasl_scram_sha_256,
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
//! let auth = pin!(sasl_scram_sha_256(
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
//! let server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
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
//! [RFC 7677]: https://www.rfc-editor.org/rfc/rfc7677
//! [RFC 7677 section 3]: https://www.rfc-editor.org/rfc/rfc7677#section-3

use io_free::{io::Io, vocab::Yields};
use sha2::Sha256;

use crate::{
    exchange::*,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions, sasl_scram},
};

/// Runs SCRAM-SHA-256, or its `-PLUS` twin when the credentials
/// carry a channel binding.
pub async fn sasl_scram_sha_256<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslScramCreds,
    opts: SaslScramOptions,
) -> Result<(), SaslScramError> {
    sasl_scram::<Sha256, V>(io, creds, opts).await
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use secrecy::SecretString;

    use crate::{rfc5801::SaslGs2ChannelBinding, rfc7677::scram_sha_256::*};

    /// The published exchange of RFC 7677 section 3, for the user
    /// "user" with the password "pencil".
    const CLIENT_NONCE: &[u8] = b"rOprNGfwEbeRWgbNEkqO";
    const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    #[test]
    fn the_exchange_matches_the_rfc_7677_test_vector() {
        let creds = SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: CLIENT_NONCE.to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let script = [input(SERVER_FIRST), input(SERVER_FINAL), SaslAnswer::Done];
        let auth = |io| sasl_scram_sha_256(io, creds, SaslScramOptions::default());
        let (sent, outcome) = run(auth, script);

        assert_eq!(sent, [send(CLIENT_FIRST), send(CLIENT_FINAL), send(b"")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }
}
