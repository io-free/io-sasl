//! The CRAM-MD5 mechanism ([RFC 2195]).
//!
//! The one mechanism here the server speaks first in. It sends a
//! challenge, conventionally a message-id built from a timestamp and
//! the server name, and the client answers with its username, a space,
//! and the HMAC-MD5 of that challenge keyed by its shared secret, in
//! lowercase hexadecimal. The secret never travels, and a challenge
//! carrying a timestamp cannot be replayed against the same server
//! twice.
//!
//! It is a legacy mechanism kept for servers that offer nothing better,
//! which is why it sits behind the `cram-md5` cargo feature. Two
//! reasons to prefer anything else: the server has to store a
//! plaintext-equivalent secret to compute the same HMAC, and MD5 is
//! long past retirement, even though HMAC-MD5 is not broken by the
//! collision attacks that killed the bare hash.
//!
//! Being server-first is what a protocol crate has to notice: the
//! mechanism first asks [`SaslResponse::Wait`], so there is no initial
//! response to inline
//! and the authentication command goes out bare.
//!
//! # Example
//!
//! The exchange published in [RFC 2195 section 2], for the user `tim`
//! with the secret `tanstaaftanstaaf`.
//!
//! ```rust
//! use core::pin::pin;
//!
//! use io_free::{
//!     buffer::ReadBufferNone,
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_sasl::{exchange::*, rfc2195::cram_md5::*};
//! use secrecy::SecretString;
//!
//! let creds = SaslCramMd5Creds {
//!     username: "tim".into(),
//!     secret: SecretString::from("tanstaaftanstaaf"),
//! };
//!
//! let auth = pin!(sasl_cram_md5(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! // Server-first: nothing to say until the challenge arrives.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Wait);
//! let challenge = b"<1896.697170952@postoffice.reston.mci.net>";
//! answer.reply(SaslAnswer::Input(challenge.to_vec()));
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! let digest = b"tim b913a602c7eda7a495b4e6e7334d3890";
//! assert_eq!(request, SaslResponse::Send(digest.to_vec()));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(result) = auth.resume() else {
//!     panic!("expected the exchange to end");
//! };
//!
//! result.unwrap();
//! ```
//!
//! [RFC 2195]: https://www.rfc-editor.org/rfc/rfc2195
//! [RFC 2195 section 2]: https://www.rfc-editor.org/rfc/rfc2195#section-2

use alloc::{format, string::String};

use hmac::{Hmac, KeyInit, Mac};
use log::debug;
use md5::Md5;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::exchange::*;

/// Failure causes of the CRAM-MD5 exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslCramMd5Error {
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL CRAM-MD5 failed: unexpected challenge after the keyed digest")]
    UnexpectedChallenge,
}

/// CRAM-MD5 mechanism credentials ([RFC 2195]).
///
/// The secret keys an HMAC rather than travelling, but the server holds
/// it in a form it can key the same HMAC with, so it is as sensitive as
/// a password and rather more exposed.
///
/// [RFC 2195]: https://www.rfc-editor.org/rfc/rfc2195
#[derive(Clone, Debug)]
pub struct SaslCramMd5Creds {
    /// The account username.
    pub username: String,
    /// The shared secret keying the digest.
    pub secret: SecretString,
}

/// Runs the CRAM-MD5 mechanism, the only server-first one here: it
/// waits for the challenge, then sends the digest keyed on it.
///
/// A peer ending the exchange without a challenge is satisfied.
pub async fn sasl_cram_md5<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslCramMd5Creds,
) -> Result<(), SaslCramMd5Error> {
    debug!("cram-md5 awaiting the server challenge");

    if let SaslAnswer::Input(challenge) = io.sasl_exchange(SaslResponse::Wait).await {
        let response = keyed_digest(&creds, &challenge);
        debug!("cram-md5 keyed digest sent");

        if let SaslAnswer::Input(_) = io.sasl_send(response).await {
            return Err(SaslCramMd5Error::UnexpectedChallenge);
        }
    }

    debug!("cram-md5 exchange completed");
    Ok(())
}

/// The response to a challenge: the username, a space, and the keyed
/// digest in lowercase hexadecimal.
fn keyed_digest(creds: &SaslCramMd5Creds, challenge: &[u8]) -> String {
    let secret = creds.secret.expose_secret().as_bytes();

    let mut mac = Hmac::<Md5>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(challenge);

    let mut response = format!("{} ", creds.username);

    for byte in mac.finalize().into_bytes() {
        response.push_str(&format!("{byte:02x}"));
    }

    response
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::rfc2195::cram_md5::*;

    /// The published exchange of RFC 2195 section 2.
    const CHALLENGE: &[u8] = b"<1896.697170952@postoffice.reston.mci.net>";
    const RESPONSE: &[u8] = b"tim b913a602c7eda7a495b4e6e7334d3890";

    #[test]
    fn the_exchange_matches_the_rfc_2195_test_vector() {
        let answers = [input(CHALLENGE), SaslAnswer::Done];
        let (sent, outcome) = run(|io| sasl_cram_md5(io, creds()), answers);

        assert_eq!(sent, [SaslResponse::Wait, send(RESPONSE)]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn a_peer_finished_without_a_challenge_completes_ok() {
        let (sent, outcome) = run(|io| sasl_cram_md5(io, creds()), [SaslAnswer::Done]);

        assert_eq!(sent, [SaslResponse::Wait]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn an_extra_challenge_is_refused() {
        let answers = [input(CHALLENGE), input(CHALLENGE)];
        let (_, outcome) = run(|io| sasl_cram_md5(io, creds()), answers);

        assert!(matches!(
            outcome,
            Some(Err(SaslCramMd5Error::UnexpectedChallenge)),
        ));
    }

    fn creds() -> SaslCramMd5Creds {
        SaslCramMd5Creds {
            username: "tim".to_string(),
            secret: SecretString::from("tanstaaftanstaaf".to_string()),
        }
    }
}
