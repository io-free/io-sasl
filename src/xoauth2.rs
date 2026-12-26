//! The XOAUTH2 mechanism ([Google XOAUTH2], pre-standard).
//!
//! One message carrying `user=<username>` and `auth=Bearer <token>`,
//! separated and terminated by `%x01` control characters. It predates
//! and was superseded by OAUTHBEARER ([RFC 7628]), but Google and
//! Microsoft still speak it, so it stays.
//!
//! A rejected token is not answered by an error status: the server
//! sends a base64 JSON error as a challenge and waits for one more
//! client response before ending the exchange. Google documents that
//! response as empty, unlike OAUTHBEARER's single `%x01`, so the
//! mechanism answers the JSON challenge with an empty payload and then
//! fails with the JSON the server sent.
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
//! use io_sasl::{exchange::*, xoauth2::*};
//! use secrecy::SecretString;
//!
//! let creds = SaslXoauth2Creds {
//!     username: "alice@localhost".into(),
//!     token: SecretString::from("vF9dft4qmT"),
//! };
//!
//! let auth = pin!(sasl_xoauth2(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! let payload = b"user=alice@localhost\x01auth=Bearer vF9dft4qmT\x01\x01";
//! assert_eq!(request, SaslResponse::Send(payload.to_vec()));
//! answer.reply(SaslAnswer::Input(br#"{"status":"401"}"#.to_vec()));
//!
//! // The server refused: its reason came as a challenge, which the
//! // mechanism acknowledges before failing with it.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(Vec::new()));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(Err(err)) = auth.resume() else {
//!     panic!("expected the exchange to fail");
//! };
//!
//! assert!(matches!(err, SaslXoauth2Error::Rejected(_)));
//! ```
//!
//! [Google XOAUTH2]: https://developers.google.com/gmail/imap/xoauth2-protocol
//! [RFC 7628]: https://www.rfc-editor.org/rfc/rfc7628

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use log::{debug, trace};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::exchange::*;

/// Failure causes of the XOAUTH2 exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslXoauth2Error {
    /// The username or the token holds the `%x01` byte that separates
    /// the fields of the message.
    #[error("SASL XOAUTH2 failed: credentials hold the 0x01 separator")]
    InvalidCreds,
    /// The server rejected the token, describing why in a JSON
    /// challenge.
    #[error("SASL XOAUTH2 failed: server rejected the token: {0}")]
    Rejected(String),
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL XOAUTH2 failed: unexpected challenge")]
    UnexpectedChallenge,
}

/// XOAUTH2 mechanism credentials ([Google XOAUTH2]).
///
/// Pre-standard OAuth 2.0 SASL scheme; same shape as OAUTHBEARER minus
/// the GS2 host/port fields. Not IETF-standardised.
///
/// [Google XOAUTH2]: https://developers.google.com/gmail/imap/xoauth2-protocol
#[derive(Clone, Debug)]
pub struct SaslXoauth2Creds {
    /// The account username.
    pub username: String,
    /// The OAuth 2.0 access token.
    pub token: SecretString,
}

/// Runs the XOAUTH2 mechanism.
///
/// A challenge after the token is the reason of a rejection: it is
/// acknowledged, then the peer ending the exchange, on a success as on a
/// failure, gives [`SaslXoauth2Error::Rejected`].
pub async fn sasl_xoauth2<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslXoauth2Creds,
) -> Result<(), SaslXoauth2Error> {
    let payload = xoauth2_payload(&creds)?;
    debug!("xoauth2 token sent");

    let SaslAnswer::Input(json) = io.sasl_send(payload).await else {
        debug!("xoauth2 exchange completed");
        return Ok(());
    };

    let json = String::from_utf8_lossy(&json).to_string();
    debug!("xoauth2 token rejected, acknowledging the error");
    trace!("{json}");

    match io.sasl_send(Vec::new()).await {
        SaslAnswer::Done => Err(SaslXoauth2Error::Rejected(json)),
        SaslAnswer::Input(_) => Err(SaslXoauth2Error::UnexpectedChallenge),
    }
}

/// The message `user=<username>^Aauth=Bearer <token>^A^A`.
fn xoauth2_payload(creds: &SaslXoauth2Creds) -> Result<Vec<u8>, SaslXoauth2Error> {
    let username = &creds.username;
    let token = creds.token.expose_secret();

    if username.contains('\x01') || token.contains('\x01') {
        return Err(SaslXoauth2Error::InvalidCreds);
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(b"user=");
    payload.extend_from_slice(username.as_bytes());
    payload.push(0x01);
    payload.extend_from_slice(b"auth=Bearer ");
    payload.extend_from_slice(token.as_bytes());
    payload.push(0x01);
    payload.push(0x01);
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use crate::xoauth2::*;

    #[test]
    fn the_documented_payload_opens_the_exchange() {
        let (sent, outcome) = run(|io| sasl_xoauth2(io, creds()), [SaslAnswer::Done]);
        let payload = b"user=someuser@example.com\x01auth=Bearer vF9dft4qmT\x01\x01";

        assert_eq!(sent, [send(payload)]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn a_credential_holding_the_separator_is_refused() {
        let separated = [
            SaslXoauth2Creds {
                username: "someuser@example.com\x01auth=Bearer other".to_string(),
                ..creds()
            },
            SaslXoauth2Creds {
                token: SecretString::from("vF9dft4qmT\x01user=other".to_string()),
                ..creds()
            },
        ];

        for creds in separated {
            let (sent, outcome) = run(|io| sasl_xoauth2(io, creds), []);

            assert!(
                matches!(outcome, Some(Err(SaslXoauth2Error::InvalidCreds))),
                "expected InvalidCreds, got {outcome:?}"
            );
            assert!(sent.is_empty());
        }
    }

    #[test]
    fn an_error_challenge_is_acknowledged_then_fails_with_the_json() {
        let json = br#"{"status":"401","schemes":"bearer mac"}"#;
        let answers = [input(json), SaslAnswer::Done];
        let (sent, outcome) = run(|io| sasl_xoauth2(io, creds()), answers);

        assert_eq!(sent[1..], [send([])]);

        let Some(Err(SaslXoauth2Error::Rejected(reported))) = outcome else {
            panic!("expected SaslXoauth2Error::Rejected, got {outcome:?}");
        };

        assert_eq!(reported.as_bytes(), json);
    }

    #[test]
    fn a_second_challenge_is_refused() {
        let answers = [input(b"{}"), input(b"{}")];
        let (_, outcome) = run(|io| sasl_xoauth2(io, creds()), answers);

        assert!(matches!(
            outcome,
            Some(Err(SaslXoauth2Error::UnexpectedChallenge)),
        ));
    }

    fn creds() -> SaslXoauth2Creds {
        SaslXoauth2Creds {
            username: "someuser@example.com".to_string(),
            token: SecretString::from("vF9dft4qmT".to_string()),
        }
    }
}
