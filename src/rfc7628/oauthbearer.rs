//! The OAUTHBEARER mechanism ([RFC 7628]).
//!
//! One message made of a GS2 header naming the authorization identity,
//! then the `host`, `port` and `auth=Bearer <token>` key/value pairs,
//! separated and terminated by `%x01` control characters ([RFC 7628
//! section 3.1]). The host and port describe the server being
//! contacted and let it detect a token replayed against another
//! service.
//!
//! A rejected token is not answered by an error status: the server
//! sends a base64 JSON error as a challenge, and the client must reply
//! with a single `%x01` so the server can end the exchange ([RFC 7628
//! section 3.2.3]). The mechanism answers that challenge, then fails
//! with the JSON the server sent.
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
//! use io_sasl::{exchange::*, rfc7628::oauthbearer::*};
//! use secrecy::SecretString;
//!
//! let creds = SaslOauthbearerCreds {
//!     username: "user@example.com".into(),
//!     host: "server.example.com".into(),
//!     port: 143,
//!     token: SecretString::from("vF9dft4qmT"),
//! };
//!
//! let auth = pin!(sasl_oauthbearer(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! let SaslResponse::Send(payload) = request else {
//!     panic!("expected the token");
//! };
//!
//! assert!(payload.starts_with(b"n,a=user@example.com,\x01host=server.example.com"));
//! answer.reply(SaslAnswer::Input(br#"{"status":"401"}"#.to_vec()));
//!
//! // The server refused: its reason came as a challenge, which the
//! // mechanism acknowledges before failing with it.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(vec![0x01]));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(Err(err)) = auth.resume() else {
//!     panic!("expected the exchange to fail");
//! };
//!
//! assert!(matches!(err, SaslOauthbearerError::Rejected(_)));
//! ```
//!
//! [RFC 7628]: https://www.rfc-editor.org/rfc/rfc7628
//! [RFC 7628 section 3.1]: https://www.rfc-editor.org/rfc/rfc7628#section-3.1
//! [RFC 7628 section 3.2.3]: https://www.rfc-editor.org/rfc/rfc7628#section-3.2.3

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use log::{debug, trace};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::{exchange::*, rfc5801::escape};

/// Failure causes of the OAUTHBEARER exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslOauthbearerError {
    /// The username, the host or the token holds the `%x01` byte that
    /// separates the fields of the message.
    #[error("SASL OAUTHBEARER failed: credentials hold the 0x01 separator")]
    InvalidCreds,
    /// The server rejected the token, describing why in a JSON
    /// challenge.
    #[error("SASL OAUTHBEARER failed: server rejected the token: {0}")]
    Rejected(String),
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL OAUTHBEARER failed: unexpected challenge")]
    UnexpectedChallenge,
}

/// OAUTHBEARER mechanism credentials ([RFC 7628]).
///
/// `host` and `port` are sent verbatim in the GS2 header and should
/// match the server being contacted.
///
/// [RFC 7628]: https://www.rfc-editor.org/rfc/rfc7628
#[derive(Clone, Debug)]
pub struct SaslOauthbearerCreds {
    /// The account username.
    pub username: String,
    /// The server host, sent verbatim in the GS2 header.
    pub host: String,
    /// The server port, sent verbatim in the GS2 header.
    pub port: u16,
    /// The OAuth 2.0 access token.
    pub token: SecretString,
}

/// Runs the OAUTHBEARER mechanism.
///
/// A challenge after the token is the reason of a rejection: it is
/// acknowledged, then the peer ending the exchange, on a success as on a
/// failure, gives [`SaslOauthbearerError::Rejected`].
pub async fn sasl_oauthbearer<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslOauthbearerCreds,
) -> Result<(), SaslOauthbearerError> {
    let payload = oauthbearer_payload(&creds)?;
    debug!("oauthbearer token sent");

    let SaslAnswer::Input(json) = io.sasl_send(payload).await else {
        debug!("oauthbearer exchange completed");
        return Ok(());
    };

    let json = String::from_utf8_lossy(&json).to_string();
    debug!("oauthbearer token rejected, acknowledging the error");
    trace!("{json}");

    match io.sasl_send([0x01]).await {
        SaslAnswer::Done => Err(SaslOauthbearerError::Rejected(json)),
        SaslAnswer::Input(_) => Err(SaslOauthbearerError::UnexpectedChallenge),
    }
}

/// The GS2 header, the server and the token ([RFC 7628 section 3.1]).
///
/// [RFC 7628 section 3.1]: https://www.rfc-editor.org/rfc/rfc7628#section-3.1
fn oauthbearer_payload(creds: &SaslOauthbearerCreds) -> Result<Vec<u8>, SaslOauthbearerError> {
    let username = &creds.username;
    let host = &creds.host;
    let port = creds.port;
    let token = creds.token.expose_secret();

    let fields = [username.as_str(), host.as_str(), token];

    if fields.iter().any(|field| field.contains('\x01')) {
        return Err(SaslOauthbearerError::InvalidCreds);
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(b"n,a=");
    payload.extend_from_slice(escape(username).as_bytes());
    payload.push(b',');
    payload.push(0x01);
    payload.extend_from_slice(format!("host={host}").as_bytes());
    payload.push(0x01);
    payload.extend_from_slice(format!("port={port}").as_bytes());
    payload.push(0x01);
    payload.extend_from_slice(b"auth=Bearer ");
    payload.extend_from_slice(token.as_bytes());
    payload.push(0x01);
    payload.push(0x01);
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use crate::rfc7628::oauthbearer::*;

    #[test]
    fn the_rfc_7628_example_payload_opens_the_exchange() {
        let (sent, outcome) = run(|io| sasl_oauthbearer(io, creds()), [SaslAnswer::Done]);

        assert_eq!(
            sent,
            [send(
                b"n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmT\x01\x01",
            )],
        );
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn the_authorization_identity_is_escaped() {
        let creds = SaslOauthbearerCreds {
            username: "a=b,c@example.com".to_string(),
            ..creds()
        };

        let payload = oauthbearer_payload(&creds).unwrap();

        assert!(
            payload.starts_with(b"n,a=a=3Db=2Cc@example.com,\x01host="),
            "the header went out as {:?}",
            String::from_utf8_lossy(&payload),
        );
    }

    #[test]
    fn a_credential_holding_the_separator_is_refused() {
        let separated = [
            SaslOauthbearerCreds {
                username: "user\x01auth=Bearer other".to_string(),
                ..creds()
            },
            SaslOauthbearerCreds {
                host: "server.example.com\x01port=1".to_string(),
                ..creds()
            },
            SaslOauthbearerCreds {
                token: SecretString::from("vF9dft4qmT\x01host=other".to_string()),
                ..creds()
            },
        ];

        for creds in separated {
            let (sent, outcome) = run(|io| sasl_oauthbearer(io, creds), []);

            assert!(
                matches!(outcome, Some(Err(SaslOauthbearerError::InvalidCreds))),
                "expected InvalidCreds, got {outcome:?}"
            );
            assert!(sent.is_empty());
        }
    }

    #[test]
    fn an_error_challenge_is_acknowledged_then_fails_with_the_json() {
        let json = br#"{"status":"invalid_token","scope":"example"}"#;
        let answers = [input(json), SaslAnswer::Done];
        let (sent, outcome) = run(|io| sasl_oauthbearer(io, creds()), answers);

        assert_eq!(sent[1..], [send([0x01])]);

        let Some(Err(SaslOauthbearerError::Rejected(reported))) = outcome else {
            panic!("expected SaslOauthbearerError::Rejected, got {outcome:?}");
        };

        assert_eq!(reported.as_bytes(), json);
    }

    #[test]
    fn a_second_challenge_is_refused() {
        let answers = [input(b"{}"), input(b"{}")];
        let (_, outcome) = run(|io| sasl_oauthbearer(io, creds()), answers);

        assert!(matches!(
            outcome,
            Some(Err(SaslOauthbearerError::UnexpectedChallenge)),
        ));
    }

    fn creds() -> SaslOauthbearerCreds {
        SaslOauthbearerCreds {
            username: "user@example.com".to_string(),
            host: "server.example.com".to_string(),
            port: 143,
            token: SecretString::from("vF9dft4qmT".to_string()),
        }
    }
}
