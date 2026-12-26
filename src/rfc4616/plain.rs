//! The PLAIN mechanism ([RFC 4616]).
//!
//! One message carrying `authzid NUL authcid NUL passwd`, where the
//! authorization identity is usually empty, so the payload commonly
//! starts with a NUL. The password travels in the clear, which is why
//! the mechanism belongs on a TLS-protected connection only.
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
//! use io_sasl::{exchange::*, rfc4616::plain::*};
//! use secrecy::SecretString;
//!
//! let creds = SaslPlainCreds {
//!     authzid: None,
//!     authcid: "alice".into(),
//!     passwd: SecretString::from("pencil"),
//! };
//!
//! let auth = pin!(sasl_plain(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! // The protocol crate base64-encodes the payload and writes it as its
//! // authentication command, inline or after a continuation request.
//! // The server accepted, so its success reply ends the exchange.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(b"\0alice\0pencil".to_vec()));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(result) = auth.resume() else {
//!     panic!("expected the exchange to end");
//! };
//!
//! result.unwrap();
//! ```
//!
//! [RFC 4616]: https://www.rfc-editor.org/rfc/rfc4616

use alloc::{string::String, vec::Vec};

use log::debug;
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::{
    exchange::*,
    rfc4013::{SaslPrepError, saslprep},
};

/// Failure causes of the PLAIN exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslPlainError {
    /// A credential carried a code point SASLprep prohibits, a NUL
    /// included, so it cannot be prepared and the server would read
    /// something other than what was typed.
    #[error("SASL PLAIN failed: {0}")]
    Preparation(#[from] SaslPrepError),
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL PLAIN failed: unexpected challenge after the credentials")]
    UnexpectedChallenge,
}

/// PLAIN mechanism credentials ([RFC 4616]).
///
/// Single-message scheme sending `authzid NUL authcid NUL password`;
/// `authzid` is optional.
///
/// [RFC 4616]: https://www.rfc-editor.org/rfc/rfc4616
#[derive(Clone, Debug)]
pub struct SaslPlainCreds {
    /// The optional authorization identity.
    pub authzid: Option<String>,
    /// The authentication identity.
    pub authcid: String,
    /// The password.
    pub passwd: SecretString,
}

/// Runs the PLAIN mechanism.
///
/// The three fields are prepared first ([RFC 4616 section 2]), which
/// also refuses a NUL shifting them.
///
/// [RFC 4616 section 2]: https://www.rfc-editor.org/rfc/rfc4616#section-2
pub async fn sasl_plain<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslPlainCreds,
) -> Result<(), SaslPlainError> {
    let payload = plain_payload(&creds)?;
    debug!("plain credentials sent");

    match io.sasl_send(payload).await {
        SaslAnswer::Done => {
            debug!("plain exchange completed");
            Ok(())
        }
        SaslAnswer::Input(_) => Err(SaslPlainError::UnexpectedChallenge),
    }
}

/// The message `authzid NUL authcid NUL passwd`, prepared.
fn plain_payload(creds: &SaslPlainCreds) -> Result<Vec<u8>, SaslPrepError> {
    let authzid = saslprep(creds.authzid.as_deref().unwrap_or_default())?;
    let authcid = saslprep(&creds.authcid)?;
    let passwd = Zeroizing::new(saslprep(creds.passwd.expose_secret())?);

    let mut payload = Vec::new();
    payload.extend_from_slice(authzid.as_bytes());
    payload.push(0);
    payload.extend_from_slice(authcid.as_bytes());
    payload.push(0);
    payload.extend_from_slice(passwd.as_bytes());
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::rfc4616::plain::*;

    #[test]
    fn the_nul_separated_triple_opens_the_exchange() {
        let creds = creds(Some("admin"), "alice", "pencil");
        let (sent, outcome) = run(|io| sasl_plain(io, creds), [SaslAnswer::Done]);

        assert_eq!(sent, [send(b"admin\0alice\0pencil")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn an_absent_authzid_leaves_its_field_empty() {
        let creds = creds(None, "alice", "pencil");
        let (sent, _) = run(|io| sasl_plain(io, creds), []);

        assert_eq!(sent, [send(b"\0alice\0pencil")]);
    }

    #[test]
    fn a_credential_holding_the_separator_is_refused() {
        let fields = [
            (Some("ad\0min"), "alice", "pencil"),
            (None, "ali\0ce", "pencil"),
            (None, "alice", "pen\0cil"),
        ];

        for (authzid, authcid, passwd) in fields {
            let creds = creds(authzid, authcid, passwd);
            let (sent, outcome) = run(|io| sasl_plain(io, creds), []);

            let Some(Err(SaslPlainError::Preparation(err))) = outcome else {
                panic!("expected SaslPlainError::Preparation, got {outcome:?}");
            };

            assert_eq!(err, SaslPrepError::ProhibitedCharacter('\0'));
            assert!(sent.is_empty(), "a refused credential reached the wire");
        }
    }

    /// RFC 4616 section 2: what makes a password typed with a
    /// non-breaking space match the one the server prepared.
    #[test]
    fn the_credentials_are_prepared_before_they_are_sent() {
        let creds = creds(None, "ali\u{00ad}ce", "pen\u{00a0}cil");
        let (sent, _) = run(|io| sasl_plain(io, creds), []);

        assert_eq!(sent, [send(b"\0alice\0pen cil")]);
    }

    #[test]
    fn a_credential_that_cannot_be_prepared_is_refused() {
        let creds = creds(None, "alice", "pen\u{0007}cil");
        let (_, outcome) = run(|io| sasl_plain(io, creds), []);

        assert!(matches!(outcome, Some(Err(SaslPlainError::Preparation(_))),));
    }

    #[test]
    fn an_extra_challenge_is_refused() {
        let creds = creds(None, "alice", "pencil");
        let (_, outcome) = run(|io| sasl_plain(io, creds), [input(b"")]);

        assert!(matches!(
            outcome,
            Some(Err(SaslPlainError::UnexpectedChallenge)),
        ));
    }

    fn creds(authzid: Option<&str>, authcid: &str, passwd: &str) -> SaslPlainCreds {
        SaslPlainCreds {
            authzid: authzid.map(ToString::to_string),
            authcid: authcid.to_string(),
            passwd: SecretString::from(passwd.to_string()),
        }
    }
}
