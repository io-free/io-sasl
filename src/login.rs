//! The LOGIN mechanism ([draft-murchison-sasl-login], never
//! standardised).
//!
//! Two cleartext prompts, username then password, each answered by one
//! response. The mechanism is obsolete but still the only one some
//! servers offer, and like PLAIN it belongs on a TLS-protected
//! connection only.
//!
//! The mechanism sees a single challenge, the password prompt. The
//! username prompt is the implicit empty challenge whose answer is the
//! initial response, exactly as [RFC 4959] defines it for SASL-IR, so
//! the protocol crate feeds only the second prompt: a server-first
//! flow answers the empty "Username:" challenge with the initial
//! response the mechanism already produced.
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
//! use io_sasl::{exchange::*, login::*};
//! use secrecy::SecretString;
//!
//! let creds = SaslLoginCreds {
//!     username: "alice".into(),
//!     password: SecretString::from("pencil"),
//! };
//!
//! let auth = pin!(sasl_login(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(b"alice".to_vec()));
//! answer.reply(SaslAnswer::Input(b"Password:".to_vec()));
//!
//! // The prompt is filler the mechanism ignores, the step alone being
//! // what matters.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(b"pencil".to_vec()));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(result) = auth.resume() else {
//!     panic!("expected the exchange to end");
//! };
//!
//! result.unwrap();
//! ```
//!
//! [draft-murchison-sasl-login]: https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login-00
//! [RFC 4959]: https://www.rfc-editor.org/rfc/rfc4959

use alloc::string::String;

use log::debug;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::exchange::*;

/// Failure causes of the LOGIN exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslLoginError {
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL LOGIN failed: unexpected challenge after the password")]
    UnexpectedChallenge,
}

/// LOGIN mechanism credentials ([draft-murchison-sasl-login]).
///
/// Legacy two-prompt cleartext scheme; also used as the credential
/// shape for protocol-level `LOGIN` commands (e.g. IMAP `LOGIN`,
/// [RFC 3501 section 6.2.3]).
///
/// [draft-murchison-sasl-login]: https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login-00
/// [RFC 3501 section 6.2.3]: https://www.rfc-editor.org/rfc/rfc3501#section-6.2.3
#[derive(Clone, Debug)]
pub struct SaslLoginCreds {
    /// The login username.
    pub username: String,
    /// The login password.
    pub password: SecretString,
}

/// Runs the LOGIN mechanism: the username, then the password at the
/// next challenge, whatever it says.
///
/// A peer ending the exchange after the username is satisfied.
pub async fn sasl_login<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslLoginCreds,
) -> Result<(), SaslLoginError> {
    debug!("login username sent");

    if let SaslAnswer::Input(_) = io.sasl_send(creds.username).await {
        debug!("login password sent");
        let password = creds.password.expose_secret().as_bytes();

        if let SaslAnswer::Input(_) = io.sasl_send(password).await {
            return Err(SaslLoginError::UnexpectedChallenge);
        }
    }

    debug!("login exchange completed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::login::*;

    #[test]
    fn the_username_goes_then_the_password() {
        let answers = [input(b"Password:"), SaslAnswer::Done];
        let (sent, outcome) = run(|io| sasl_login(io, creds()), answers);

        assert_eq!(sent, [send(b"alice"), send(b"pencil")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn a_peer_finished_after_the_username_completes_ok() {
        let (sent, outcome) = run(|io| sasl_login(io, creds()), [SaslAnswer::Done]);

        assert_eq!(sent, [send(b"alice")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn an_extra_challenge_is_refused() {
        let answers = [input(b"Password:"), input(b"Password:")];
        let (_, outcome) = run(|io| sasl_login(io, creds()), answers);

        assert!(matches!(
            outcome,
            Some(Err(SaslLoginError::UnexpectedChallenge)),
        ));
    }

    fn creds() -> SaslLoginCreds {
        SaslLoginCreds {
            username: "alice".to_string(),
            password: SecretString::from("pencil".to_string()),
        }
    }
}
