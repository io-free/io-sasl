//! The EXTERNAL mechanism ([RFC 4422 appendix A]).
//!
//! One message, no secret and no computation: the client names the
//! identity it wants to act as, or sends nothing and lets the server
//! derive it from what the outer channel already proved. That channel is
//! typically a TLS client certificate, sometimes an IPsec association or
//! a peer-credentialed unix socket.
//!
//! The mechanism transmits no credential of its own, which is the whole
//! point: it says the authentication happened somewhere else. An empty
//! authorization identity is the usual case and the one a server can
//! always answer, since it already knows who the channel belongs to.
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
//! use io_sasl::{exchange::*, rfc4422::external::*};
//!
//! let creds = SaslExternalCreds {
//!     authzid: Some("alice@localhost".into()),
//! };
//!
//! let auth = pin!(sasl_external(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! // The server accepted, so its success reply ends the exchange.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(b"alice@localhost".to_vec()));
//! answer.reply(SaslAnswer::Done);
//!
//! let PumpState::Complete(result) = auth.resume() else {
//!     panic!("expected the exchange to end");
//! };
//!
//! result.unwrap();
//! ```
//!
//! [RFC 4422 appendix A]: https://www.rfc-editor.org/rfc/rfc4422#appendix-A

use alloc::string::String;

use log::debug;
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::exchange::*;

/// Failure causes of the EXTERNAL exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslExternalError {
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL EXTERNAL failed: unexpected challenge after the authorization identity")]
    UnexpectedChallenge,
}

/// EXTERNAL mechanism credentials ([RFC 4422 appendix A]).
///
/// Carries no secret, since the outer channel is what authenticates:
/// the only thing to say is which identity to act as, and saying
/// nothing asks the server to use the one the channel proved.
///
/// [RFC 4422 appendix A]: https://www.rfc-editor.org/rfc/rfc4422#appendix-A
#[derive(Clone, Debug)]
pub struct SaslExternalCreds {
    /// The optional authorization identity, sent as UTF-8.
    pub authzid: Option<String>,
}

/// Runs the EXTERNAL mechanism: sends the authorization identity, empty
/// when there is none.
pub async fn sasl_external<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslExternalCreds,
) -> Result<(), SaslExternalError> {
    let payload = creds.authzid.unwrap_or_default();
    debug!("external authorization identity sent");

    match io.sasl_send(payload).await {
        SaslAnswer::Done => {
            debug!("external exchange completed");
            Ok(())
        }
        SaslAnswer::Input(_) => Err(SaslExternalError::UnexpectedChallenge),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::rfc4422::external::*;

    #[test]
    fn the_authorization_identity_opens_the_exchange() {
        let creds = SaslExternalCreds {
            authzid: Some("alice@localhost".to_string()),
        };

        let (sent, outcome) = run(|io| sasl_external(io, creds), [SaslAnswer::Done]);

        assert_eq!(sent, [send(b"alice@localhost")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn no_authorization_identity_sends_an_empty_payload() {
        let creds = SaslExternalCreds { authzid: None };

        let (sent, _) = run(|io| sasl_external(io, creds), []);

        assert_eq!(sent, [send(b"")]);
    }

    #[test]
    fn an_extra_challenge_is_refused() {
        let creds = SaslExternalCreds { authzid: None };

        let (_, outcome) = run(|io| sasl_external(io, creds), [input(b"")]);

        assert!(matches!(
            outcome,
            Some(Err(SaslExternalError::UnexpectedChallenge)),
        ));
    }
}
