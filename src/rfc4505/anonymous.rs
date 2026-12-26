//! The ANONYMOUS mechanism ([RFC 4505]).
//!
//! One message, no secret: the client sends an optional trace token
//! the server may log, and the server ends the exchange. The token is
//! UTF-8 and at most 255 characters, and an absent token is sent as an
//! empty response.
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
//! use io_sasl::{exchange::*, rfc4505::anonymous::*};
//!
//! let creds = SaslAnonymousCreds {
//!     message: Some("alice@localhost".into()),
//! };
//!
//! let auth = pin!(sasl_anonymous(Io::<SaslExchange>::new(), creds));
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
//! [RFC 4505]: https://www.rfc-editor.org/rfc/rfc4505

use alloc::string::String;

use log::debug;
use thiserror::Error;

use io_free::{io::Io, vocab::Yields};

use crate::exchange::*;

/// Failure causes of the ANONYMOUS exchange.
#[derive(Clone, Debug, Error)]
pub enum SaslAnonymousError {
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL ANONYMOUS failed: unexpected challenge after the trace token")]
    UnexpectedChallenge,
}

/// ANONYMOUS mechanism credentials ([RFC 4505]).
///
/// Carries an optional trace token (typically an email-like string the
/// server can log); no secrets.
///
/// [RFC 4505]: https://www.rfc-editor.org/rfc/rfc4505
#[derive(Clone, Debug)]
pub struct SaslAnonymousCreds {
    /// The optional trace token logged by the server.
    pub message: Option<String>,
}

/// Runs the ANONYMOUS mechanism: sends the trace token, empty
/// when there is none.
pub async fn sasl_anonymous<V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslAnonymousCreds,
) -> Result<(), SaslAnonymousError> {
    let payload = creds.message.unwrap_or_default();
    debug!("anonymous trace token sent");

    match io.sasl_send(payload).await {
        SaslAnswer::Done => {
            debug!("anonymous exchange completed");
            Ok(())
        }
        SaslAnswer::Input(_) => Err(SaslAnonymousError::UnexpectedChallenge),
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::rfc4505::anonymous::*;

    #[test]
    fn the_trace_token_opens_the_exchange() {
        let creds = SaslAnonymousCreds {
            message: Some("alice@localhost".to_string()),
        };

        let (sent, outcome) = run(|io| sasl_anonymous(io, creds), [SaslAnswer::Done]);

        assert_eq!(sent, [send(b"alice@localhost")]);
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn no_trace_token_sends_an_empty_payload() {
        let creds = SaslAnonymousCreds { message: None };

        let (sent, _) = run(|io| sasl_anonymous(io, creds), []);

        assert_eq!(sent, [send(b"")]);
    }

    #[test]
    fn an_extra_challenge_is_refused() {
        let creds = SaslAnonymousCreds { message: None };

        let (_, outcome) = run(|io| sasl_anonymous(io, creds), [input(b"")]);

        assert!(matches!(
            outcome,
            Some(Err(SaslAnonymousError::UnexpectedChallenge)),
        ));
    }
}
