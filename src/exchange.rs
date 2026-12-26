//! The request every client mechanism asks, answered by the protocol
//! crate running it.
//!
//! A mechanism is a coroutine of [io-free] computing payloads: it asks
//! [`SaslExchange`], never touching a socket and never framing
//! anything. The protocol crate owns the wire: it runs the mechanism in
//! a [`Pump`], writes the [`SaslResponse`] it asks for in its own
//! framing, reads what the peer says next, and answers with it.
//!
//! The answer tells "the peer ended the exchange" from "here is a
//! challenge", because a mechanism performing mutual authentication has
//! to be able to refuse an exchange that ended before it verified
//! anything. A mechanism finishing `Ok` is satisfied, which for a
//! mutual one such as SCRAM means that the server proved itself too.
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
//! let creds = SaslAnonymousCreds { message: Some("alice".into()) };
//! let auth = pin!(sasl_anonymous(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! let result = loop {
//!     match auth.resume() {
//!         PumpState::Yielded { request, answer } => {
//!             // Write the payload, read the reply, tell what it was.
//!             assert_eq!(request, SaslResponse::Send(b"alice".to_vec()));
//!             answer.reply(SaslAnswer::Done);
//!         }
//!         PumpState::Complete(result) => break result,
//!     }
//! };
//!
//! result.unwrap();
//! ```
//!
//! [io-free]: https://docs.rs/io-free
//! [`Pump`]: io_free::pump::Pump

use core::{fmt, future::Future};

use alloc::vec::Vec;

use io_free::{
    driver::Yielding,
    io::Io,
    vocab::{Request, Vocab, Yields},
};

/// Sends a response to the peer, and gets what the peer says next.
///
/// It is the whole vocabulary of a client mechanism.
pub enum SaslExchange {}

impl Request for SaslExchange {
    type Params = SaslResponse;
    type Output<'a> = SaslAnswer;
}

/// What a mechanism has to say, raw: base64 belongs to the protocol.
///
/// `Debug` prints the length of a payload, never its bytes, which for
/// several mechanisms are the password or the token.
#[derive(Clone, Eq, PartialEq)]
pub enum SaslResponse {
    /// Nothing: the peer speaks first, so the authentication command
    /// goes bare. Only the first request of a server-first mechanism.
    Wait,
    /// The next response. The first one is the initial response
    /// ([RFC 4422 section 3]), which the protocol may inline in its
    /// authentication command.
    ///
    /// An empty payload is an acknowledgement rather than data: a
    /// protocol whose framing already ended the exchange may drop it.
    ///
    /// [RFC 4422 section 3]: https://www.rfc-editor.org/rfc/rfc4422#section-3
    Send(Vec<u8>),
}

impl fmt::Debug for SaslResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wait => f.write_str("Wait"),
            Self::Send(payload) => write!(f, "Send([{} bytes])", payload.len()),
        }
    }
}

/// What came of a [`SaslResponse`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SaslAnswer {
    /// The bytes the mechanism works on next.
    ///
    /// The challenge of the peer, base64-decoded, for a mechanism
    /// computing its own payloads. For one relaying an outside security
    /// context ([`crate::rfc4752::gssapi`]), what that context produced
    /// from the challenge.
    Input(Vec<u8>),
    /// The peer ended the exchange (an IMAP tagged OK, an SMTP 235)
    /// without a further challenge.
    Done,
}

/// The exchange request, asked through the [`Io`] token.
pub trait SaslExchangeAsk: Copy {
    /// The vocabulary the token asks over.
    type Vocab: Vocab;

    /// Sends `response` and gets what the peer says next.
    fn sasl_exchange(self, response: SaslResponse) -> impl Future<Output = SaslAnswer>
    where
        Self::Vocab: Yields<SaslExchange>;

    /// Sends `payload` and gets what the peer says next.
    fn sasl_send(self, payload: impl Into<Vec<u8>>) -> impl Future<Output = SaslAnswer>
    where
        Self::Vocab: Yields<SaslExchange>,
    {
        self.sasl_exchange(SaslResponse::Send(payload.into()))
    }
}

impl<V: Vocab> SaslExchangeAsk for Io<V> {
    type Vocab = V;

    fn sasl_exchange(self, response: SaslResponse) -> impl Future<Output = SaslAnswer>
    where
        V: Yields<SaslExchange>,
    {
        Yielding::<V, SaslExchange, _>::new(response, |answer: SaslAnswer| answer)
    }
}

/// Runs a mechanism against scripted answers: what it sent, and its
/// outcome unless it still waits once the script is exhausted.
#[cfg(test)]
pub(crate) fn run<F: Future>(
    auth: impl FnOnce(Io<SaslExchange>) -> F,
    answers: impl IntoIterator<Item = SaslAnswer>,
) -> (Vec<SaslResponse>, Option<F::Output>) {
    use io_free::{
        buffer::ReadBufferNone,
        pump::{Pump, PumpState},
    };

    let auth = core::pin::pin!(auth(Io::new()));
    let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
    let mut answers = answers.into_iter();
    let mut sent = Vec::new();

    loop {
        match auth.resume() {
            PumpState::Yielded { request, answer } => {
                sent.push(request);

                match answers.next() {
                    Some(reply) => answer.reply(reply),
                    None => return (sent, None),
                }
            }
            PumpState::Complete(outcome) => return (sent, Some(outcome)),
        }
    }
}

/// An input answer, for the scripts of [`run`].
#[cfg(test)]
pub(crate) fn input(bytes: impl AsRef<[u8]>) -> SaslAnswer {
    SaslAnswer::Input(bytes.as_ref().to_vec())
}

/// A sent payload, for what [`run`] recorded.
#[cfg(test)]
pub(crate) fn send(bytes: impl AsRef<[u8]>) -> SaslResponse {
    SaslResponse::Send(bytes.as_ref().to_vec())
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use crate::exchange::*;

    #[test]
    fn a_payload_is_debug_printed_as_its_length() {
        let response = send(b"\0alice\0pencil");

        assert_eq!(format!("{response:?}"), "Send([13 bytes])");
        assert_eq!(format!("{:?}", SaslResponse::Wait), "Wait");
    }
}
