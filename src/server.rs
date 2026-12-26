//! Server-side [SASL] exchanges.
//!
//! The mirror of the client mechanisms: a coroutine of [io-free] parsing
//! what a client sends and asking the challenges it answers
//! ([`SaslChallenge`]), while the protocol crate running it owns the
//! socket, the framing and the base64 transport encoding. The server
//! never checks a password itself: once the exchange has gathered the
//! credentials it asks [`SaslVerify`], which the caller answers from its
//! own store.
//!
//! Two mechanisms are carried, both cleartext and both meant for a
//! TLS-protected connection only: PLAIN ([RFC 4616]) and LOGIN
//! ([draft-murchison-sasl-login]).
//!
//! Responses arrive already base64-decoded. A client cancelling the
//! exchange (`*` in SMTP and IMAP) is [`SaslClientResponse::Cancel`],
//! and an empty initial response (`=`) is `Some(vec![])`.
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
//! use io_sasl::server::*;
//! use secrecy::ExposeSecret;
//!
//! let initial = b"\0alice\0pencil".to_vec();
//! let io = Io::<SaslServerVocab>::new();
//! let server = pin!(sasl_server(io, SaslServerMechanism::Plain, Some(initial)));
//! let mut server = Pump::<SaslServerVocab, _, _>::new(server, ReadBufferNone::default());
//!
//! let identity = loop {
//!     match server.resume() {
//!         PumpState::Yielded { request, answer } => match request {
//!             SaslServerYield::Challenge(_) => panic!("nothing left to ask"),
//!             SaslServerYield::Verify(creds) => {
//!                 let known = creds.password.expose_secret() == "pencil";
//!                 answer.reply(SaslServerReply::Verify(known));
//!             }
//!         },
//!         PumpState::Complete(result) => break result.unwrap(),
//!     }
//! };
//!
//! assert_eq!(identity.authzid, None);
//! assert_eq!(identity.authcid, "alice");
//! ```
//!
//! [io-free]: https://docs.rs/io-free
//! [SASL]: https://www.rfc-editor.org/rfc/rfc4422
//! [RFC 4616]: https://www.rfc-editor.org/rfc/rfc4616
//! [draft-murchison-sasl-login]: https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login-00

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{fmt, str};

use io_free::{
    driver::Yielding,
    io::Io,
    vocab,
    vocab::{Request, Yields},
};
use log::debug;
use secrecy::{SecretString, zeroize::Zeroizing};
use thiserror::Error;

/// The LOGIN username prompt.
const LOGIN_USERNAME_PROMPT: &[u8] = b"Username:";

/// The LOGIN password prompt.
const LOGIN_PASSWORD_PROMPT: &[u8] = b"Password:";

/// Mechanisms the server side can run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SaslServerMechanism {
    /// PLAIN ([RFC 4616]).
    ///
    /// [RFC 4616]: https://www.rfc-editor.org/rfc/rfc4616
    Plain,
    /// LOGIN ([draft-murchison-sasl-login]).
    ///
    /// [draft-murchison-sasl-login]: https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login-00
    Login,
}

impl SaslServerMechanism {
    /// Parses a mechanism name, case-insensitively.
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("PLAIN") {
            Some(Self::Plain)
        } else if name.eq_ignore_ascii_case("LOGIN") {
            Some(Self::Login)
        } else {
            None
        }
    }

    /// Returns the name the mechanism is registered under.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::Login => "LOGIN",
        }
    }
}

/// Sends a challenge, raw, and gets what the client answers.
pub enum SaslChallenge {}

impl Request for SaslChallenge {
    type Params = Vec<u8>;
    type Output<'a> = SaslClientResponse;
}

/// Asks whether the credentials a client presented are right.
pub enum SaslVerify {}

impl Request for SaslVerify {
    type Params = SaslServerCredentials;
    type Output<'a> = bool;
}

vocab!(SaslServerVocab, SaslServerYield, SaslServerReply {
    /// A challenge to send.
    Challenge(SaslChallenge),
    /// Credentials to check.
    Verify(SaslVerify),
});

/// What a server exchange asks.
pub trait SaslServerIo: Yields<SaslChallenge> + Yields<SaslVerify> {}

impl<V> SaslServerIo for V where V: Yields<SaslChallenge> + Yields<SaslVerify> {}

/// What a client answered a challenge with.
///
/// `Debug` prints the length of a response, never its bytes.
#[derive(Clone, Eq, PartialEq)]
pub enum SaslClientResponse {
    /// The response, base64-decoded.
    Response(Vec<u8>),
    /// The client cancelled the exchange.
    Cancel,
}

impl fmt::Debug for SaslClientResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Response(bytes) => write!(f, "Response([{} bytes])", bytes.len()),
            Self::Cancel => f.write_str("Cancel"),
        }
    }
}

/// Credentials a client presented.
#[derive(Clone, Debug)]
pub struct SaslServerCredentials {
    /// The authorization identity, if the client asked for one.
    pub authzid: Option<String>,
    /// The authentication identity.
    pub authcid: String,
    /// The password.
    pub password: SecretString,
}

/// Who a client proved to be.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SaslServerIdentity {
    /// The authorization identity, if the client asked for one.
    pub authzid: Option<String>,
    /// The authentication identity.
    pub authcid: String,
}

/// Failure causes of a server exchange.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SaslServerError {
    /// The client response does not follow the mechanism grammar.
    #[error("SASL server failed: malformed client response")]
    Malformed,
    /// The client cancelled the exchange.
    #[error("SASL server failed: exchange cancelled by the client")]
    Cancelled,
    /// The caller rejected the credentials.
    #[error("SASL server failed: credentials rejected")]
    Rejected,
}

/// Runs the server side of an exchange, with the initial response if the
/// client sent one inline.
pub async fn sasl_server<V: SaslServerIo>(
    io: Io<V>,
    mechanism: SaslServerMechanism,
    initial_response: Option<Vec<u8>>,
) -> Result<SaslServerIdentity, SaslServerError> {
    let creds = match mechanism {
        SaslServerMechanism::Plain => {
            let message = first_response(io, b"", initial_response).await?;
            parse_plain(&message)?
        }
        SaslServerMechanism::Login => {
            let prompt = LOGIN_USERNAME_PROMPT;
            let username = first_response(io, prompt, initial_response).await?;
            let authcid = non_empty(&username)?.to_string();

            let password = challenge(io, LOGIN_PASSWORD_PROMPT).await?;
            let password = SecretString::from(non_empty(&password)?);

            SaslServerCredentials {
                authzid: None,
                authcid,
                password,
            }
        }
    };

    debug!("sasl server credentials received");

    let identity = SaslServerIdentity {
        authzid: creds.authzid.clone(),
        authcid: creds.authcid.clone(),
    };

    if !Yielding::<V, SaslVerify, _>::new(creds, |known: bool| known).await {
        debug!("sasl server credentials rejected");
        return Err(SaslServerError::Rejected);
    }

    debug!("sasl server credentials accepted");
    Ok(identity)
}

/// The initial response, or else the answer to `prompt`.
async fn first_response<V: SaslServerIo>(
    io: Io<V>,
    prompt: &[u8],
    initial_response: Option<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, SaslServerError> {
    match initial_response {
        Some(bytes) => Ok(Zeroizing::new(bytes)),
        None => challenge(io, prompt).await,
    }
}

/// Sends a challenge and reads the response, wiped when dropped.
async fn challenge<V: SaslServerIo>(
    _: Io<V>,
    prompt: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SaslServerError> {
    let then = |response: SaslClientResponse| response;

    match Yielding::<V, SaslChallenge, _>::new(prompt.to_vec(), then).await {
        SaslClientResponse::Response(bytes) => Ok(Zeroizing::new(bytes)),
        SaslClientResponse::Cancel => {
            debug!("sasl server exchange cancelled");
            Err(SaslServerError::Cancelled)
        }
    }
}

/// Reads a LOGIN answer, which is never empty.
fn non_empty(bytes: &[u8]) -> Result<&str, SaslServerError> {
    match str::from_utf8(bytes) {
        Ok(text) if !text.is_empty() => Ok(text),
        _ => Err(SaslServerError::Malformed),
    }
}

/// Parses the PLAIN message `authzid NUL authcid NUL passwd`.
fn parse_plain(bytes: &[u8]) -> Result<SaslServerCredentials, SaslServerError> {
    let message = str::from_utf8(bytes).map_err(|_| SaslServerError::Malformed)?;
    let mut fields = message.split('\0');

    let (Some(authzid), Some(authcid), Some(password), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(SaslServerError::Malformed);
    };

    if authcid.is_empty() || password.is_empty() {
        return Err(SaslServerError::Malformed);
    }

    Ok(SaslServerCredentials {
        authzid: (!authzid.is_empty()).then(|| authzid.to_string()),
        authcid: authcid.to_string(),
        password: SecretString::from(password),
    })
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};
    use core::pin::pin;

    use io_free::{
        buffer::ReadBufferNone,
        pump::{Pump, PumpState},
    };
    use secrecy::ExposeSecret;

    use crate::server::*;

    #[test]
    fn mechanism_names_parse_case_insensitively() {
        for (name, mechanism) in [
            ("PLAIN", SaslServerMechanism::Plain),
            ("plain", SaslServerMechanism::Plain),
            ("LoGiN", SaslServerMechanism::Login),
        ] {
            assert_eq!(SaslServerMechanism::from_name(name), Some(mechanism));
            assert!(mechanism.name().eq_ignore_ascii_case(name));
        }

        assert_eq!(SaslServerMechanism::from_name("CRAM-MD5"), None);
    }

    #[test]
    fn a_plain_initial_response_is_verified_then_accepted() {
        let run = run(PLAIN, Some(b"admin\0alice\0pencil"), &[], true);

        assert!(run.challenges.is_empty());

        let creds = run.creds.unwrap();
        assert_eq!(creds.authzid.as_deref(), Some("admin"));
        assert_eq!(creds.authcid, "alice");
        assert_eq!(creds.password.expose_secret(), "pencil");

        let identity = run.outcome.unwrap();
        assert_eq!(identity.authzid.as_deref(), Some("admin"));
        assert_eq!(identity.authcid, "alice");
    }

    #[test]
    fn plain_without_an_initial_response_challenges_empty() {
        let run = run(PLAIN, None, &[Some(b"\0alice\0pencil")], true);

        assert_eq!(run.challenges, [b""]);

        let creds = run.creds.unwrap();
        assert_eq!(creds.authzid, None);
        assert_eq!(creds.authcid, "alice");
    }

    #[test]
    fn a_rejected_verdict_fails() {
        let run = run(PLAIN, Some(b"\0alice\0wrong"), &[], false);
        assert_eq!(run.outcome, Err(SaslServerError::Rejected));
    }

    #[test]
    fn malformed_plain_messages_fail_unverified() {
        let messages: [&[u8]; 7] = [
            b"alice",
            b"\0alice",
            b"\0alice\0pen\0cil",
            b"\0\0pencil",
            b"\0alice\0",
            b"\0al\xffice\0pencil",
            b"",
        ];

        for message in messages {
            let run = run(PLAIN, Some(message), &[], true);
            assert_eq!(run.outcome, Err(SaslServerError::Malformed));
            assert!(run.creds.is_none());
        }
    }

    #[test]
    fn a_cancellation_fails_the_exchange() {
        let run_plain = run(PLAIN, None, &[None], true);
        assert_eq!(run_plain.outcome, Err(SaslServerError::Cancelled));

        let run_login = run(LOGIN, None, &[Some(b"alice"), None], true);
        assert_eq!(run_login.outcome, Err(SaslServerError::Cancelled));
        assert!(run_login.creds.is_none());
    }

    #[test]
    fn login_without_an_initial_response_prompts_twice() {
        let run = run(LOGIN, None, &[Some(b"alice"), Some(b"pencil")], true);

        assert_eq!(run.challenges, [&b"Username:"[..], b"Password:"]);

        let creds = run.creds.unwrap();
        assert_eq!(creds.authzid, None);
        assert_eq!(creds.authcid, "alice");
        assert_eq!(creds.password.expose_secret(), "pencil");
        assert_eq!(run.outcome.unwrap().authcid, "alice");
    }

    #[test]
    fn a_login_initial_response_stands_for_the_username() {
        let run = run(LOGIN, Some(b"alice"), &[Some(b"pencil")], true);

        assert_eq!(run.challenges, [b"Password:"]);
        assert_eq!(run.creds.unwrap().authcid, "alice");
    }

    #[test]
    fn malformed_login_responses_fail_unverified() {
        for initial in [&b"\xff"[..], b""] {
            let run = run(LOGIN, Some(initial), &[], true);
            assert_eq!(run.outcome, Err(SaslServerError::Malformed));
        }

        for password in [&b""[..], b"\xff"] {
            let run = run(LOGIN, Some(b"alice"), &[Some(password)], true);
            assert_eq!(run.outcome, Err(SaslServerError::Malformed));
            assert!(run.creds.is_none());
        }
    }

    #[test]
    fn debug_hides_the_secrets() {
        let response = SaslClientResponse::Response(b"\0alice\0pencil".to_vec());
        assert_eq!(format!("{response:?}"), "Response([13 bytes])");

        let run = run(PLAIN, Some(b"\0alice\0pencil"), &[], true);
        assert!(!format!("{:?}", run.creds).contains("pencil"));
    }

    const PLAIN: SaslServerMechanism = SaslServerMechanism::Plain;
    const LOGIN: SaslServerMechanism = SaslServerMechanism::Login;

    struct Run {
        challenges: Vec<Vec<u8>>,
        creds: Option<SaslServerCredentials>,
        outcome: Result<SaslServerIdentity, SaslServerError>,
    }

    /// Runs an exchange to its end, `None` standing for a cancellation.
    fn run(
        mechanism: SaslServerMechanism,
        initial: Option<&[u8]>,
        responses: &[Option<&[u8]>],
        verdict: bool,
    ) -> Run {
        let io = Io::<SaslServerVocab>::new();
        let server = pin!(sasl_server(io, mechanism, initial.map(<[u8]>::to_vec)));
        let mut server = Pump::<SaslServerVocab, _, _>::new(server, ReadBufferNone::default());

        let mut responses = responses.iter();
        let mut challenges = vec![];
        let mut creds = None;

        loop {
            match server.resume() {
                PumpState::Yielded { request, answer } => match request {
                    SaslServerYield::Challenge(challenge) => {
                        challenges.push(challenge);

                        let response = match responses.next().expect("an unscripted challenge") {
                            Some(bytes) => SaslClientResponse::Response(bytes.to_vec()),
                            None => SaslClientResponse::Cancel,
                        };

                        answer.reply(SaslServerReply::Challenge(response));
                    }
                    SaslServerYield::Verify(presented) => {
                        assert!(creds.replace(presented).is_none(), "verified twice");
                        answer.reply(SaslServerReply::Verify(verdict));
                    }
                },
                PumpState::Complete(outcome) => {
                    return Run {
                        challenges,
                        creds,
                        outcome,
                    };
                }
            }
        }
    }
}
