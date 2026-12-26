#![no_main]

//! Coverage-guided fuzz target for SCRAM-SHA-256, the mechanism this
//! crate exists for. Two oracles: driving it never panics, and it never
//! reports success unless it was fed a server-final-message whose
//! signature is the one RFC 5802 computes.
//!
//! The second oracle is the point. The two implementations io-sasl
//! replaces both accepted an exchange the server never proved: one
//! verified only when the reply happened to parse, the other took a
//! tagged OK carrying the server-final-message as success on its own.
//! Neither bug is visible from inside a mechanism, so the
//! target derives the salted password, the server key and the server
//! signature itself, from the RFC 5802 primitives and from the bytes it
//! watched the mechanism send. Acceptance is then checked against an
//! answer computed outside the thing being checked.
//!
//! Everything the peer says is fuzzed, including the server-first
//! message the signature is derived over, so the harness parses the
//! salt and the iteration count out of whatever it fed rather than out
//! of what it meant to feed.

use core::{pin::pin, str::from_utf8};

use arbitrary::Arbitrary;
use base64::{Engine, engine::general_purpose::STANDARD as base64};
use hmac::{Hmac, KeyInit, Mac};
use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
};
use io_sasl::{
    exchange::*,
    rfc5801::SaslGs2ChannelBinding,
    rfc5802::{SASL_SCRAM_MIN_NONCE_LEN, SaslScramCreds, SaslScramError, SaslScramOptions},
    rfc7677::scram_sha_256::sasl_scram_sha_256,
};
use libfuzzer_sys::fuzz_target;
use pbkdf2::pbkdf2_hmac;
use secrecy::SecretString;
use sha2::Sha256;

/// The largest iteration count the target derives.
///
/// NOTE: it is handed to the mechanism as its ceiling, so a fuzzed
/// `i=4000000000` is refused rather than derived, and a ceiling that
/// stopped holding would show as a libFuzzer timeout.
const MAX_ITERATIONS: u32 = 1024;

/// The credentials and the server's side of an exchange.
#[derive(Arbitrary, Debug)]
struct Exchange {
    username: String,
    password: String,
    nonce: Vec<u8>,
    steps: Vec<Step>,
}

/// What the server says next.
#[derive(Arbitrary, Debug)]
enum Step {
    /// Arbitrary bytes where a server message belongs.
    Raw(Vec<u8>),
    /// A well-formed server-first-message the harness assembles, so
    /// that the exchange can reach its interesting half at all.
    ServerFirst {
        /// The server's own half of the nonce.
        extension: String,
        /// The salt the client derives its password with.
        salt: Vec<u8>,
        /// The iteration count, kept small so the target stays fast.
        iterations: u8,
    },
    /// The server-final-message carrying the signature the harness
    /// computed itself, which is the only one that may be accepted.
    ServerFinal,
    /// The peer ended the exchange.
    PeerFinished,
}

fuzz_target!(|exchange: Exchange| {
    exchange.run();
});

impl Exchange {
    /// Drives the mechanism through the scripted server messages,
    /// checking every acceptance against the harness's own arithmetic.
    fn run(&self) {
        // NOTE: the oracle recomputes the signature over the GS2 header
        // it watched go out, so an unbound exchange is what keeps that
        // arithmetic independent of the binding this crate assembles.
        // NOTE: the fuzzed bytes are folded onto the nonce alphabet and
        // padded, or nearly every exchange would end at its first step.
        let printable = |byte: &u8| match b'!' + byte % 94 {
            b',' => b'.',
            byte => byte,
        };

        let mut nonce: Vec<u8> = self.nonce.iter().map(printable).collect();
        nonce.resize(nonce.len().max(SASL_SCRAM_MIN_NONCE_LEN), b'A');

        let creds = SaslScramCreds {
            username: self.username.clone(),
            password: SecretString::from(self.password.clone()),
            nonce,
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        };

        let opts = SaslScramOptions {
            min_iterations: Some(1),
            max_iterations: Some(MAX_ITERATIONS),
        };

        let auth = pin!(sasl_scram_sha_256(Io::<SaslExchange>::new(), creds, opts));
        let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());

        let mut oracle: Option<Oracle> = None;
        let mut challenge = Vec::new();
        let mut steps = self.steps.iter();

        loop {
            let (request, answer) = match auth.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(completed) => match oracle {
                    Some(oracle) => return oracle.completed(completed),
                    // NOTE: the credentials are fuzzed, so one of them can
                    // carry a character SASLprep prohibits. Only a refusal
                    // is allowed before anything was sent.
                    None => return assert!(completed.is_err(), "success with nothing sent"),
                },
            };

            let SaslResponse::Send(payload) = request else {
                panic!("SCRAM-SHA-256 speaks first and never waits");
            };

            let oracle = match &mut oracle {
                Some(oracle) => {
                    oracle.responded(&challenge, &payload);
                    oracle
                }
                None => oracle.insert(Oracle::new(&self.password, &payload)),
            };

            challenge = match steps.next() {
                Some(Step::Raw(bytes)) => bytes.clone(),
                Some(Step::ServerFirst {
                    extension,
                    salt,
                    iterations,
                }) => oracle.server_first(extension, salt, *iterations),
                Some(Step::ServerFinal) => oracle.server_final(),
                Some(Step::PeerFinished) => {
                    answer.reply(SaslAnswer::Done);
                    continue;
                }
                None => return,
            };

            answer.reply(SaslAnswer::Input(challenge.clone()));
        }
    }
}

/// The exchange as the harness sees it from outside the mechanism.
struct Oracle {
    password: String,
    client_first_bare: String,
    client_nonce: String,
    server_final: Option<Vec<u8>>,
    verified: bool,
}

impl Oracle {
    /// Reads the client-first-message the mechanism just sent, which is
    /// where the authentication message and the client nonce come from.
    fn new(password: &str, client_first: &[u8]) -> Self {
        let client_first = from_utf8(client_first).expect("the client-first-message is UTF-8");
        let bare = client_first.strip_prefix("n,,").expect(
            "the client-first-message carries the GS2 header of a client without channel binding",
        );

        // NOTE: the escaped username carries no comma, so the first
        // ",r=" is the nonce separator.
        let (_, nonce) = bare
            .split_once(",r=")
            .expect("the client-first-message carries a nonce");

        Self {
            password: password.to_string(),
            client_first_bare: bare.to_string(),
            client_nonce: nonce.to_string(),
            server_final: None,
            verified: false,
        }
    }

    /// Assembles a server-first-message extending the client nonce, so
    /// the exchange can get past its first step.
    fn server_first(&self, extension: &str, salt: &[u8], iterations: u8) -> Vec<u8> {
        let nonce = &self.client_nonce;
        let salt = base64.encode(salt);
        let iterations = u32::from(iterations);

        format!("r={nonce}{extension},s={salt},i={iterations}").into_bytes()
    }

    /// The one server-final-message the mechanism may accept, or an
    /// empty challenge while there is nothing to sign yet.
    fn server_final(&self) -> Vec<u8> {
        self.server_final.clone().unwrap_or_default()
    }

    /// Watches a response, which is where both oracles are decided.
    ///
    /// A non-empty response is the client-final-message, and everything
    /// the server signature is computed over is known once it is out:
    /// the harness derives that signature and remembers the only
    /// server-final-message that may be accepted. An empty response is
    /// the acknowledgement the mechanism sends after verifying, so the
    /// challenge that earned it has to be exactly that message.
    fn responded(&mut self, challenge: &[u8], payload: &[u8]) {
        if payload.is_empty() {
            // NOTE: extensions may follow the signature, unread.
            let verifier = challenge.split(|byte| *byte == b',').next();

            assert_eq!(
                verifier,
                self.server_final.as_deref(),
                "the mechanism verified a server signature that is not the one RFC 5802 computes",
            );

            self.verified = true;
            return;
        }

        self.server_final = self
            .server_signature(challenge, payload)
            .map(|signature| format!("v={signature}").into_bytes());
    }

    /// Checks the terminal step: success means the server proved
    /// itself, and the harness has to have watched it happen.
    fn completed(&self, completed: Result<(), SaslScramError>) {
        if completed.is_err() {
            return;
        }

        assert!(
            self.verified,
            "the mechanism completed an exchange in which no server signature was ever verified",
        );
    }

    /// Derives the server signature of RFC 5802 section 3 from the
    /// server-first-message that was fed and the client-final-message
    /// that came back.
    fn server_signature(&self, server_first: &[u8], client_final: &[u8]) -> Option<String> {
        let server_first = from_utf8(server_first).ok()?;
        let client_final = from_utf8(client_final).ok()?;
        let (without_proof, _) = client_final.rsplit_once(",p=")?;

        // NOTE: the second and third fields, as the grammar orders
        // them; the values are read back out of the message that was
        // fed rather than out of the step that built it, since a Raw
        // step can carry a server-first-message too.
        let mut fields = server_first.split(',').skip(1);
        let salt = base64.decode(fields.next()?.strip_prefix("s=")?).ok();
        let iterations = fields.next()?.strip_prefix("i=")?.parse::<u32>().ok();

        let client_first_bare = &self.client_first_bare;
        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");

        let mut salted_password = [0u8; 32];
        let password = self.password.as_bytes();
        pbkdf2_hmac::<Sha256>(password, &salt?, iterations?, &mut salted_password);

        let server_key = hmac_sha256(&salted_password, b"Server Key");

        Some(base64.encode(hmac_sha256(&server_key, auth_message.as_bytes())))
    }
}

/// HMAC-SHA-256 as RFC 5802 uses it: `HMAC(key, data)`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}
