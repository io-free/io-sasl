//! The SCRAM family ([RFC 5802]), shared by every digest profile.
//!
//! Four steps, the last of which is the point of the family. The client
//! sends a client-first-message naming the user and a nonce, the server
//! answers with its own nonce, a salt and an iteration count, the client
//! proves it knows the password without sending it, and the server
//! proves the same in return. That last proof is mutual authentication:
//! an exchange ending before the server signature was verified is a
//! failure, not a success, which is why
//! [`SaslAnswer::Done`] arriving early gives
//! [`SaslScramError::ServerSignatureNotVerified`].
//!
//! ## What a profile adds
//!
//! Everything above is digest-agnostic and lives here. A profile module
//! adds the digest and the exchange it is pinned by.
//! [`rfc5802::scram_sha_1`](self::scram_sha_1) is the original profile of
//! this RFC, [`crate::rfc7677::scram_sha_256`] the one every current
//! server offers, and [`crate::scram_sha_512`] the one that never got an
//! RFC.
//!
//! ## Channel binding
//!
//! Every profile is registered twice, plain and `-PLUS`, and the
//! difference is entirely in the GS2 header of the client-first-message
//! and in the `c=` field that repeats it. The three cases are the three
//! variants of [`SaslGs2ChannelBinding`], and picking one picks the
//! mechanism name [`Sasl::mechanism`](crate::mechanism::Sasl::mechanism)
//! reports.
//!
//! The binding material itself is supplied with the credentials rather
//! than computed here, exactly as the client nonce is: extracting it
//! means asking a TLS session what it exported, which an I/O-free crate
//! has no way to do. The caller is also the only party that knows which
//! kind it extracted.
//!
//! ## Bounds
//!
//! The server picks the iteration count and the key derivation runs
//! inside one poll, so [`SaslScramOptions`] bounds that count on both
//! sides: a floor, below which the proof is cheap to guess passwords
//! against, and a ceiling, above which the server decides how long the
//! caller computes.
//!
//! ## Base64
//!
//! Only the intra-message base64 of RFC 5802 lives here, the `s=` salt,
//! the `c=` channel binding and the `p=` proof. Transport-level base64
//! stays with the protocol crate, which decodes a challenge before
//! handing it over.
//!
//! [RFC 5802]: https://www.rfc-editor.org/rfc/rfc5802

use core::str::from_utf8;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use base64_codec::codec::Base64Codec;
use hmac::{EagerHash, Hmac, KeyInit, Mac, digest::Output};
use io_free::{io::Io, vocab::Yields};
use log::{debug, trace};
use pbkdf2::pbkdf2_hmac;
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use thiserror::Error;

use crate::{
    exchange::*,
    rfc4013::{SaslPrepError, saslprep},
    rfc5801::{SaslGs2ChannelBinding, escape},
};

#[cfg(feature = "scram-sha-1")]
#[cfg_attr(docsrs, doc(cfg(feature = "scram-sha-1")))]
pub mod scram_sha_1;

/// Failure causes of a SCRAM exchange, whatever the profile.
///
/// The messages name the family rather than the profile, since the
/// protocol crate chose the mechanism and already knows which one it
/// is running.
#[derive(Clone, Debug, Error)]
pub enum SaslScramError {
    /// A credential carried a code point SASLprep prohibits, so it
    /// cannot be prepared and the key derivation would run on bytes
    /// the server never stored.
    #[error("SASL SCRAM failed: {0}")]
    Preparation(#[from] SaslPrepError),
    /// The client nonce is shorter than [`SASL_SCRAM_MIN_NONCE_LEN`], or
    /// holds a comma or a byte outside printable ASCII.
    #[error("SASL SCRAM failed: invalid client nonce")]
    InvalidNonce,
    /// A server message was not valid UTF-8.
    #[error("SASL SCRAM failed: invalid server message encoding")]
    InvalidEncoding,
    /// A server message carried the reserved `m=` attribute, an
    /// extension this version of SCRAM has to refuse.
    #[error("SASL SCRAM failed: unsupported mandatory extension")]
    MandatoryExtension,
    /// The server-first-message did not open with its `r=` nonce.
    #[error("SASL SCRAM failed: server-first-message missing nonce")]
    MissingNonce,
    /// No `s=` salt followed the nonce of the server-first-message.
    #[error("SASL SCRAM failed: server-first-message missing salt")]
    MissingSalt,
    /// No `i=` iteration count followed the salt of the
    /// server-first-message.
    #[error("SASL SCRAM failed: server-first-message missing iteration count")]
    MissingIterations,
    /// The `i=` iteration count was not a positive decimal number.
    #[error("SASL SCRAM failed: invalid iteration count")]
    InvalidIterationCount,
    /// The `i=` iteration count is below the floor of the options.
    #[error("SASL SCRAM failed: iteration count {count} below the minimum {min}")]
    IterationCountTooLow {
        /// The count the server announced.
        count: u32,
        /// The floor it was checked against.
        min: u32,
    },
    /// The `i=` iteration count is above the ceiling of the options.
    #[error("SASL SCRAM failed: iteration count {count} above the maximum {max}")]
    IterationCountTooHigh {
        /// The count the server announced.
        count: u32,
        /// The ceiling it was checked against.
        max: u32,
    },
    /// A base64 value in a server message holds a byte outside the
    /// alphabet, or data after its padding.
    #[error("SASL SCRAM failed: invalid base64 in server message")]
    InvalidBase64,
    /// The server nonce did not extend the client nonce, so the server
    /// is replaying another exchange.
    #[error("SASL SCRAM failed: server nonce does not start with client nonce")]
    NonceMismatch,
    /// The server-final-message carried neither `v=` nor `e=`.
    #[error("SASL SCRAM failed: invalid server-final-message")]
    InvalidServerFinal,
    /// The server-final-message reported an `e=` error.
    #[error("SASL SCRAM failed: server error: {0}")]
    ServerError(String),
    /// The `v=` signature did not match the locally computed one, so
    /// the server does not know the password.
    #[error("SASL SCRAM failed: server signature mismatch")]
    ServerSignatureMismatch,
    /// The peer ended the exchange before the server proved itself.
    ///
    /// The variant exists so that mutual authentication cannot be
    /// skipped by omission: a protocol that accepts its own success
    /// reply (an IMAP tagged OK, an SMTP 235) without ever feeding the
    /// server-final-message back gets a failure rather than a silent
    /// half-verified success.
    #[error("SASL SCRAM failed: exchange ended before the server signature was verified")]
    ServerSignatureNotVerified,
    /// The peer sent a challenge the mechanism does not expect.
    #[error("SASL SCRAM failed: unexpected challenge")]
    UnexpectedChallenge,
}

/// SCRAM credentials, shared by every profile since the profiles differ
/// only in the digest they run the same exchange with.
#[derive(Clone, Debug)]
pub struct SaslScramCreds {
    /// The account username.
    pub username: String,
    /// The password, never sent on the wire.
    pub password: SecretString,
    /// The client nonce, printable ASCII without commas, drawn afresh
    /// from a cryptographic source for every exchange.
    ///
    /// The alphabet is the one [RFC 5802 section 5.1] gives `r=`, and
    /// the exchange refuses at once a nonce outside it or shorter than
    /// [`SASL_SCRAM_MIN_NONCE_LEN`]. It sits with the credentials
    /// rather than being generated by the mechanism because an I/O-free
    /// mechanism cannot generate randomness: the entropy decision
    /// belongs to whoever builds the credentials, and carrying it here
    /// means a protocol crate holding a [`Sasl`] always has everything
    /// the exchange needs.
    ///
    /// [`Sasl`]: crate::mechanism::Sasl
    /// [RFC 5802 section 5.1]: https://www.rfc-editor.org/rfc/rfc5802#section-5.1
    pub nonce: Vec<u8>,
    /// The channel binding, which picks between the profile's plain and
    /// `-PLUS` names.
    pub channel_binding: SaslGs2ChannelBinding,
}

/// Default floor of the iteration count a server may announce: 4096.
///
/// The count [RFC 5802 section 5.1] and [RFC 7677 section 4] ask a
/// server to announce at least.
///
/// [RFC 5802 section 5.1]: https://www.rfc-editor.org/rfc/rfc5802#section-5.1
/// [RFC 7677 section 4]: https://www.rfc-editor.org/rfc/rfc7677#section-4
pub const SASL_SCRAM_DEFAULT_MIN_ITERATIONS: u32 = 4096;

/// Default ceiling of the iteration count a server may announce: five
/// million.
///
/// The derivation runs inside one poll, so this bounds how long a
/// server can keep the caller computing.
pub const SASL_SCRAM_DEFAULT_MAX_ITERATIONS: u32 = 5_000_000;

/// Minimum length of the client nonce, in bytes.
pub const SASL_SCRAM_MIN_NONCE_LEN: usize = 18;

/// Options of a SCRAM exchange, whatever its digest.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SaslScramOptions {
    /// The lowest iteration count accepted from the server, a legacy
    /// server needing it lowered.
    ///
    /// Defaults to [`SASL_SCRAM_DEFAULT_MIN_ITERATIONS`]. A count of
    /// zero is refused whatever the value.
    pub min_iterations: Option<u32>,
    /// The highest iteration count accepted from the server.
    ///
    /// Defaults to [`SASL_SCRAM_DEFAULT_MAX_ITERATIONS`].
    pub max_iterations: Option<u32>,
}

/// Runs a SCRAM profile over the digest `D`.
///
/// It completes `Ok` only once the server signature was verified: a peer
/// ending the exchange before gives
/// [`SaslScramError::ServerSignatureNotVerified`].
pub(crate) async fn sasl_scram<D: EagerHash, V: Yields<SaslExchange>>(
    io: Io<V>,
    creds: SaslScramCreds,
    opts: SaslScramOptions,
) -> Result<(), SaslScramError> {
    let printable = |byte| matches!(byte, 0x21..=0x2b | 0x2d..=0x7e);

    if creds.nonce.len() < SASL_SCRAM_MIN_NONCE_LEN || !creds.nonce.iter().copied().all(printable) {
        return Err(SaslScramError::InvalidNonce);
    }

    let username = saslprep(&creds.username)?;
    let password = Zeroizing::new(saslprep(creds.password.expose_secret())?);

    let escaped = escape(&username);
    let nonce = String::from_utf8_lossy(&creds.nonce).to_string();
    let first_bare = format!("n={escaped},r={nonce}");

    let gs2_header = creds.channel_binding.header(None);
    let cbind_input = base64_encode(&creds.channel_binding.cbind_input(None));

    let client_first = format!("{gs2_header}{first_bare}");
    debug!("client-first-message sent");
    trace!("{client_first}");

    let SaslAnswer::Input(server_first) = io.sasl_send(client_first).await else {
        return Err(SaslScramError::ServerSignatureNotVerified);
    };

    let first = ServerFirst::parse(&server_first, &nonce, &opts)?;
    let proof = ClientProof::derive::<D>(&password, &first, &first_bare, &cbind_input);
    debug!("server-first-message received, client-final-message sent");

    let SaslAnswer::Input(server_final) = io.sasl_send(proof.client_final).await else {
        return Err(SaslScramError::ServerSignatureNotVerified);
    };

    verify_server_final(&server_final, &proof.server_signature)?;
    debug!("server signature verified");

    match io.sasl_send(Vec::new()).await {
        SaslAnswer::Done => {
            debug!("scram exchange completed");
            Ok(())
        }
        SaslAnswer::Input(_) => Err(SaslScramError::UnexpectedChallenge),
    }
}

/// A server-first-message, its fields checked.
struct ServerFirst<'a> {
    message: &'a str,
    nonce: &'a str,
    salt: Vec<u8>,
    iterations: u32,
}

impl<'a> ServerFirst<'a> {
    /// Reads the fields in the order of RFC 5802 section 7; what follows
    /// the iteration count is extensions.
    fn parse(
        message: &'a [u8],
        client_nonce: &str,
        opts: &SaslScramOptions,
    ) -> Result<Self, SaslScramError> {
        let message = from_utf8(message).map_err(|_| SaslScramError::InvalidEncoding)?;
        let mut fields = message.split(',');

        if fields.clone().any(|field| field.starts_with("m=")) {
            return Err(SaslScramError::MandatoryExtension);
        }

        let nonce = fields.next().and_then(|field| field.strip_prefix("r="));
        let nonce = nonce.ok_or(SaslScramError::MissingNonce)?;

        let salt = fields.next().and_then(|field| field.strip_prefix("s="));
        let salt = base64_decode(salt.ok_or(SaslScramError::MissingSalt)?)?;

        let count = fields.next().and_then(|field| field.strip_prefix("i="));
        let count = parse_iterations(count.ok_or(SaslScramError::MissingIterations)?)?;

        if !nonce.starts_with(client_nonce) {
            return Err(SaslScramError::NonceMismatch);
        }

        let min = opts.min_iterations;
        let min = min.unwrap_or(SASL_SCRAM_DEFAULT_MIN_ITERATIONS);

        if count < min {
            return Err(SaslScramError::IterationCountTooLow { count, min });
        }

        let max = opts.max_iterations;
        let max = max.unwrap_or(SASL_SCRAM_DEFAULT_MAX_ITERATIONS);

        if count > max {
            return Err(SaslScramError::IterationCountTooHigh { count, max });
        }

        trace!("iterations: {count}");

        Ok(Self {
            message,
            nonce,
            salt,
            iterations: count,
        })
    }
}

/// Parses the posit-number of RFC 5802 section 7, which excludes the 0,
/// +1 and 01 a `u32` accepts.
fn parse_iterations(count: &str) -> Result<u32, SaslScramError> {
    let count = match count.as_bytes() {
        [b'1'..=b'9', ..] => count.parse::<u32>().ok(),
        _ => None,
    };

    count.ok_or(SaslScramError::InvalidIterationCount)
}

/// The client-final-message, and the signature the server owes for it.
struct ClientProof {
    client_final: Vec<u8>,
    server_signature: Zeroizing<Vec<u8>>,
}

impl ClientProof {
    /// Derives the keys from the prepared password (RFC 5802 section 3).
    fn derive<D: EagerHash>(
        password: &str,
        first: &ServerFirst<'_>,
        client_first_bare: &str,
        cbind_input: &str,
    ) -> Self {
        let nonce = first.nonce;
        let server_first = first.message;
        let without_proof = format!("c={cbind_input},r={nonce}");
        let auth_message = format!("{client_first_bare},{server_first},{without_proof}");

        let mut salted_password = Zeroizing::new(Output::<D>::default().to_vec());
        let password = password.as_bytes();
        pbkdf2_hmac::<D>(
            password,
            &first.salt,
            first.iterations,
            &mut salted_password,
        );

        let client_key = hmac::<D>(&salted_password, b"Client Key");
        let stored_key = Zeroizing::new(D::digest(&client_key).to_vec());
        let client_signature = hmac::<D>(&stored_key, auth_message.as_bytes());

        let client_proof: Vec<u8> = client_key
            .iter()
            .zip(client_signature.iter())
            .map(|(key, signature)| key ^ signature)
            .collect();

        let server_key = hmac::<D>(&salted_password, b"Server Key");
        let server_signature = hmac::<D>(&server_key, auth_message.as_bytes());

        let proof = base64_encode(&client_proof);

        Self {
            client_final: format!("{without_proof},p={proof}").into_bytes(),
            server_signature,
        }
    }
}

/// Checks the server-final-message against the signature expected.
///
/// The bytes are compared in constant time, so a wrong signature leaks
/// nothing about how much of it matched.
fn verify_server_final(server_final: &[u8], expected: &[u8]) -> Result<(), SaslScramError> {
    let server_final = from_utf8(server_final).map_err(|_| SaslScramError::InvalidEncoding)?;
    let mut fields = server_final.split(',');

    if fields.clone().any(|field| field.starts_with("m=")) {
        return Err(SaslScramError::MandatoryExtension);
    }

    let outcome = fields.next().unwrap_or_default();

    if let Some(error) = outcome.strip_prefix("e=") {
        return Err(SaslScramError::ServerError(error.to_string()));
    }

    let signature = outcome.strip_prefix("v=");
    let signature = base64_decode(signature.ok_or(SaslScramError::InvalidServerFinal)?)?;

    let matching = signature.len() == expected.len()
        && signature
            .iter()
            .zip(expected)
            .fold(0u8, |diff, (left, right)| diff | (left ^ right))
            == 0;

    if !matching {
        return Err(SaslScramError::ServerSignatureMismatch);
    }

    Ok(())
}

/// HMAC as RFC 5802 uses it, in the digest of the profile:
/// `HMAC(key, data)`, wiped when dropped since most outputs are keys.
fn hmac<D: EagerHash>(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = Hmac::<D>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// The standard, padded base64 of `bytes`.
fn base64_encode(bytes: &[u8]) -> String {
    let mut encoded = Vec::new();
    Base64Codec::default().encode_vec(bytes, &mut encoded);
    // NOTE: the base64 alphabet is ASCII, so this never falls back.
    String::from_utf8(encoded).unwrap_or_default()
}

/// Decodes a base64 value of a server message, leniently: a missing
/// padding, non-zero trailing bits and blanks are accepted.
fn base64_decode(text: &str) -> Result<Vec<u8>, SaslScramError> {
    let mut decoded = Vec::new();

    match Base64Codec::default().decode_vec(text.as_bytes(), &mut decoded) {
        true => Ok(decoded),
        false => Err(SaslScramError::InvalidBase64),
    }
}

#[cfg(test)]
mod tests {
    use core::fmt::Display;

    use alloc::vec;

    use crate::{
        rfc5801::{SaslGs2ChannelBinding, SaslGs2ChannelBindingKind},
        rfc5802::*,
        rfc7677::scram_sha_256::sasl_scram_sha_256,
    };

    /// Everything here is about the family rather than about a profile,
    /// so it runs on SCRAM-SHA-256, pinned in its own module by the RFC
    /// 7677 vector. The nonces and the salt are that vector's.
    const CLIENT_NONCE: &[u8] = b"rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    #[test]
    fn a_peer_finished_before_the_verification_is_refused() {
        let scripts = [
            vec![SaslAnswer::Done],
            vec![input(SERVER_FIRST), SaslAnswer::Done],
        ];

        for script in scripts {
            let err = refused(script);
            assert!(matches!(err, SaslScramError::ServerSignatureNotVerified));
        }
    }

    #[test]
    fn a_server_nonce_not_extending_the_client_nonce_is_refused() {
        let server_first = "r=someOtherNonce,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let err = refused([input(server_first)]);
        assert!(matches!(err, SaslScramError::NonceMismatch));
    }

    #[test]
    fn a_tampered_server_signature_is_refused() {
        let server_final = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let err = refused([input(SERVER_FIRST), input(server_final)]);
        assert!(matches!(err, SaslScramError::ServerSignatureMismatch));
    }

    #[test]
    fn a_server_error_is_reported() {
        for server_final in ["e=invalid-proof", "e=invalid-proof,x=ext"] {
            let err = refused([input(SERVER_FIRST), input(server_final)]);

            let SaslScramError::ServerError(reported) = err else {
                panic!("expected SaslScramError::ServerError, got {err:?}");
            };

            assert_eq!(reported, "invalid-proof");
        }
    }

    #[test]
    fn a_mandatory_extension_is_refused() {
        let scripts = [
            vec![input(format!("m=ext,{SERVER_FIRST}"))],
            vec![input(format!("{SERVER_FIRST},m=ext"))],
            vec![input(SERVER_FIRST), input(format!("{SERVER_FINAL},m=ext"))],
        ];

        for script in scripts {
            let err = refused(script);

            assert!(
                matches!(err, SaslScramError::MandatoryExtension),
                "expected MandatoryExtension, got {err:?}"
            );
        }
    }

    #[test]
    fn a_server_first_message_out_of_order_is_refused() {
        let disordered = [
            (
                "s=W22ZaJ0SNY7soEsUEjb6gQ==,r=rOprNGfwEbeRWgbNEkqOx,i=4096",
                "missing nonce",
            ),
            (
                "r=rOprNGfwEbeRWgbNEkqOx,r=rOprNGfwEbeRWgbNEkqOy,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                "missing salt",
            ),
            (
                "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                "missing iteration count",
            ),
            (
                "r=rOprNGfwEbeRWgbNEkqOx,i=4096,s=W22ZaJ0SNY7soEsUEjb6gQ==",
                "missing salt",
            ),
        ];

        for (server_first, what) in disordered {
            let err = refused([input(server_first)]);
            assert!(err.to_string().ends_with(what), "{server_first}: {err}");
        }
    }

    #[test]
    fn a_malformed_server_first_message_is_refused() {
        let malformed = [
            ("s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", "missing nonce"),
            ("r=rOprNGfwEbeRWgbNEkqOx,i=4096", "missing salt"),
            (
                "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==",
                "missing iteration count",
            ),
            (
                "r=rOprNGfwEbeRWgbNEkqOx,s=not!base64,i=4096",
                "invalid base64 in server message",
            ),
            (
                "r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=many",
                "invalid iteration count",
            ),
        ];

        for (server_first, what) in malformed {
            let err = refused([input(server_first)]);
            assert!(err.to_string().ends_with(what), "{server_first}: {err}");
        }
    }

    #[test]
    fn extensions_after_the_iteration_count_are_not_read() {
        let server_first = format!("{SERVER_FIRST},x=ext,i=1,r=other");
        let (sent, _) = scram(creds(), [input(server_first)]);
        let without_proof = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=";

        assert!(sent[1].starts_with(without_proof), "{}", sent[1]);
    }

    #[test]
    fn an_exchange_completes_on_an_unpadded_or_extended_server_final_message() {
        let unpadded = SERVER_FINAL.trim_end_matches('=');

        for server_final in [unpadded, &format!("{SERVER_FINAL},x=ext")] {
            let script = [input(SERVER_FIRST), input(server_final), SaslAnswer::Done];
            let (sent, outcome) = scram(creds(), script);

            assert_eq!(sent[2], "");
            assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
        }
    }

    /// The username reaches the wire and the password the key
    /// derivation, so both are prepared before either. The soft hyphen
    /// goes, so the proof is the one RFC 7677 publishes.
    #[test]
    fn the_credentials_are_prepared_before_the_first_message() {
        let creds = SaslScramCreds {
            username: "u\u{00ad}ser".to_string(),
            password: SecretString::from("pen\u{00ad}cil".to_string()),
            ..creds()
        };

        let (sent, _) = scram(creds, [input(SERVER_FIRST)]);

        assert_eq!(sent[0], "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        assert!(sent[1].ends_with("p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="));
    }

    #[test]
    fn a_credential_that_cannot_be_prepared_is_refused() {
        let creds = SaslScramCreds {
            password: SecretString::from("pen\u{0007}cil".to_string()),
            ..creds()
        };

        let (sent, outcome) = scram(creds, []);

        assert!(matches!(outcome, Some(Err(SaslScramError::Preparation(_)))));
        assert!(sent.is_empty());
    }

    #[test]
    fn username_separators_are_escaped() {
        let creds = SaslScramCreds {
            username: "a=b,c".to_string(),
            ..creds()
        };

        let (sent, _) = scram(creds, []);

        assert_eq!(sent, ["n,,n=a=3Db=2Cc,r=rOprNGfwEbeRWgbNEkqO"]);
    }

    /// The `y` flag of RFC 5802 section 6 lets a server notice that its
    /// -PLUS name was stripped in flight. `eSws` is the base64 of `y,,`:
    /// the flag is repeated inside the signed message.
    #[test]
    fn a_client_supporting_binding_without_using_it_says_so() {
        let creds = SaslScramCreds {
            channel_binding: SaslGs2ChannelBinding::Unused,
            ..creds()
        };

        let (sent, _) = scram(creds, [input(SERVER_FIRST)]);

        assert!(sent[0].starts_with("y,,n=user"));
        assert!(sent[1].starts_with("c=eSws,"));
    }

    /// Derived from the RFC 5802 algorithm by an implementation outside
    /// this crate: the RFC 7677 exchange with a tls-exporter binding of
    /// eight bytes, which `c=` carries after the header.
    #[test]
    fn a_bound_exchange_carries_the_binding_in_the_client_final_message() {
        let creds = SaslScramCreds {
            channel_binding: SaslGs2ChannelBinding::Bound {
                kind: SaslGs2ChannelBindingKind::TlsExporter,
                data: (0..8).collect(),
            },
            ..creds()
        };

        let server_final = "v=8dbpxwe4DaC4ESpY8u6aAvFeP2ks9+LClF/ADCxyWOE=";
        let script = [input(SERVER_FIRST), input(server_final), SaslAnswer::Done];
        let (sent, outcome) = scram(creds, script);

        assert!(sent[0].starts_with("p=tls-exporter,,n=user"));
        assert_eq!(
            sent[1],
            concat!(
                "c=cD10bHMtZXhwb3J0ZXIsLAABAgMEBQYH,",
                "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,",
                "p=QAd7eifevIt6X/f2Cv9W4HLXcFLw7OayX8dQ2scckyI=",
            ),
        );
        assert!(matches!(outcome, Some(Ok(()))), "got {outcome:?}");
    }

    #[test]
    fn a_server_message_that_is_not_utf8_is_refused() {
        let scripts = [
            vec![input([0xff])],
            vec![input(SERVER_FIRST), input([0xff])],
        ];

        for script in scripts {
            assert!(matches!(refused(script), SaslScramError::InvalidEncoding));
        }
    }

    #[test]
    fn a_server_final_message_with_no_signature_is_refused() {
        let err = refused([input(SERVER_FIRST), input("r=whatever")]);
        assert!(matches!(err, SaslScramError::InvalidServerFinal));

        let err = refused([input(SERVER_FIRST), input("v=not!base64")]);
        assert!(matches!(err, SaslScramError::InvalidBase64));
    }

    #[test]
    fn an_extra_challenge_after_the_exchange_is_refused() {
        let err = refused([input(SERVER_FIRST), input(SERVER_FINAL), input("")]);
        assert!(matches!(err, SaslScramError::UnexpectedChallenge));
    }

    #[test]
    fn the_default_iteration_bounds_hold() {
        for announced in [1, 4095] {
            let err = refused([input(announcing(announced))]);

            let SaslScramError::IterationCountTooLow { count, min: 4096 } = err else {
                panic!("i={announced}: expected IterationCountTooLow, got {err:?}");
            };

            assert_eq!(count, announced);
        }

        let err = refused([input(announcing(SASL_SCRAM_DEFAULT_MAX_ITERATIONS + 1))]);

        let SaslScramError::IterationCountTooHigh {
            count: 5_000_001,
            max: 5_000_000,
        } = err
        else {
            panic!("expected IterationCountTooHigh, got {err:?}");
        };
    }

    #[test]
    fn the_iteration_bounds_follow_the_options() {
        let opts = SaslScramOptions {
            min_iterations: Some(1000),
            max_iterations: Some(4096),
        };

        for (announced, accepted) in [(999, false), (1000, true), (4096, true), (4097, false)] {
            let script = [input(announcing(announced))];
            let (_, outcome) = scram_with(creds(), opts.clone(), script);

            let refused = match outcome {
                None => false,
                Some(Err(
                    SaslScramError::IterationCountTooLow { count, min: 1000 }
                    | SaslScramError::IterationCountTooHigh { count, max: 4096 },
                )) => count == announced,
                outcome => panic!("i={announced}: unexpected {outcome:?}"),
            };

            assert_eq!(refused, !accepted, "i={announced}");
        }
    }

    /// The floor is lowered to nothing, so what refuses these is the
    /// grammar and not the bounds.
    #[test]
    fn an_iteration_count_outside_the_grammar_is_refused() {
        let opts = SaslScramOptions {
            min_iterations: Some(0),
            max_iterations: None,
        };

        for announced in ["0", "+4096", "04096", "", "4096 "] {
            let script = [input(announcing(announced))];
            let (_, outcome) = scram_with(creds(), opts.clone(), script);

            assert!(
                matches!(outcome, Some(Err(SaslScramError::InvalidIterationCount))),
                "i={announced:?}: expected InvalidIterationCount, got {outcome:?}"
            );
        }
    }

    #[test]
    fn a_client_nonce_that_cannot_be_one_is_refused() {
        let nonces: [&[u8]; 7] = [
            b"",
            b"rOprNGfwEbeRWgbNE",
            b"rOprNGfwEbeRWgbNEkqO,",
            b"rOprNGfwEbeRWgbNEkq O",
            b"rOprNGfwEbeRWgbNEkq\x7f",
            b"rOprNGfwEbeRWgbNEkq\xc3\xa9",
            b"rOprNGfwEbeRWgbNEkq\xff",
        ];

        for nonce in nonces {
            let creds = SaslScramCreds {
                nonce: nonce.to_vec(),
                ..creds()
            };

            let (sent, outcome) = scram(creds, []);

            assert!(
                matches!(outcome, Some(Err(SaslScramError::InvalidNonce))),
                "nonce {nonce:?}: expected InvalidNonce, got {outcome:?}"
            );
            assert!(sent.is_empty());
        }

        let creds = SaslScramCreds {
            nonce: b"rOprNGfwEbeRWgbNEk".to_vec(),
            ..creds()
        };

        let (sent, _) = scram(creds, []);

        assert_eq!(sent, ["n,,n=user,r=rOprNGfwEbeRWgbNEk"]);
    }

    fn creds() -> SaslScramCreds {
        SaslScramCreds {
            username: "user".to_string(),
            password: SecretString::from("pencil".to_string()),
            nonce: CLIENT_NONCE.to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        }
    }

    /// A server-first-message announcing `count` iterations.
    fn announcing(count: impl Display) -> String {
        format!("r=rOprNGfwEbeRWgbNEkqOx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i={count}")
    }

    /// The failure of the default exchange against a script.
    fn refused(script: impl IntoIterator<Item = SaslAnswer>) -> SaslScramError {
        match scram(creds(), script).1 {
            Some(Err(err)) => err,
            outcome => panic!("expected a refusal, got {outcome:?}"),
        }
    }

    fn scram(
        creds: SaslScramCreds,
        script: impl IntoIterator<Item = SaslAnswer>,
    ) -> (Vec<String>, Option<Result<(), SaslScramError>>) {
        scram_with(creds, SaslScramOptions::default(), script)
    }

    /// The messages sent, as text, and the outcome.
    fn scram_with(
        creds: SaslScramCreds,
        opts: SaslScramOptions,
        script: impl IntoIterator<Item = SaslAnswer>,
    ) -> (Vec<String>, Option<Result<(), SaslScramError>>) {
        let (sent, outcome) = run(|io| sasl_scram_sha_256(io, creds, opts), script);

        let sent = sent.into_iter().map(|response| match response {
            SaslResponse::Send(payload) => String::from_utf8(payload).unwrap(),
            SaslResponse::Wait => panic!("SCRAM speaks first"),
        });

        (sent.collect(), outcome)
    }
}
