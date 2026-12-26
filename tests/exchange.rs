//! The exchange request, answered the way a protocol crate answers it.
//!
//! The unit tests pin each mechanism's payloads against its own
//! specification. What they cannot pin is the part a protocol crate
//! depends on: that every mechanism behaves the same at the edges of an
//! exchange, so a single driver carries all of them. So everything here
//! is a property over the whole mechanism set, through the public API.
//!
//! Three are load-bearing: every mechanism opens the way its
//! specification speaks; every mechanism completes on `Done`, SCRAM
//! failing on it unless the server signature was verified; no mechanism
//! answers stray input with a success. Where the classes of mechanisms
//! genuinely differ, a predicate with an exhaustive match says which is
//! which, so a mechanism added later has to answer before this compiles.

#![cfg(feature = "client")]

use core::{fmt::Display, future::Future, pin::pin};

use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
};
use io_sasl::{
    exchange::*,
    login::*,
    mechanism::{Sasl, SaslMechanism},
    rfc4422::external::*,
    rfc4505::anonymous::*,
    rfc4616::plain::*,
    rfc4752::gssapi::*,
    rfc5801::{SaslGs2ChannelBinding, gs2_krb5::*},
    rfc7628::oauthbearer::*,
    xoauth2::*,
};
use secrecy::SecretString;

#[cfg(feature = "cram-md5")]
use io_sasl::rfc2195::cram_md5::*;

#[cfg(feature = "scram")]
use io_sasl::{
    rfc5801::SaslGs2ChannelBindingKind,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    rfc7677::scram_sha_256::*,
    scram_sha_512::*,
};

#[cfg(feature = "scram-sha-1")]
use io_sasl::rfc5802::scram_sha_1::*;

#[test]
fn every_mechanism_opens_the_way_its_specification_speaks() {
    for exchange in exchanges() {
        let tag = exchange.sasl.mechanism();
        let (sent, outcome) = drive(exchange.sasl, []);

        assert_eq!(outcome, None, "{tag:?} did not wait for the peer");

        match &sent[..] {
            [SaslResponse::Send(_)] => assert!(
                has_initial_response(tag),
                "{tag:?} sent a payload the protocol has nowhere to put"
            ),
            [SaslResponse::Wait] => assert!(
                !has_initial_response(tag),
                "{tag:?} asked for a challenge instead of opening the exchange"
            ),
            sent => panic!("{tag:?} opened with {sent:?}"),
        }
    }
}

#[test]
fn every_exchange_sends_the_payloads_its_specification_defines() {
    for exchange in exchanges() {
        let tag = exchange.sasl.mechanism();
        let script = exchange.script().chain([SaslAnswer::Done]);
        let (sent, outcome) = drive(exchange.sasl.clone(), script);

        assert_eq!(sent, exchange.responses, "{tag:?}");
        assert_eq!(outcome, Some(Ok(())), "{tag:?}");
    }
}

#[test]
fn an_early_end_completes_ok_unless_the_server_is_still_unproven() {
    for exchange in exchanges() {
        let tag = exchange.sasl.mechanism();
        let (_, outcome) = drive(exchange.sasl, [SaslAnswer::Done]);

        match outcome {
            Some(Ok(())) => assert!(
                !authenticates_the_server(tag),
                "{tag:?} accepted an exchange that ended before it verified the server"
            ),
            Some(Err(err)) => assert!(
                authenticates_the_server(tag),
                "{tag:?} refused an exchange it had nothing left to verify: {err}"
            ),
            None => panic!("{tag:?} did not complete on Done"),
        }
    }
}

/// The two points a peer can end the exchange at early: after the
/// client-first-message, and after the client-final-message.
#[cfg(feature = "scram")]
#[test]
fn scram_refuses_every_exchange_ending_before_the_server_proved_itself() {
    for script in [
        vec![SaslAnswer::Done],
        vec![SaslAnswer::Input(SERVER_FIRST.to_vec()), SaslAnswer::Done],
    ] {
        let creds = scram_creds(CLIENT_NONCE, SaslGs2ChannelBinding::Unsupported);
        let auth = sasl_scram_sha_256(
            Io::<SaslExchange>::new(),
            creds,
            SaslScramOptions::default(),
        );
        let (_, outcome) = run(auth, script);

        assert!(
            matches!(
                outcome,
                Some(Err(SaslScramError::ServerSignatureNotVerified))
            ),
            "got {outcome:?}"
        );
    }
}

/// A relay knows nothing of the round count, which belongs to the
/// security context of its caller: it forwards whatever it is fed.
#[test]
fn no_mechanism_answers_stray_input_with_a_success() {
    for exchange in exchanges() {
        let tag = exchange.sasl.mechanism();
        let stray = [const { SaslAnswer::Input(Vec::new()) }; EXTRA_INPUTS];
        let script = exchange.script().chain(stray);
        let (_, outcome) = drive(exchange.sasl.clone(), script);

        match outcome {
            Some(Ok(())) => panic!("{tag:?} answered stray input with success"),
            Some(Err(err)) => {
                assert!(refuses_stray_input(tag), "{tag:?} refused a token: {err}");
                assert!(err.contains("unexpected challenge"), "{tag:?}: {err}");
            }
            None => assert!(!refuses_stray_input(tag), "{tag:?} never refused"),
        }
    }
}

/// How many stray inputs a mechanism may absorb before it is expected to
/// have failed: the OAuth ones acknowledge a first one, read as the error
/// of the server.
const EXTRA_INPUTS: usize = 3;

/// One mechanism paired with the exchange it is expected to run.
struct Exchange {
    sasl: Sasl,
    challenges: Vec<&'static [u8]>,
    responses: Vec<SaslResponse>,
}

impl Exchange {
    /// An exchange opened by the client, one response per challenge after
    /// the first.
    fn new(
        sasl: impl Into<Sasl>,
        challenges: impl IntoIterator<Item = &'static [u8]>,
        responses: impl IntoIterator<Item = &'static [u8]>,
    ) -> Self {
        let responses = responses.into_iter().map(<[u8]>::to_vec);

        Self {
            sasl: sasl.into(),
            challenges: challenges.into_iter().collect(),
            responses: responses.map(SaslResponse::Send).collect(),
        }
    }

    fn script(&self) -> impl Iterator<Item = SaslAnswer> + use<> {
        let challenges = self.challenges.clone().into_iter();
        challenges.map(|challenge| SaslAnswer::Input(challenge.to_vec()))
    }
}

/// Runs the mechanism of some credentials, keeping a failure as its
/// message, since the mechanisms have unrelated error types.
fn drive(
    sasl: Sasl,
    script: impl IntoIterator<Item = SaslAnswer>,
) -> (Vec<SaslResponse>, Option<Result<(), String>>) {
    let io = Io::<SaslExchange>::new();

    match sasl {
        Sasl::Anonymous(creds) => named(run(sasl_anonymous(io, creds), script)),
        #[cfg(feature = "cram-md5")]
        Sasl::CramMd5(creds) => named(run(sasl_cram_md5(io, creds), script)),
        Sasl::External(creds) => named(run(sasl_external(io, creds), script)),
        Sasl::Gssapi(creds) => {
            let (sent, outcome) = run(sasl_gssapi(io, creds), script);
            (sent, outcome.map(Ok))
        }
        Sasl::Gs2Krb5(creds) => {
            let (sent, outcome) = run(sasl_gs2_krb5(io, creds), script);
            (sent, outcome.map(Ok))
        }
        Sasl::Login(creds) => named(run(sasl_login(io, creds), script)),
        Sasl::Plain(creds) => named(run(sasl_plain(io, creds), script)),
        Sasl::Oauthbearer(creds) => named(run(sasl_oauthbearer(io, creds), script)),
        Sasl::Xoauth2(creds) => named(run(sasl_xoauth2(io, creds), script)),
        #[cfg(feature = "scram-sha-1")]
        Sasl::ScramSha1(creds) => {
            let opts = SaslScramOptions::default();
            named(run(sasl_scram_sha_1(io, creds, opts), script))
        }
        #[cfg(feature = "scram")]
        Sasl::ScramSha256(creds) => {
            let opts = SaslScramOptions::default();
            named(run(sasl_scram_sha_256(io, creds, opts), script))
        }
        #[cfg(feature = "scram")]
        Sasl::ScramSha512(creds) => {
            let opts = SaslScramOptions::default();
            named(run(sasl_scram_sha_512(io, creds, opts), script))
        }
    }
}

fn named<E: Display>(
    (sent, outcome): (Vec<SaslResponse>, Option<Result<(), E>>),
) -> (Vec<SaslResponse>, Option<Result<(), String>>) {
    (
        sent,
        outcome.map(|result| result.map_err(|err| err.to_string())),
    )
}

/// Answers a mechanism from a script: what it sent, and its outcome
/// unless it still waits once the script is exhausted.
fn run<F: Future>(
    auth: F,
    script: impl IntoIterator<Item = SaslAnswer>,
) -> (Vec<SaslResponse>, Option<F::Output>) {
    let auth = pin!(auth);
    let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
    let mut script = script.into_iter();
    let mut sent = Vec::new();

    loop {
        match auth.resume() {
            PumpState::Yielded { request, answer } => {
                sent.push(request);

                match script.next() {
                    Some(reply) => answer.reply(reply),
                    None => return (sent, None),
                }
            }
            PumpState::Complete(outcome) => return (sent, Some(outcome)),
        }
    }
}

/// Whether the mechanism proves the server as well as itself, and so
/// has something to lose when an exchange ends early.
///
/// GSSAPI does, but inside tokens this crate relays without reading: the
/// guarantee belongs to the context of the caller.
///
/// The match is exhaustive on purpose: a mechanism added to the
/// vocabulary has to answer this question before the properties above
/// can run.
fn authenticates_the_server(mechanism: SaslMechanism) -> bool {
    match mechanism {
        SaslMechanism::Anonymous => false,
        SaslMechanism::CramMd5 => false,
        SaslMechanism::External => false,
        SaslMechanism::Gssapi => false,
        SaslMechanism::Gs2Krb5 => false,
        SaslMechanism::Gs2Krb5Plus => false,
        SaslMechanism::Login => false,
        SaslMechanism::Plain => false,
        SaslMechanism::OAuthBearer => false,
        SaslMechanism::XOAuth2 => false,
        SaslMechanism::ScramSha1 => true,
        SaslMechanism::ScramSha1Plus => true,
        SaslMechanism::ScramSha256 => true,
        SaslMechanism::ScramSha256Plus => true,
        SaslMechanism::ScramSha512 => true,
        SaslMechanism::ScramSha512Plus => true,
    }
}

/// Whether the mechanism opens the exchange, which decides what the
/// protocol crate may inline in its authentication command.
///
/// The match is exhaustive on purpose: a mechanism added to the
/// vocabulary has to answer this question before the properties above
/// can run.
fn has_initial_response(mechanism: SaslMechanism) -> bool {
    match mechanism {
        SaslMechanism::Anonymous => true,
        SaslMechanism::CramMd5 => false,
        SaslMechanism::External => true,
        SaslMechanism::Gssapi => true,
        SaslMechanism::Gs2Krb5 => true,
        SaslMechanism::Gs2Krb5Plus => true,
        SaslMechanism::Login => true,
        SaslMechanism::Plain => true,
        SaslMechanism::OAuthBearer => true,
        SaslMechanism::XOAuth2 => true,
        SaslMechanism::ScramSha1 => true,
        SaslMechanism::ScramSha1Plus => true,
        SaslMechanism::ScramSha256 => true,
        SaslMechanism::ScramSha256Plus => true,
        SaslMechanism::ScramSha512 => true,
        SaslMechanism::ScramSha512Plus => true,
    }
}

/// Whether the mechanism can tell that input it did not expect is
/// stray, which every mechanism computing its own payloads can and a
/// relay cannot.
///
/// The match is exhaustive on purpose: a mechanism added to the
/// vocabulary has to answer this question before the properties above
/// can run.
fn refuses_stray_input(mechanism: SaslMechanism) -> bool {
    match mechanism {
        SaslMechanism::Anonymous => true,
        SaslMechanism::CramMd5 => true,
        SaslMechanism::External => true,
        SaslMechanism::Gssapi => false,
        SaslMechanism::Gs2Krb5 => false,
        SaslMechanism::Gs2Krb5Plus => false,
        SaslMechanism::Login => true,
        SaslMechanism::Plain => true,
        SaslMechanism::OAuthBearer => true,
        SaslMechanism::XOAuth2 => true,
        SaslMechanism::ScramSha1 => true,
        SaslMechanism::ScramSha1Plus => true,
        SaslMechanism::ScramSha256 => true,
        SaslMechanism::ScramSha256Plus => true,
        SaslMechanism::ScramSha512 => true,
        SaslMechanism::ScramSha512Plus => true,
    }
}

fn exchanges() -> Vec<Exchange> {
    let anonymous = SaslAnonymousCreds {
        message: Some("alice@localhost".into()),
    };
    let external = SaslExternalCreds {
        authzid: Some("alice@localhost".into()),
    };
    let login = SaslLoginCreds {
        username: "alice".into(),
        password: SecretString::from("pencil"),
    };
    let plain = SaslPlainCreds {
        authzid: None,
        authcid: "alice".into(),
        passwd: SecretString::from("pencil"),
    };
    let oauthbearer = SaslOauthbearerCreds {
        username: "user@example.com".into(),
        host: "server.example.com".into(),
        port: 143,
        token: SecretString::from("vF9dft4qmT"),
    };
    let xoauth2 = SaslXoauth2Creds {
        username: "someuser@example.com".into(),
        token: SecretString::from("vF9dft4qmT"),
    };
    let gssapi = SaslGssapiCreds {
        token: b"first token".to_vec(),
    };
    let gs2_krb5 = SaslGs2Krb5Creds {
        token: b"first token".to_vec(),
        authzid: None,
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    };

    #[cfg_attr(
        not(any(feature = "cram-md5", feature = "scram")),
        expect(unused_mut)
    )]
    let mut exchanges = vec![
        Exchange::new(anonymous, [], [&b"alice@localhost"[..]]),
        Exchange::new(external, [], [&b"alice@localhost"[..]]),
        Exchange::new(login, [&b"Password:"[..]], [&b"alice"[..], b"pencil"]),
        Exchange::new(plain, [], [&b"\0alice\0pencil"[..]]),
        Exchange::new(
            oauthbearer,
            [],
            [&b"n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmT\x01\x01"[..]],
        ),
        Exchange::new(
            xoauth2,
            [],
            [&b"user=someuser@example.com\x01auth=Bearer vF9dft4qmT\x01\x01"[..]],
        ),
        Exchange::new(
            gssapi,
            [&b"second token"[..]],
            [&b"first token"[..], b"second token"],
        ),
        Exchange::new(
            gs2_krb5,
            [&b"second token"[..]],
            [&b"n,,first token"[..], b"second token"],
        ),
    ];

    #[cfg(feature = "cram-md5")]
    exchanges.push(Exchange {
        sasl: Sasl::CramMd5(SaslCramMd5Creds {
            username: "tim".into(),
            secret: SecretString::from("tanstaaftanstaaf"),
        }),
        challenges: vec![b"<1896.697170952@postoffice.reston.mci.net>"],
        responses: vec![
            SaslResponse::Wait,
            SaslResponse::Send(b"tim b913a602c7eda7a495b4e6e7334d3890".to_vec()),
        ],
    });

    #[cfg(feature = "scram")]
    exchanges.extend(scram_exchanges());

    #[cfg(feature = "scram-sha-1")]
    exchanges.push(Exchange::new(
        Sasl::ScramSha1(scram_creds(
            SHA1_CLIENT_NONCE,
            SaslGs2ChannelBinding::Unsupported,
        )),
        [SHA1_SERVER_FIRST, SHA1_SERVER_FINAL],
        [SHA1_CLIENT_FIRST, SHA1_CLIENT_FINAL, b""],
    ));

    exchanges
}

/// The `-PLUS` names are the same mechanisms with a binding in their
/// credentials, so a bound exchange stands for them.
#[cfg(feature = "scram")]
fn scram_exchanges() -> [Exchange; 3] {
    let bound = SaslGs2ChannelBinding::Bound {
        kind: SaslGs2ChannelBindingKind::TlsExporter,
        data: (0..8).collect(),
    };
    let unbound = scram_creds(CLIENT_NONCE, SaslGs2ChannelBinding::Unsupported);

    [
        Exchange::new(
            Sasl::ScramSha256(unbound.clone()),
            [SERVER_FIRST, SERVER_FINAL],
            [CLIENT_FIRST, CLIENT_FINAL, b""],
        ),
        Exchange::new(
            Sasl::ScramSha512(unbound),
            [SERVER_FIRST, SHA512_SERVER_FINAL],
            [CLIENT_FIRST, SHA512_CLIENT_FINAL, b""],
        ),
        Exchange::new(
            Sasl::ScramSha256(scram_creds(CLIENT_NONCE, bound)),
            [SERVER_FIRST, BOUND_SERVER_FINAL],
            [BOUND_CLIENT_FIRST, BOUND_CLIENT_FINAL, b""],
        ),
    ]
}

/// The exchange published in RFC 7677 section 3. The SHA-512 and -PLUS
/// answers to it were derived outside this crate, since no specification
/// publishes either.
#[cfg(feature = "scram")]
const CLIENT_NONCE: &[u8] = b"rOprNGfwEbeRWgbNEkqO";
#[cfg(feature = "scram")]
const CLIENT_FIRST: &[u8] = b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
#[cfg(feature = "scram")]
const SERVER_FIRST: &[u8] =
    b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
#[cfg(feature = "scram")]
const CLIENT_FINAL: &[u8] = b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
#[cfg(feature = "scram")]
const SERVER_FINAL: &[u8] = b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

#[cfg(feature = "scram")]
const SHA512_CLIENT_FINAL: &[u8] = b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=gMGXRcevScNtxZ6/8lQYpGtnsNAc3mGcmNomv+xnoOMw+3R2xNJdMNnzMlTN8PPC6wdp6dybEmDYXYTxwnYPJQ==";
#[cfg(feature = "scram")]
const SHA512_SERVER_FINAL: &[u8] =
    b"v=ZQnYEgWQMFmmsM8aQMF0nDDCy/AgCzkwk8CmMZYcMg0vSVlKDanekLtifDSeVGT4+5ZxXnJq199RVG2rR7N7Zw==";

#[cfg(feature = "scram")]
const BOUND_CLIENT_FIRST: &[u8] = b"p=tls-exporter,,n=user,r=rOprNGfwEbeRWgbNEkqO";
#[cfg(feature = "scram")]
const BOUND_CLIENT_FINAL: &[u8] = b"c=cD10bHMtZXhwb3J0ZXIsLAABAgMEBQYH,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=QAd7eifevIt6X/f2Cv9W4HLXcFLw7OayX8dQ2scckyI=";
#[cfg(feature = "scram")]
const BOUND_SERVER_FINAL: &[u8] = b"v=8dbpxwe4DaC4ESpY8u6aAvFeP2ks9+LClF/ADCxyWOE=";

/// The exchange published in RFC 5802 section 5.
#[cfg(feature = "scram-sha-1")]
const SHA1_CLIENT_NONCE: &[u8] = b"fyko+d2lbbFgONRv9qkxdawL";
#[cfg(feature = "scram-sha-1")]
const SHA1_CLIENT_FIRST: &[u8] = b"n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL";
#[cfg(feature = "scram-sha-1")]
const SHA1_SERVER_FIRST: &[u8] =
    b"r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";
#[cfg(feature = "scram-sha-1")]
const SHA1_CLIENT_FINAL: &[u8] =
    b"c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=";
#[cfg(feature = "scram-sha-1")]
const SHA1_SERVER_FINAL: &[u8] = b"v=rmF9pqV8S7suAoZWja4dJRkFsKQ=";

#[cfg(feature = "scram")]
fn scram_creds(nonce: &[u8], channel_binding: SaslGs2ChannelBinding) -> SaslScramCreds {
    SaslScramCreds {
        username: "user".into(),
        password: SecretString::from("pencil"),
        nonce: nonce.to_vec(),
        channel_binding,
    }
}
