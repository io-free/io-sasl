#![no_main]

//! Coverage-guided fuzz target for every mechanism. One oracle,
//! applied uniformly: whatever a peer says, at whatever point it says
//! it, a mechanism must answer or fail, never panic.
//!
//! The credentials are fuzzed too, since they reach the wire: a username
//! carrying the very separators SCRAM-SHA-256 escapes is only
//! interesting if the target is allowed to generate one.

use core::{future::Future, pin::pin};

use arbitrary::Arbitrary;
use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
};
use io_sasl::{
    exchange::*,
    login::*,
    rfc2195::cram_md5::*,
    rfc4422::external::*,
    rfc4505::anonymous::*,
    rfc4616::plain::*,
    rfc4752::gssapi::*,
    rfc5801::{SaslGs2ChannelBinding, SaslGs2ChannelBindingKind, gs2_krb5::*},
    rfc5802::{SASL_SCRAM_MIN_NONCE_LEN, SaslScramCreds, SaslScramOptions, scram_sha_1::*},
    rfc7628::oauthbearer::*,
    rfc7677::scram_sha_256::*,
    scram_sha_512::*,
    xoauth2::*,
};
use libfuzzer_sys::fuzz_target;
use secrecy::SecretString;

/// The largest SCRAM iteration count the target derives.
///
/// NOTE: it is handed to the mechanisms as their ceiling, so a fuzzed
/// `i=4000000000` is refused rather than derived, and a ceiling that
/// stopped holding would show as a libFuzzer timeout.
const MAX_ITERATIONS: u32 = 1024;

/// The credentials and the peer's side of an exchange.
#[derive(Arbitrary, Debug)]
struct Exchange {
    username: String,
    password: String,
    token: String,
    host: String,
    port: u16,
    nonce: Vec<u8>,
    binding: Vec<u8>,
    challenges: Vec<Vec<u8>>,
    peer_finishes: bool,
}

fuzz_target!(|exchange: Exchange| {
    let io = Io::<SaslExchange>::new();

    exchange.drive(sasl_anonymous(io, exchange.anonymous()));
    exchange.drive(sasl_external(io, exchange.external()));
    exchange.drive(sasl_gssapi(io, exchange.gssapi()));
    exchange.drive(sasl_cram_md5(io, exchange.cram_md5()));
    exchange.drive(sasl_gs2_krb5(io, exchange.gs2_krb5()));
    exchange.drive(sasl_login(io, exchange.login()));
    exchange.drive(sasl_plain(io, exchange.plain()));
    exchange.drive(sasl_oauthbearer(io, exchange.oauthbearer()));
    exchange.drive(sasl_xoauth2(io, exchange.xoauth2()));

    // NOTE: every profile is driven both plain and bound, since the
    // binding reaches the wire twice, in the GS2 header and in the
    // c= field of a message the proof is computed over.
    for bound in [false, true] {
        exchange.drive(sasl_scram_sha_1(io, exchange.scram(bound), bounds()));
        exchange.drive(sasl_scram_sha_256(io, exchange.scram(bound), bounds()));
        exchange.drive(sasl_scram_sha_512(io, exchange.scram(bound), bounds()));
    }

    // The nonce as fuzzed, which the mechanism refuses unless it is one.
    let raw = SaslScramCreds {
        nonce: exchange.nonce.clone(),
        ..exchange.scram(false)
    };

    exchange.drive(sasl_scram_sha_256(io, raw, bounds()));
});

impl Exchange {
    /// Runs the mechanism through every challenge, stopping where a
    /// protocol crate stops.
    fn drive(&self, auth: impl Future) {
        let auth = pin!(auth);
        let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
        let mut challenges = self.challenges.iter();

        while let PumpState::Yielded { answer, .. } = auth.resume() {
            match challenges.next() {
                Some(challenge) => answer.reply(SaslAnswer::Input(challenge.clone())),
                None if self.peer_finishes => answer.reply(SaslAnswer::Done),
                None => return,
            }
        }
    }

    fn anonymous(&self) -> SaslAnonymousCreds {
        SaslAnonymousCreds {
            message: Some(self.username.clone()),
        }
    }

    fn login(&self) -> SaslLoginCreds {
        SaslLoginCreds {
            username: self.username.clone(),
            password: SecretString::from(self.password.clone()),
        }
    }

    fn plain(&self) -> SaslPlainCreds {
        SaslPlainCreds {
            authzid: None,
            authcid: self.username.clone(),
            passwd: SecretString::from(self.password.clone()),
        }
    }

    fn oauthbearer(&self) -> SaslOauthbearerCreds {
        SaslOauthbearerCreds {
            username: self.username.clone(),
            host: self.host.clone(),
            port: self.port,
            token: SecretString::from(self.token.clone()),
        }
    }

    fn xoauth2(&self) -> SaslXoauth2Creds {
        SaslXoauth2Creds {
            username: self.username.clone(),
            token: SecretString::from(self.token.clone()),
        }
    }

    fn cram_md5(&self) -> SaslCramMd5Creds {
        SaslCramMd5Creds {
            username: self.username.clone(),
            secret: SecretString::from(self.password.clone()),
        }
    }

    fn gs2_krb5(&self) -> SaslGs2Krb5Creds {
        SaslGs2Krb5Creds {
            token: self.token.clone().into_bytes(),
            authzid: Some(self.username.clone()),
            channel_binding: SaslGs2ChannelBinding::Bound {
                kind: SaslGs2ChannelBindingKind::TlsExporter,
                data: self.binding.clone(),
            },
        }
    }

    fn gssapi(&self) -> SaslGssapiCreds {
        SaslGssapiCreds {
            token: self.token.clone().into_bytes(),
        }
    }

    fn external(&self) -> SaslExternalCreds {
        SaslExternalCreds {
            authzid: Some(self.username.clone()),
        }
    }

    fn scram(&self, bound: bool) -> SaslScramCreds {
        let channel_binding = if bound {
            SaslGs2ChannelBinding::Bound {
                kind: SaslGs2ChannelBindingKind::TlsExporter,
                data: self.binding.clone(),
            }
        } else {
            SaslGs2ChannelBinding::Unsupported
        };

        // NOTE: the fuzzed bytes are folded onto the nonce alphabet and
        // padded, or nearly every exchange would end at its first step.
        let printable = |byte: &u8| match b'!' + byte % 94 {
            b',' => b'.',
            byte => byte,
        };

        let mut nonce: Vec<u8> = self.nonce.iter().map(printable).collect();
        nonce.resize(nonce.len().max(SASL_SCRAM_MIN_NONCE_LEN), b'A');

        SaslScramCreds {
            username: self.username.clone(),
            password: SecretString::from(self.password.clone()),
            nonce,
            channel_binding,
        }
    }
}

/// The iteration bounds every SCRAM profile is driven with.
fn bounds() -> SaslScramOptions {
    SaslScramOptions {
        min_iterations: Some(1),
        max_iterations: Some(MAX_ITERATIONS),
    }
}
