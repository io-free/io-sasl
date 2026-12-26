#![no_main]

//! Coverage-guided fuzz target for the server side. Whatever a client
//! sends, an exchange answers or fails, never panics, and never succeeds
//! without a positive verdict on the credentials it asked about.

use core::pin::pin;

use arbitrary::Arbitrary;
use io_free::{
    buffer::ReadBufferNone,
    io::Io,
    pump::{Pump, PumpState},
};
use io_sasl::server::*;
use libfuzzer_sys::fuzz_target;

/// The mechanism, the initial response, the responses that follow, `None`
/// standing for a cancellation, and the verdict.
#[derive(Arbitrary, Debug)]
struct Exchange {
    login: bool,
    initial_response: Option<Vec<u8>>,
    responses: Vec<Option<Vec<u8>>>,
    verdict: bool,
}

fuzz_target!(|exchange: Exchange| {
    let mechanism = if exchange.login {
        SaslServerMechanism::Login
    } else {
        SaslServerMechanism::Plain
    };

    let io = Io::<SaslServerVocab>::new();
    let server = pin!(sasl_server(io, mechanism, exchange.initial_response));
    let mut server = Pump::<SaslServerVocab, _, _>::new(server, ReadBufferNone::default());

    let mut responses = exchange.responses.into_iter();
    let mut verified = None;

    loop {
        match server.resume() {
            PumpState::Yielded { request, answer } => match request {
                SaslServerYield::Challenge(_) => {
                    let response = match responses.next() {
                        Some(Some(bytes)) => SaslClientResponse::Response(bytes),
                        Some(None) => SaslClientResponse::Cancel,
                        None => return,
                    };

                    answer.reply(SaslServerReply::Challenge(response));
                }
                SaslServerYield::Verify(creds) => {
                    assert!(verified.replace(creds.authcid).is_none(), "verified twice");
                    answer.reply(SaslServerReply::Verify(exchange.verdict));
                }
            },
            PumpState::Complete(Ok(identity)) => {
                assert!(exchange.verdict, "success without a positive verdict");
                assert_eq!(Some(identity.authcid), verified);
                return;
            }
            PumpState::Complete(Err(_)) => return,
        }
    }
});
