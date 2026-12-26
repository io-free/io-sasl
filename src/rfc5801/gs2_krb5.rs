//! The GS2-KRB5 mechanism ([RFC 5801]), Kerberos through the GS2
//! bridge.
//!
//! The same Kerberos exchange as [`crate::rfc4752::gssapi`] and the
//! same relay: the tokens come from a security context this crate
//! cannot host, so the caller advances that context between two
//! tokens and this mechanism carries the SASL half. What GS2 adds is
//! the reason to prefer it. The client prefixes a header to its first
//! token naming the authorization identity and stating whether the
//! exchange is bound to the channel underneath, which gives Kerberos
//! the `-PLUS` name and the downgrade detection SCRAM already had, and
//! drops the security layer negotiation the older mechanism ends with
//! ([RFC 5801 section 12] explains the trade).
//!
//! The header is this crate's to write, so unlike the RFC 4752 relay
//! this one computes something: the flag, the escaped authorization
//! identity, and where the binding material joins them.
//!
//! # What the caller owes it
//!
//! The first token, in [`SaslGs2Krb5Creds::token`], obtained from its
//! context before the exchange starts, and the channel binding it
//! passed to that context, so that both ends describe the same
//! connection. Then, for every peer message, the caller feeds that
//! message to its context and answers with what the context produced.
//!
//! It cannot tell when the context is established, only the GSS layer
//! knowing that, and it verifies nothing: mutual authentication lives
//! inside the tokens.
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
//! use io_sasl::{
//!     exchange::*,
//!     rfc5801::{SaslGs2ChannelBinding, SaslGs2ChannelBindingKind, gs2_krb5::*},
//! };
//!
//! let creds = SaslGs2Krb5Creds {
//!     // Produced by the caller's Kerberos implementation, over the same
//!     // binding.
//!     token: b"first token".to_vec(),
//!     authzid: None,
//!     channel_binding: SaslGs2ChannelBinding::Bound {
//!         kind: SaslGs2ChannelBindingKind::TlsExporter,
//!         data: b"exported by the TLS session".to_vec(),
//!     },
//! };
//!
//! let auth = pin!(sasl_gs2_krb5(Io::<SaslExchange>::new(), creds));
//! let mut auth = Pump::<SaslExchange, _, _>::new(auth, ReadBufferNone::default());
//!
//! // The header the caller's context bound to, then the token itself.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! let first = b"p=tls-exporter,,first token";
//! assert_eq!(request, SaslResponse::Send(first.to_vec()));
//! answer.reply(SaslAnswer::Input(b"second token".to_vec()));
//!
//! // Every later token is relayed as it comes, the header belonging to
//! // the first message alone.
//! let PumpState::Yielded { request, answer } = auth.resume() else {
//!     panic!("expected a response");
//! };
//!
//! assert_eq!(request, SaslResponse::Send(b"second token".to_vec()));
//! answer.reply(SaslAnswer::Done);
//!
//! assert!(matches!(auth.resume(), PumpState::Complete(())));
//! ```
//!
//! [RFC 5801]: https://www.rfc-editor.org/rfc/rfc5801
//! [RFC 5801 section 12]: https://www.rfc-editor.org/rfc/rfc5801#section-12

use alloc::{string::String, vec::Vec};

use log::debug;

use io_free::{io::Io, vocab::Yields};

use crate::{exchange::*, rfc5801::SaslGs2ChannelBinding};

/// GS2-KRB5 mechanism credentials ([RFC 5801]).
///
/// The Kerberos credential stays in the caller's cache; what travels
/// here is the first token its context produced, plus what this crate
/// needs to write the header around it.
///
/// [RFC 5801]: https://www.rfc-editor.org/rfc/rfc5801
#[derive(Clone, Debug)]
pub struct SaslGs2Krb5Creds {
    /// The first GSS-API token, produced by the caller's security
    /// context before the exchange starts.
    pub token: Vec<u8>,
    /// The optional authorization identity, escaped into the header.
    pub authzid: Option<String>,
    /// The channel binding, which picks between `GS2-KRB5` and
    /// `GS2-KRB5-PLUS` and which the caller also passed to its own
    /// context.
    pub channel_binding: SaslGs2ChannelBinding,
}

/// Runs the GS2-KRB5 mechanism, relaying the tokens of a security
/// context the caller holds, the GS2 header before the first one.
///
/// It cannot fail: only the caller's context knows that the handshake is
/// over, so every token given is sent until the peer ends the exchange.
pub async fn sasl_gs2_krb5<V: Yields<SaslExchange>>(io: Io<V>, creds: SaslGs2Krb5Creds) {
    let header = creds.channel_binding.header(creds.authzid.as_deref());

    let mut token = header.into_bytes();
    token.extend_from_slice(&creds.token);
    debug!("gs2-krb5 header and initial token sent");

    while let SaslAnswer::Input(next) = io.sasl_send(token).await {
        debug!("gs2-krb5 token relayed");
        token = next;
    }

    debug!("gs2-krb5 exchange completed");
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::rfc5801::{SaslGs2ChannelBindingKind, gs2_krb5::*};

    #[test]
    fn the_header_opens_the_first_token_alone() {
        let answers = [input(b"second"), input(b""), SaslAnswer::Done];
        let creds = creds(SaslGs2ChannelBinding::Unsupported);
        let (sent, outcome) = run(|io| sasl_gs2_krb5(io, creds), answers);

        assert_eq!(sent, [send(b"n,,first token"), send(b"second"), send(b"")]);
        assert_eq!(outcome, Some(()));
    }

    #[test]
    fn the_authorization_identity_rides_in_the_header() {
        let creds = SaslGs2Krb5Creds {
            authzid: Some("alice".to_string()),
            ..creds(SaslGs2ChannelBinding::Unsupported)
        };

        let (sent, _) = run(|io| sasl_gs2_krb5(io, creds), []);

        assert_eq!(sent, [send(b"n,a=alice,first token")]);
    }

    /// The `y` flag is what lets a server supporting channel binding
    /// notice that its -PLUS name was stripped in flight.
    #[test]
    fn the_header_says_what_the_client_does_of_channel_binding() {
        let bound = SaslGs2ChannelBinding::Bound {
            kind: SaslGs2ChannelBindingKind::TlsExporter,
            data: b"binding".to_vec(),
        };

        let (sent, _) = run(|io| sasl_gs2_krb5(io, creds(bound)), []);
        assert_eq!(sent, [send(b"p=tls-exporter,,first token")]);

        let unused = SaslGs2ChannelBinding::Unused;
        let (sent, _) = run(|io| sasl_gs2_krb5(io, creds(unused)), []);
        assert_eq!(sent, [send(b"y,,first token")]);
    }

    fn creds(channel_binding: SaslGs2ChannelBinding) -> SaslGs2Krb5Creds {
        SaslGs2Krb5Creds {
            token: b"first token".to_vec(),
            authzid: None,
            channel_binding,
        }
    }
}
