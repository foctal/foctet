#![cfg_attr(docsrs, feature(doc_cfg))]
//! Foctet Core (Draft v0).
//!
//! `foctet-core` is the low-level protocol crate: framing, key derivation,
//! handshake/rekey state, replay protection, and the `application/foctet` body
//! envelope live here.
//!
//! If you already have split stream transports such as QUIC, WebTransport, or
//! WebSocket multiplexing, prefer `foctet-transport` for the recommended
//! handshake and channel builders.
//!
//! Main entry points:
//!
//! - [`frame`] for stream framing
//! - [`message`] and [`datagram`] for discrete-message / datagram shapes
//! - [`session`] for handshake and rekey
//! - [`body`] for one-shot HTTP/body envelopes
//! - [`io`] for blocking and runtime adapters
//!
//! The native handshake is authenticated by default. For production use, prefer
//! [`SessionAuthConfig`] with local identity keys, pinned [`PeerIdentity`]
//! values, and `require_peer_authentication(true)`.
//!
//! # Handshake Example
//!
//! ```rust
//! use foctet_core::{
//!     IdentityKeyPair, PeerIdentity, RekeyThresholds, Session, SessionAuthConfig, SessionState,
//! };
//!
//! let client_identity = IdentityKeyPair::from_secret_key_bytes([0x11; 32]);
//! let server_identity = IdentityKeyPair::from_secret_key_bytes([0x22; 32]);
//! let client_auth = SessionAuthConfig::new()
//!     .with_local_identity(client_identity.clone())
//!     .with_peer_identity(PeerIdentity::new(server_identity.public_key()))
//!     .require_peer_authentication(true);
//! let server_auth = SessionAuthConfig::new()
//!     .with_local_identity(server_identity)
//!     .with_peer_identity(PeerIdentity::new(client_identity.public_key()))
//!     .require_peer_authentication(true);
//!
//! let (mut initiator, client_hello) =
//!     Session::new_initiator_with_auth(RekeyThresholds::default(), client_auth);
//! let mut responder =
//!     Session::new_responder_with_auth(RekeyThresholds::default(), server_auth);
//! let server_hello = responder
//!     .handle_control(&client_hello)
//!     .expect("authenticated client hello")
//!     .expect("server hello");
//! initiator
//!     .handle_control(&server_hello)
//!     .expect("authenticated server hello");
//! assert_eq!(initiator.state(), SessionState::Active);
//! assert_eq!(responder.state(), SessionState::Active);
//! ```

/// Handshake authentication helpers and identity-key types.
pub mod auth;
/// One-shot body-complete encrypted envelope (`application/foctet`) helpers.
pub mod body;
/// Streaming (chunked) `application/foctet` body with per-chunk AEAD.
pub mod body_stream;
/// Control-plane message types used inside encrypted control frames.
pub mod control;
/// Cryptographic primitives and key-derivation helpers.
pub mod crypto;
/// Datagram-oriented endpoint (one frame per datagram) for UDP/QUIC/WebTransport.
pub mod datagram;
mod endpoint_id;
pub use endpoint_id::{EndpointId, InvalidEndpointId};
/// Frame wire format, parser/encoder, and framed transport adapters.
pub mod frame;
/// Runtime adapters and blocking I/O wrappers.
pub mod io;
/// Centralized protocol resource limits for the stream-oriented transports.
pub mod limits;
/// Message-oriented endpoint (one frame per discrete message) for raw WebSocket.
pub mod message;
/// Observability hooks for session lifecycle events (no key material exposed).
pub mod observe;
/// TLV payload encoding/decoding helpers for encrypted application bytes.
pub mod payload;
/// Replay-window tracking and duplicate-frame protection.
pub mod replay;
/// High-level blocking facade combining session/rekey and TLV application flow.
pub mod secure_channel;
/// Internal fail-closed outbound sequence allocation shared by all transport shapes.
mod sequence;
/// Session handshake/rekey state and key lifecycle handling.
pub mod session;
/// Detached authentication of encrypted objects by a pinned writer.
pub mod signature;
/// At-rest storage envelopes that bind a record's identity (namespace / id /
/// version) into the AEAD for zero-knowledge backends.
pub mod storage;
pub use signature::{sign_ciphertext, verify_ciphertext};

pub use auth::{
    AuthenticatedPeer, ChannelBinding, HANDSHAKE_AUTH_ED25519, HANDSHAKE_AUTH_NONE, HandshakeAuth,
    HandshakeSigner, IdentityKeyPair, MAX_CHANNEL_BINDING_LEN, PeerIdentity, ProductionSessionAuth,
    SessionAuthConfig,
};
pub use body::{
    BODY_MAGIC, BODY_PROFILE_V0, BODY_VERSION_V0, BodyEnvelopeError, BodyEnvelopeLimits, open_body,
    open_body_for_key_id, open_body_for_key_id_with_context, open_body_for_key_id_with_limits,
    open_body_with_context, open_body_with_limits, seal_body, seal_body_with_context,
    seal_body_with_limits,
};
pub use body_stream::{
    DecodedChunk, STREAM_CHUNK_OVERHEAD, STREAM_MAGIC, STREAM_NONCE_PREFIX_LEN, STREAM_PROFILE_V0,
    STREAM_VERSION_V0, StreamFrameDecoder, StreamItem, StreamOpener, StreamSealer,
};
pub use control::{ControlMessage, ControlMessageKind, MAX_CONTROL_MESSAGE_LEN};
pub use crypto::{
    Direction, EphemeralKeyPair, KeyHandle, TrafficKeys, decrypt_frame, decrypt_frame_with_key,
    derive_ratchet_root, derive_traffic_keys, dh_ratchet_step, encrypt_frame, make_nonce,
    random_session_salt, try_random_session_salt, x25519_shared_secret,
};
pub use datagram::{
    DATAGRAM_FRAME_OVERHEAD, DEFAULT_MAX_DATAGRAM_SIZE, DatagramConfig, DatagramEndpoint,
    DecodedDatagram,
};
pub use frame::{
    DRAFT_MAGIC, FRAME_HEADER_LEN, FoctetFramed, FoctetStream, Frame, FrameHeader,
    PROFILE_X25519_HKDF_XCHACHA20POLY1305, WIRE_VERSION_V0,
};
pub use limits::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_BUFFERED_TX_BYTES, DEFAULT_MAX_CIPHERTEXT_LEN,
    DEFAULT_MAX_OUTBOUND_STREAMS, DEFAULT_MAX_PLAINTEXT_LEN, DEFAULT_MAX_RETAINED_KEYS,
    MAX_OUTBOUND_STREAMS, MAX_RETAINED_KEYS, ProtocolLimits,
};
pub use message::{
    DEFAULT_MAX_MESSAGE_SIZE, DecodedMessage, MESSAGE_FRAME_OVERHEAD, MessageConfig,
    MessageEndpoint,
};
pub use observe::{SecurityMetric, SessionEvent, SessionObserver};
pub use payload::{Tlv, decode_tlvs, encode_tlvs, tlv_type};
pub use replay::{
    DEFAULT_MAX_REPLAY_WINDOWS, DEFAULT_REPLAY_WINDOW, MAX_REPLAY_WINDOW, MAX_REPLAY_WINDOWS,
    ReplayProtector, ReplayWindow,
};
pub use secure_channel::{AsyncSecureChannel, SecureChannel};
pub use session::{
    DatagramEndpointKeyLease, HandshakeRole, MessageEndpointKeyLease, PreparedRekey,
    RekeyThresholds, Session, SessionState,
};
pub use storage::{
    StorageRecord, open_signed_storage_record, open_storage_record,
    open_storage_record_with_limits, seal_signed_storage_record, seal_storage_record,
    seal_storage_record_with_limits,
};

use thiserror::Error;

/// Required action after a [`CoreError`] on a stateful protocol endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreErrorDisposition {
    /// The operation was rejected before state changed; the endpoint may be
    /// used again with corrected input or after backpressure is relieved.
    Recoverable,
    /// The endpoint/session must be discarded and a fresh authenticated
    /// session established. Continuing could conceal state divergence.
    Terminal,
}

/// Core protocol error type.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Frame header length is not `FRAME_HEADER_LEN`.
    #[error("invalid frame header length: {0}")]
    InvalidHeaderLength(usize),
    /// Frame magic is invalid.
    #[error("invalid frame magic")]
    InvalidMagic,
    /// Protocol version is unsupported.
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    /// Crypto profile is unsupported.
    #[error("unsupported profile: {0}")]
    UnsupportedProfile(u8),
    /// Header flags contain unknown bits.
    #[error("unknown or reserved flags are set: 0x{0:02x}")]
    UnknownFlags(u8),
    /// Header ciphertext length does not match payload length.
    #[error("ciphertext length mismatch: expected {expected}, got {actual}")]
    CiphertextLengthMismatch {
        /// Declared ciphertext length from frame header.
        expected: usize,
        /// Actual ciphertext length found in frame body.
        actual: usize,
    },
    /// AEAD operation failed.
    #[error("aead operation failed")]
    Aead,
    /// HKDF expansion failed.
    #[error("hkdf expand failed")]
    Hkdf,
    /// Symmetric key length is invalid.
    #[error("invalid key length")]
    InvalidKeyLength,
    /// Received key ID does not match expected one.
    #[error("unexpected key id: expected {expected}, got {actual}")]
    UnexpectedKeyId {
        /// Locally expected active key id.
        expected: u8,
        /// Key id found in the incoming frame.
        actual: u8,
    },
    /// Control payload is malformed.
    #[error("invalid control message")]
    InvalidControlMessage,
    /// Control payload is not valid for current protocol state.
    #[error("unexpected control message for current state")]
    UnexpectedControlMessage,
    /// Session operation was called in an invalid state.
    #[error("invalid session state")]
    InvalidSessionState,
    /// A rekey was initiated out of turn (the DH ratchet alternates between
    /// peers; only the side whose turn it is may initiate the next rekey).
    #[error("rekey not permitted: it is the peer's turn to ratchet")]
    RekeyNotPermitted,
    /// A prepared rekey must be resumed, committed, or safely cancelled before
    /// other channel operations can proceed.
    #[error("rekey transaction is already in progress")]
    RekeyInProgress,
    /// Session/shared secret is not available.
    #[error("missing session secret")]
    MissingSessionSecret,
    /// TLV payload is malformed.
    #[error("invalid tlv payload")]
    InvalidTlv,
    /// TLV payload exceeds configured limits.
    #[error("tlv payload too large")]
    TlvTooLarge,
    /// Replay check detected a duplicate frame.
    #[error("replay detected")]
    Replay,
    /// Frame sequence is outside replay window.
    #[error("frame is outside replay window")]
    ReplayWindowExceeded,
    /// Too many distinct `(key_id, stream_id)` replay windows are being tracked.
    #[error("replay window capacity exceeded")]
    ReplayCapacityExceeded,
    /// Too many distinct outbound stream IDs are being tracked.
    #[error("outbound stream capacity exceeded")]
    OutboundStreamCapacityExceeded,
    /// Frame exceeds configured size limits.
    #[error("frame exceeds configured limit")]
    FrameTooLarge,
    /// Outbound frame buffer exceeded its configured limit before the
    /// underlying I/O drained it; flush pending frames and retry.
    #[error("outbound buffer limit exceeded")]
    OutboundBufferLimitExceeded,
    /// A fallible allocation was rejected before outbound delivery began.
    #[error("resource allocation failed before delivery")]
    ResourceExhausted,
    /// Unexpected EOF while reading/writing frame bytes.
    #[error("unexpected eof")]
    UnexpectedEof,
    /// Underlying I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// The transport entered a terminal state after an ambiguous outbound I/O
    /// failure. It must not be reused because the peer may have received a
    /// frame whose delivery outcome cannot be determined locally.
    #[error("transport is terminal after an ambiguous outbound send failure")]
    TransportTerminal,
    /// X25519 produced a forbidden all-zero shared secret.
    #[error("invalid shared secret")]
    InvalidSharedSecret,
    /// The platform could not provide cryptographically secure randomness.
    #[error("secure random source unavailable")]
    RandomSource,
    /// Outbound sequence space is exhausted and must not wrap.
    #[error("sequence space exhausted")]
    SequenceExhausted,
    /// Rekey key identifier space is exhausted and must not wrap.
    #[error("key id space exhausted")]
    KeyIdExhausted,
    /// Peer authentication was required but not present.
    #[error("missing peer authentication")]
    MissingPeerAuthentication,
    /// Peer authentication failed validation.
    #[error("invalid peer authentication")]
    InvalidPeerAuthentication,
    /// Peer identity did not match the pinned expectation.
    #[error("peer identity mismatch")]
    PeerIdentityMismatch,
    /// An authenticated outer-channel binding was empty.
    #[error("channel binding must not be empty")]
    InvalidChannelBinding,
    /// An authenticated outer-channel binding exceeded its fixed resource limit.
    #[error("channel binding exceeds configured limit")]
    ChannelBindingTooLarge,
    /// The handshake did not complete within the configured deadline.
    #[error("handshake timed out")]
    HandshakeTimeout,
    /// A handshake was refused by connection-level admission control
    /// (rate limiting); retry later or drop the connection.
    #[error("handshake rate limited")]
    HandshakeRateLimited,
    /// The configured concurrent handshake/session admission cap was reached.
    #[error("handshake concurrency limit reached")]
    HandshakeConcurrencyLimited,
    /// A nonce-owning endpoint of this shape was already created for the session.
    #[error("session endpoint nonce domain already claimed")]
    EndpointAlreadyClaimed,
}

impl CoreError {
    /// Returns a low-cardinality, secret-free metric category when this error
    /// represents an operational security signal.
    pub const fn security_metric(&self) -> Option<SecurityMetric> {
        match self {
            Self::Aead => Some(SecurityMetric::AeadFailure),
            Self::Replay | Self::ReplayWindowExceeded => Some(SecurityMetric::ReplayRejected),
            Self::TlvTooLarge
            | Self::ReplayCapacityExceeded
            | Self::OutboundStreamCapacityExceeded
            | Self::FrameTooLarge
            | Self::OutboundBufferLimitExceeded
            | Self::ResourceExhausted
            | Self::ChannelBindingTooLarge
            | Self::HandshakeRateLimited
            | Self::HandshakeConcurrencyLimited => Some(SecurityMetric::LimitHit),
            Self::TransportTerminal => Some(SecurityMetric::AmbiguousSend),
            Self::MissingPeerAuthentication
            | Self::InvalidPeerAuthentication
            | Self::PeerIdentityMismatch
            | Self::HandshakeTimeout => Some(SecurityMetric::HandshakeFailed),
            _ => None,
        }
    }

    /// Classifies the error variant for retry decisions. Terminal endpoint or
    /// closed session state takes precedence: receive failures can close an
    /// endpoint even for variants recoverable during outbound validation.
    /// Stateless helpers retain no protocol state; apply their documented scope.
    pub const fn disposition(&self) -> CoreErrorDisposition {
        match self {
            Self::FrameTooLarge
            | Self::OutboundBufferLimitExceeded
            | Self::ResourceExhausted
            | Self::TlvTooLarge
            | Self::RekeyInProgress
            | Self::InvalidChannelBinding
            | Self::ChannelBindingTooLarge
            | Self::OutboundStreamCapacityExceeded
            | Self::HandshakeRateLimited
            | Self::HandshakeConcurrencyLimited
            | Self::EndpointAlreadyClaimed => CoreErrorDisposition::Recoverable,
            Self::RandomSource
            | Self::InvalidHeaderLength(_)
            | Self::InvalidMagic
            | Self::UnsupportedVersion(_)
            | Self::UnsupportedProfile(_)
            | Self::UnknownFlags(_)
            | Self::CiphertextLengthMismatch { .. }
            | Self::Aead
            | Self::Hkdf
            | Self::InvalidKeyLength
            | Self::UnexpectedKeyId { .. }
            | Self::InvalidControlMessage
            | Self::UnexpectedControlMessage
            | Self::InvalidSessionState
            | Self::RekeyNotPermitted
            | Self::MissingSessionSecret
            | Self::InvalidTlv
            | Self::Replay
            | Self::ReplayWindowExceeded
            | Self::ReplayCapacityExceeded
            | Self::UnexpectedEof
            | Self::Io(_)
            | Self::TransportTerminal
            | Self::InvalidSharedSecret
            | Self::SequenceExhausted
            | Self::KeyIdExhausted
            | Self::MissingPeerAuthentication
            | Self::InvalidPeerAuthentication
            | Self::PeerIdentityMismatch
            | Self::HandshakeTimeout => CoreErrorDisposition::Terminal,
        }
    }
}

#[cfg(test)]
mod error_disposition_tests {
    use super::{CoreError, CoreErrorDisposition, SecurityMetric};

    #[test]
    fn classifies_backpressure_as_recoverable_and_protocol_failures_as_terminal() {
        assert_eq!(
            CoreError::OutboundBufferLimitExceeded.disposition(),
            CoreErrorDisposition::Recoverable
        );
        assert_eq!(
            CoreError::RekeyInProgress.disposition(),
            CoreErrorDisposition::Recoverable
        );
        assert_eq!(
            CoreError::ResourceExhausted.disposition(),
            CoreErrorDisposition::Recoverable
        );
        assert_eq!(
            CoreError::Aead.disposition(),
            CoreErrorDisposition::Terminal
        );
        assert_eq!(
            CoreError::SequenceExhausted.disposition(),
            CoreErrorDisposition::Terminal
        );
    }

    #[test]
    fn security_metrics_are_stable_and_low_cardinality() {
        assert_eq!(
            CoreError::Aead.security_metric(),
            Some(SecurityMetric::AeadFailure)
        );
        assert_eq!(
            CoreError::TransportTerminal.security_metric(),
            Some(SecurityMetric::AmbiguousSend)
        );
        assert_eq!(
            SecurityMetric::AmbiguousSend.as_str(),
            "foctet.send.ambiguous"
        );
    }
}
