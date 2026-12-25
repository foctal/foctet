//! Choose an authenticated carrier for a single, already authorized route.
//! Route authorization, destination filtering and peer discovery belong to
//! the application. Only attempt transports allowed by the verified profile.

/// The carrier actually established by a dial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    /// Quion over UDP.
    Quic,
    /// muxtls over TCP.
    Muxtls,
}

/// Local protocol preference. A strict mode never starts the other dialer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Preference {
    /// Try QUIC first and allow TCP on explicit network unavailability.
    #[default]
    Auto,
    /// Require a QUIC path.
    QuicOnly,
    /// Require a TLS/TCP path.
    TlsOnly,
}

/// Result of selecting a carrier. The two dialers can have different types.
#[derive(Debug)]
pub enum Selected<Q, T> {
    /// The QUIC dialer succeeded.
    Quic(Q),
    /// The TLS/TCP dialer succeeded.
    Tls(T),
}

/// Failure during carrier establishment, before any application operation.
#[derive(Debug, thiserror::Error)]
pub enum DialError<E> {
    /// The path is unavailable, for example UDP is blocked. Use only
    /// for reachability errors before rendezvous or application data.
    #[error("path unavailable: {0}")]
    Unavailable(#[source] E),
    /// Authentication, policy, application or unclassified failure.
    /// Conversion via the question mark operator fails closed by default.
    #[error("carrier rejected: {0}")]
    Terminal(#[from] E),
}

impl Preference {
    /// Establish at most one carrier at a time. Bound the connect phase in
    /// each dialer and validate its certificate and ALPN before returning.
    /// Register a circuit or start a Foctet handshake only on the result.
    /// For a QUIC-only route, apply route eligibility before calling this
    /// method and never supply a relay as the TCP alternative.
    pub async fn dial<Q, T, E, QF, TF>(
        self,
        quic: impl FnOnce() -> QF,
        tls: impl FnOnce() -> TF,
    ) -> Result<Selected<Q, T>, DialError<E>>
    where
        QF: Future<Output = Result<Q, DialError<E>>>,
        TF: Future<Output = Result<T, DialError<E>>>,
    {
        if self != Self::TlsOnly {
            match quic().await {
                Ok(io) => return Ok(Selected::Quic(io)),
                Err(DialError::Unavailable(_)) if self == Self::Auto => {}
                Err(error) => return Err(error),
            }
        }
        tls().await.map(Selected::Tls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[tokio::test]
    async fn only_reachability_errors_allow_auto_fallback() {
        let unavailable = || async {
            Err::<(), _>(DialError::Unavailable(Error::from(
                ErrorKind::NetworkUnreachable,
            )))
        };
        async fn never() -> Result<(), DialError<Error>> {
            panic!("forbidden dial")
        }
        let tls = || async { Ok::<_, DialError<Error>>(7) };
        assert!(matches!(
            Preference::default().dial(unavailable, tls).await,
            Ok(Selected::Tls(7))
        ));
        let terminal =
            || async { Err::<(), _>(DialError::from(Error::from(ErrorKind::InvalidData))) };
        assert!(matches!(
            Preference::Auto.dial(terminal, never).await,
            Err(DialError::Terminal(_))
        ));
        assert!(matches!(
            Preference::QuicOnly.dial(unavailable, never).await,
            Err(DialError::Unavailable(_))
        ));
        assert!(matches!(
            Preference::TlsOnly.dial(never, tls).await,
            Ok(Selected::Tls(7))
        ));
        assert!(matches!(
            Preference::Auto.dial(tls, never).await,
            Ok(Selected::Quic(7))
        ));
    }
}
