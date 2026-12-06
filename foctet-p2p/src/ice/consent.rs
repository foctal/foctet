//! Post-nomination consent and authenticated admission to the ICE checklist.
use super::*;
use rice_stun_types::attribute::{IceControlled, IceControlling, Priority, UseCandidate};
use stun_types::{
    attribute::{
        Attribute, AttributeStaticType, ErrorCode, Fingerprint, MessageIntegrity,
        MessageIntegritySha256, Username, XorMappedAddress,
    },
    message::*,
};
use tokio::time::Instant;

const EXPIRY: Duration = Duration::from_secs(30);
pub(super) enum Action {
    Ignore,
    Reply(Vec<u8>),
    Check,
    Nominated,
}

pub(super) struct Consent {
    incoming: MessageIntegrityCredentials,
    outgoing: MessageIntegrityCredentials,
    local_user: String,
    remote_user: Username,
    triggered: Option<(Route, TransactionId)>,
    outstanding: Vec<(TransactionId, Instant)>,
    next: Instant,
    expires: Instant,
}
impl Consent {
    pub fn new(local: &Credentials, remote: &IceParameters) -> Self {
        let now = Instant::now();
        Self {
            incoming: ShortTermCredentials::new(local.passwd.clone()).into(),
            outgoing: ShortTermCredentials::new(remote.password.clone()).into(),
            local_user: format!("{}:{}", local.ufrag, remote.ufrag),
            remote_user: Username::new(&format!("{}:{}", remote.ufrag, local.ufrag))
                .expect("bounded credentials"),
            triggered: None,
            outstanding: vec![],
            next: now + EXPIRY,
            expires: now + EXPIRY,
        }
    }
    pub fn start(&mut self, now: Instant) {
        self.expires = now + EXPIRY;
        self.next = now;
    }
    pub fn deadline(&self) -> Instant {
        self.expires
    }
    pub fn wait(&self, now: Instant) -> Duration {
        self.next.min(self.expires).saturating_duration_since(now)
    }
    pub fn probe(&mut self, now: Instant) -> Result<Option<Vec<u8>>, Error> {
        if now >= self.expires {
            return Err(Error::Timeout);
        }
        if now < self.next {
            return Ok(None);
        }
        let mut msg = Message::builder_request(BINDING, MessageWriteVec::new());
        msg.add_attribute(&self.remote_user)
            .map_err(|_| Error::Offer)?;
        msg.add_message_integrity(&self.outgoing, IntegrityAlgorithm::Sha1)
            .map_err(|_| Error::Offer)?;
        msg.add_fingerprint().map_err(|_| Error::Offer)?;
        let data = msg.finish();
        let id = Message::from_bytes(&data)
            .map_err(|_| Error::Offer)?
            .transaction_id();
        self.outstanding
            .retain(|(_, t)| now.duration_since(*t) < EXPIRY);
        self.outstanding.push((id, now));
        let mut jitter = [0; 2];
        getrandom::fill(&mut jitter).map_err(|_| CoreError::RandomSource)?;
        self.next =
            now + Duration::from_millis(4000 + u64::from(u16::from_le_bytes(jitter)) % 2001);
        Ok(Some(data))
    }
    /// Rice marks a triggered check for an accepted remote nomination with
    /// USE-CANDIDATE internally. RFC 8445 section 7.1.2 reserves that
    /// attribute on the wire for the controlling side. Preserve its transaction
    /// ID so the response completes the checklist's original transaction.
    pub fn wire_check(
        &mut self,
        bytes: &[u8],
        route: Route,
        controlling: bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        if controlling {
            self.triggered = None;
        }
        let msg = Message::from_bytes(bytes).map_err(|_| Error::Offer)?;
        if !msg.has_class(MessageClass::Request) || !msg.has_attribute(Priority::TYPE) {
            return Ok(None);
        }
        let controlled_nomination = !controlling
            && msg.has_attribute(UseCandidate::TYPE)
            && msg.has_attribute(IceControlled::TYPE);
        let mut wire =
            Message::builder(msg.get_type(), msg.transaction_id(), MessageWriteVec::new());
        for (_, attr) in msg.iter_attributes() {
            match attr.get_type() {
                UseCandidate::TYPE if controlled_nomination => continue,
                MessageIntegrity::TYPE | MessageIntegritySha256::TYPE | Fingerprint::TYPE => break,
                Priority::TYPE => {
                    // The wire priority describes the peer-reflexive candidate
                    // the receiver could learn, preserving the local preference.
                    let priority = msg
                        .attribute::<Priority>()
                        .map_err(|_| Error::Offer)?
                        .priority();
                    wire.add_attribute(&Priority::new((110 << 24) | (priority & 0x00ff_ffff)))
                        .map_err(|_| Error::Offer)?;
                }
                _ => wire.add_attribute(&attr).map_err(|_| Error::Offer)?,
            }
        }
        wire.add_message_integrity(&self.outgoing, IntegrityAlgorithm::Sha1)
            .map_err(|_| Error::Offer)?;
        wire.add_fingerprint().map_err(|_| Error::Offer)?;
        if controlled_nomination {
            self.triggered = Some((route, msg.transaction_id()));
        }
        Ok(Some(wire.finish()))
    }
    pub fn receive(
        &mut self,
        data: &[u8],
        route: Route,
        nominated: bool,
        now: Instant,
    ) -> Result<Action, Error> {
        let Ok(msg) = Message::from_bytes(data) else {
            return Ok(Action::Ignore);
        };
        if !msg.has_method(BINDING) {
            return Ok(Action::Ignore);
        }
        if msg.has_class(MessageClass::Request) {
            if !msg
                .attribute::<Username>()
                .is_ok_and(|a| a.username() == self.local_user)
                || msg.validate_integrity(&self.incoming).is_err()
            {
                return Ok(Action::Ignore);
            }
            // PRIORITY is present on ICE connectivity checks (RFC 8445 section 7.1.1).
            if msg.has_attribute(Priority::TYPE) {
                let controlling = msg.has_attribute(IceControlling::TYPE);
                if controlling == msg.has_attribute(IceControlled::TYPE)
                    || (msg.has_attribute(UseCandidate::TYPE) && !controlling)
                {
                    return Ok(Action::Ignore);
                }
                return Ok(Action::Check);
            }
            if !nominated {
                return Ok(Action::Ignore);
            }
            let mut reply = Message::builder_success(&msg, MessageWriteVec::new());
            reply
                .add_attribute(&XorMappedAddress::new(route.1, msg.transaction_id()))
                .map_err(|_| Error::Offer)?;
            reply
                .add_message_integrity(&self.incoming, IntegrityAlgorithm::Sha1)
                .map_err(|_| Error::Offer)?;
            reply.add_fingerprint().map_err(|_| Error::Offer)?;
            return Ok(Action::Reply(reply.finish()));
        }
        if !msg.class().is_response() || msg.validate_integrity(&self.outgoing).is_err() {
            return Ok(Action::Ignore);
        }
        if self.triggered == Some((route, msg.transaction_id()))
            && msg.has_class(MessageClass::Success)
            && msg.attribute::<XorMappedAddress>().is_ok_and(|a| {
                let mapped = a.addr(msg.transaction_id());
                mapped.is_ipv4() == route.0.is_ipv4() && check_addresses(&[mapped]).is_ok()
            })
        {
            // The controlling peer nominated this pair, and the controlled
            // peer has now verified the reverse path, including when the NAT
            // changes the local candidate address seen in the response.
            self.triggered = None;
            return Ok(Action::Nominated);
        }
        if nominated
            && let Some(i) = self
                .outstanding
                .iter()
                .position(|(id, _)| *id == msg.transaction_id())
        {
            let (_, sent) = self.outstanding.swap_remove(i);
            if now >= self.expires || now.duration_since(sent) >= EXPIRY {
                return Err(Error::Timeout);
            }
            if msg.has_class(MessageClass::Success) {
                self.expires = now + EXPIRY;
            }
            if msg.has_class(MessageClass::Error)
                && msg.attribute::<ErrorCode>().is_ok_and(|e| e.code() == 403)
            {
                return Err(Error::Exhausted);
            }
            return Ok(Action::Ignore);
        }
        Ok(Action::Check)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn participant(local: &str, remote: &str) -> Consent {
        Consent::new(
            &Credentials::new(local.to_owned(), local.repeat(8)),
            &IceParameters {
                ufrag: remote.to_owned(),
                password: remote.repeat(8),
                candidates: Vec::new(),
            },
        )
    }

    #[test]
    fn authenticated_forbidden_response_revokes_current_consent() {
        let mut a = participant("alpha", "bravo");
        let addr = "127.0.0.1:1234".parse().unwrap();
        let start = Instant::now();
        a.start(start);
        let packet = a.probe(start).unwrap().unwrap();
        let req = Message::from_bytes(&packet).unwrap();
        let mut response = Message::builder_error(&req, MessageWriteVec::new());
        response
            .add_attribute(&ErrorCode::builder(ErrorCode::FORBIDDEN).build().unwrap())
            .unwrap();
        response
            .add_message_integrity(&a.outgoing, IntegrityAlgorithm::Sha1)
            .unwrap();
        response.add_fingerprint().unwrap();
        let bytes = response.finish();
        assert!(matches!(
            a.receive(&bytes, (addr, addr), true, start),
            Err(Error::Exhausted)
        ));
    }

    #[test]
    fn only_a_fresh_authenticated_response_on_the_selected_pair_extends_consent() {
        let mut a = participant("alpha", "bravo");
        let mut b = participant("bravo", "alpha");
        let addr = "127.0.0.1:1234".parse().unwrap();
        let from = (addr, addr);
        let start = Instant::now();
        a.start(start);
        let request = a.probe(start).unwrap().unwrap();
        assert!(matches!(
            b.receive(&request, from, false, start).unwrap(),
            Action::Ignore
        ));
        let Action::Reply(reply) = b.receive(&request, from, true, start).unwrap() else {
            panic!("expected consent response")
        };
        let later = start + Duration::from_secs(3);
        let mut foreign = participant("other", "bravo");
        foreign.start(start);
        foreign.probe(start).unwrap();
        foreign.receive(&reply, from, true, later).unwrap();
        assert_eq!(foreign.deadline(), start + EXPIRY);
        let mut damaged = reply.clone();
        // The XOR-MAPPED-ADDRESS precedes MESSAGE-INTEGRITY and is authenticated.
        damaged[29] ^= 1;
        a.receive(&damaged, from, true, later).unwrap();
        a.receive(&reply, from, false, later).unwrap();
        assert_eq!(a.deadline(), start + EXPIRY);
        a.receive(&reply, from, true, later).unwrap();
        assert_eq!(a.deadline(), later + EXPIRY);
        a.receive(&reply, from, true, later + Duration::from_secs(4))
            .unwrap();
        assert_eq!(a.deadline(), later + EXPIRY);
        assert!(matches!(a.probe(a.deadline()), Err(Error::Timeout)));
    }
}
