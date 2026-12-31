//! Socket-bound authorization checks shared across service hosts.
//! The room owner still serializes updates, owns storage and retires failed deliveries.
use super::*;

pub const LEASE_SECONDS: u64 = 120;
pub const ATTEMPT_SECONDS: u64 = 90;
pub const PERMIT_SECONDS: u64 = 5;
pub const FLIGHT_SECONDS: u64 = 10;
pub const DECISION_SECONDS: u64 = 60;

/// Verify a positive remaining lifetime without adding to untrusted timestamps.
pub fn remaining(expires: u64, now: u64, limit: u64) -> Result<u64> {
    let left = expires.saturating_sub(now);
    if !(1..=limit).contains(&left) {
        return Err(Error::Expired);
    }
    Ok(left)
}

/// The lease belongs to the authenticated receiver socket, independent of its room's attempts.
pub struct Registration {
    owner: Id,
    lease: Id,
    counter: u64,
    expires: u64,
}
impl Registration {
    pub fn grant(owner: Id, lease: Id, now: u64) -> Result<Self> {
        check(owner != LOCAL && lease != LOCAL)?;
        Ok(Self {
            owner,
            lease,
            counter: 0,
            expires: now.checked_add(LEASE_SECONDS).ok_or(Error::Expired)?,
        })
    }
    pub fn record(&self) -> Record {
        Record::Registered {
            lease: self.lease,
            expires: self.expires,
        }
    }
    pub fn live(&self, owner: Id, now: u64) -> Result<()> {
        if owner != self.owner {
            return Err(Error::Authentication);
        }
        remaining(self.expires, now, LEASE_SECONDS).map(|_| ())
    }
    /// A duplicate or skipped renewal never extends the lease.
    pub fn renew(&mut self, owner: Id, record: &Record, now: u64) -> Result<Record> {
        self.live(owner, now)?;
        let Record::Renew { lease, counter } = *record else {
            return Err(Error::Invalid);
        };
        if self.lease != lease || self.counter.checked_add(1) != Some(counter) {
            return Err(Error::Replay);
        }
        let expires = now.checked_add(LEASE_SECONDS).ok_or(Error::Expired)?;
        self.counter = counter;
        self.expires = expires;
        Ok(self.record())
    }
    pub fn matches_unregister(&self, owner: Id, record: &Record, now: u64) -> Result<()> {
        self.live(owner, now)?;
        check(*record == Record::Unregister(self.lease))
    }
}

/// Validate both expected participants and the absolute deadline before Permit or Start.
pub fn validate_pending(
    record: &Record,
    expected: Option<EndpointId>,
    receiver: EndpointId,
    now: u64,
) -> Result<(Id, EndpointId, u64)> {
    let Record::Pending {
        attempt,
        requester,
        receiver: b,
        expires,
    } = *record
    else {
        return Err(Error::Invalid);
    };
    if receiver != b || b == requester || expected.is_some_and(|a| a != requester) {
        return Err(Error::Authentication);
    }
    check(attempt != LOCAL)?;
    Ok((
        attempt,
        requester,
        remaining(expires, now, ATTEMPT_SECONDS)?,
    ))
}

/// Portable, generation-bound service sequencing. Retire on any error or ambiguous delivery.
pub struct Reservation {
    owner: Id,
    lease: Id,
    caller: Id,
    attempt: Id,
    requester: EndpointId,
    receiver: EndpointId,
    expires: u64,
    deadline: u64,
    flights: Option<Flights>,
    next: u8,
    last: u64,
}
impl Reservation {
    pub fn reserve(
        reg: &Registration,
        caller: Id,
        attempt: Id,
        requester: EndpointId,
        receiver: EndpointId,
        now: u64,
    ) -> Result<Self> {
        reg.live(reg.owner, now)?;
        check(caller != LOCAL && caller != reg.owner && attempt != LOCAL && requester != receiver)?;
        Ok(Self {
            owner: reg.owner,
            lease: reg.lease,
            caller,
            attempt,
            requester,
            receiver,
            expires: now.checked_add(ATTEMPT_SECONDS).ok_or(Error::Expired)?,
            deadline: now + PERMIT_SECONDS,
            flights: None,
            next: 1,
            last: now,
        })
    }
    pub fn pending(&self) -> Record {
        Record::Pending {
            attempt: self.attempt,
            requester: self.requester,
            receiver: self.receiver,
            expires: self.expires,
        }
    }
    pub fn deadline(&self) -> u64 {
        self.deadline
    }
    fn validate(&self, reg: &Registration, now: u64) -> Result<()> {
        reg.live(self.owner, now)?;
        if self.lease != reg.lease || now < self.last || self.next > 6 {
            return Err(Error::Replay);
        }
        if now >= self.deadline {
            return Err(Error::Expired);
        }
        Ok(())
    }
    pub fn permit(&mut self, reg: &Registration, q: Id, r: &Record, now: u64) -> Result<Record> {
        self.validate(reg, now)?;
        if q != self.owner || self.flights.is_some() || *r != Record::Permit(self.attempt) {
            return Err(Error::Replay);
        }
        self.flights = Some(Flights::start(self.attempt, self.requester, self.receiver)?);
        self.last = now;
        self.deadline = self.expires.min(now.saturating_add(FLIGHT_SECONDS));
        Ok(Record::Start(self.attempt))
    }
    /// Commit before forwarding to the returned generation. Queue the final flight first.
    pub fn forward(
        &mut self,
        reg: &Registration,
        q: Id,
        r: &Record,
        mode: Mode,
        now: u64,
    ) -> Result<Id> {
        self.validate(reg, now)?;
        let (role, to) = if q == self.caller {
            (Role::Requester, self.owner)
        } else if q == self.owner {
            (Role::Receiver, self.caller)
        } else {
            return Err(Error::Authentication);
        };
        self.flights
            .as_mut()
            .ok_or(Error::Replay)?
            .advance(role, r)?;
        self.next += 1;
        self.last = now;
        let wait = if self.next == 4 || self.next == 5 && mode == Mode::Guest {
            DECISION_SECONDS
        } else {
            FLIGHT_SECONDS
        };
        self.deadline = self.expires.min(now.saturating_add(wait));
        Ok(to)
    }
    pub fn complete(&self) -> bool {
        self.next == 7
    }
    pub fn validate_cancel(&self, reg: &Registration, q: Id, r: &Record, now: u64) -> Result<()> {
        self.validate(reg, now)?;
        check((q == self.owner || q == self.caller) && *r == Record::Cancel(self.attempt))
    }
}
