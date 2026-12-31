use super::*;
use foctet_core::{ControlMessage, IdentityKeyPair, sign_ciphertext, verify_ciphertext};

pub const MAX_RECORD: usize = 5200;
pub const MAX_MESSAGE: usize = 5163;
pub const PATH: &str = "/v1/discovery";
pub const SUBPROTOCOL: &str = "foctet.discovery.v1";
const CHALLENGE: &[u8] = b"foctet/challenge/1";
const LOGIN: &[u8] = b"foctet/login/1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    Receiver = 1,
    Requester = 2,
}

/// A complete decoded FD01 record. Never log payloads. Decoding does not verify signatures.
#[derive(Clone, PartialEq, Eq)]
pub enum Record {
    Challenge {
        room: Hash,
        connection: Id,
        random: Hash,
        time: u64,
        signature: [u8; 64],
    },
    Login {
        room: Room,
        role: Role,
        author: EndpointId,
        challenge: Hash,
        signature: [u8; 64],
    },
    Registered {
        lease: Id,
        expires: u64,
    },
    Renew {
        lease: Id,
        counter: u64,
    },
    Pending {
        attempt: Id,
        requester: EndpointId,
        receiver: EndpointId,
        expires: u64,
    },
    Permit(Id),
    Start(Id),
    Flight {
        attempt: Id,
        step: u8,
        payload: Vec<u8>,
    },
    Cancel(Id),
    Unavailable,
    Released(Id),
    Unregister(Id),
    Delivered(Id),
    Request {
        room: Hash,
        requester: EndpointId,
        nonce: Id,
    },
    Reply {
        nonce: Id,
        attempt: Id,
    },
}

/// Validate before buffering any stream body.
pub fn body_len(header: &[u8; 7]) -> Result<usize> {
    check(&header[..4] == b"FD01")?;
    let n = u16::from_be_bytes([header[5], header[6]]) as usize;
    check(match header[4] {
        1 => n == 152,
        2 => n == 226,
        3 | 4 => n == 24,
        5 => n == 88,
        6 | 7 | 9 | 11..=13 => n == 16,
        8 => (60..=17 + MAX_MESSAGE).contains(&n),
        10 => n == 0,
        20 => n == 80,
        21 => n == 32,
        _ => false,
    })?;
    Ok(n)
}
fn flight_len(step: u8, n: usize) -> Result<()> {
    check(match step {
        1 => n == 199,
        2 => n == 167,
        3 => n == 89,
        4 => n == 88,
        5 | 6 => (43..=MAX_MESSAGE).contains(&n),
        _ => false,
    })
}
impl Record {
    /// Validate outbound records under the same grammar as inbound records.
    pub fn encode(&self) -> Result<Vec<u8>> {
        use Record::*;
        let (kind, body) = match self {
            Challenge {
                room,
                connection,
                random,
                time,
                signature,
            } => (
                1,
                [
                    room.as_slice(),
                    connection,
                    random,
                    &time.to_be_bytes(),
                    signature,
                ]
                .concat(),
            ),
            Login {
                room: r,
                role,
                author,
                challenge,
                signature,
            } => (
                2,
                [
                    r.profile.as_slice(),
                    &r.namespace,
                    &[r.mode as u8, *role as u8],
                    r.receiver.as_bytes(),
                    &r.locator,
                    author.as_bytes(),
                    challenge,
                    signature,
                ]
                .concat(),
            ),
            Registered { lease, expires } => {
                (3, [lease.as_slice(), &expires.to_be_bytes()].concat())
            }
            Renew { lease, counter } => (4, [lease.as_slice(), &counter.to_be_bytes()].concat()),
            Pending {
                attempt,
                requester,
                receiver,
                expires,
            } => (
                5,
                [
                    attempt.as_slice(),
                    requester.as_bytes(),
                    receiver.as_bytes(),
                    &expires.to_be_bytes(),
                ]
                .concat(),
            ),
            Permit(t) => (6, t.to_vec()),
            Start(t) => (7, t.to_vec()),
            Flight {
                attempt,
                step,
                payload,
            } => {
                flight_len(*step, payload.len())?;
                (8, [attempt.as_slice(), &[*step], payload].concat())
            }
            Cancel(t) => (9, t.to_vec()),
            Unavailable => (10, vec![]),
            Released(t) => (11, t.to_vec()),
            Unregister(l) => (12, l.to_vec()),
            Delivered(t) => (13, t.to_vec()),
            Request {
                room,
                requester,
                nonce,
            } => (20, [room.as_slice(), requester.as_bytes(), nonce].concat()),
            Reply { nonce, attempt } => (21, [nonce.as_slice(), attempt].concat()),
        };
        let raw = [
            b"FD01".as_slice(),
            &[kind],
            &(body.len() as u16).to_be_bytes(),
            &body,
        ]
        .concat();
        Self::decode(&raw)?;
        Ok(raw)
    }
    pub fn decode(mut b: &[u8]) -> Result<Self> {
        use Record::*;
        let header = take(&mut b)?;
        check(body_len(&header)? == b.len())?;
        let r = match header[4] {
            1 => {
                let room = take(&mut b)?;
                let connection = fresh(&mut b)?;
                let random = take(&mut b)?;
                check(random != [0; 32])?;
                Challenge {
                    room,
                    connection,
                    random,
                    time: number(&mut b)?,
                    signature: take(&mut b)?,
                }
            }
            2 => {
                let profile = fresh(&mut b)?;
                let namespace = take(&mut b)?;
                let [mode, role] = take(&mut b)?;
                let room = Room {
                    profile,
                    namespace,
                    mode: Mode::try_from(mode)?,
                    receiver: key(&mut b)?,
                    locator: take(&mut b)?,
                };
                room.validate()?;
                let author = key(&mut b)?;
                let role = match role {
                    1 if author == room.receiver => Role::Receiver,
                    2 if author != room.receiver => Role::Requester,
                    _ => return Err(Error::Invalid),
                };
                Login {
                    room,
                    role,
                    author,
                    challenge: take(&mut b)?,
                    signature: take(&mut b)?,
                }
            }
            3 => Registered {
                lease: fresh(&mut b)?,
                expires: number(&mut b)?,
            },
            4 => {
                let lease = fresh(&mut b)?;
                let counter = number(&mut b)?;
                check(counter != 0)?;
                Renew { lease, counter }
            }
            5 => {
                let attempt = fresh(&mut b)?;
                let requester = key(&mut b)?;
                let receiver = key(&mut b)?;
                check(requester != receiver)?;
                Pending {
                    attempt,
                    requester,
                    receiver,
                    expires: number(&mut b)?,
                }
            }
            6 => Permit(fresh(&mut b)?),
            7 => Start(fresh(&mut b)?),
            8 => {
                let attempt = fresh(&mut b)?;
                let [step] = take(&mut b)?;
                flight_len(step, b.len())?;
                Flight {
                    attempt,
                    step,
                    payload: b.to_vec(),
                }
            }
            9 => Cancel(fresh(&mut b)?),
            10 => Unavailable,
            11 => Released(fresh(&mut b)?),
            12 => Unregister(fresh(&mut b)?),
            13 => Delivered(fresh(&mut b)?),
            20 => Request {
                room: take(&mut b)?,
                requester: key(&mut b)?,
                nonce: fresh(&mut b)?,
            },
            21 => Reply {
                nonce: fresh(&mut b)?,
                attempt: fresh(&mut b)?,
            },
            _ => return Err(Error::Invalid),
        };
        Ok(r)
    }
    /// Verify the pinned service before signing a role-specific response.
    pub fn login(
        &self,
        profile: &DiscoveryProfile,
        room: Room,
        role: Role,
        local: &IdentityKeyPair,
        now: u64,
    ) -> Result<Self> {
        let Self::Challenge {
            room: r,
            time,
            signature,
            ..
        } = self
        else {
            return Err(Error::Invalid);
        };
        let author = local.endpoint_id();
        check(
            room.profile == profile.id()
                && room.namespace == profile.namespace()
                && *r == room.digest(),
        )?;
        if time.abs_diff(now) > 15 {
            return Err(Error::Expired);
        }
        let raw = self.encode()?;
        check(
            !profile
                .pins()
                .iter()
                .any(|pin| pin.key == author || pin.key == room.receiver),
        )?;
        if !profile.pins().iter().any(|pin| {
            pin.valid(now)
                && verify_ciphertext(&raw[7..95], CHALLENGE, *signature, pin.key.into()).is_ok()
        }) {
            return Err(Error::Authentication);
        }
        let mut login = Self::Login {
            room,
            role,
            author,
            challenge: hash(&[&raw]),
            signature: [0; 64],
        };
        let raw = login.encode()?;
        if let Self::Login { signature, .. } = &mut login {
            *signature = sign_ciphertext(&raw[7..169], LOGIN, local);
        }
        Ok(login)
    }
}

/// A single issued challenge. Bind each instance to exactly one service socket.
/// Drop on disconnect. Failed login consumes it too.
pub struct Admission {
    connection: Id,
    room: Hash,
    digest: Option<Hash>,
    service: EndpointId,
    issued: u64,
}
impl Admission {
    pub fn issue(
        service: &IdentityKeyPair,
        room: Hash,
        connection: Id,
        random: Hash,
        time: u64,
    ) -> Result<(Self, Record)> {
        let mut r = Record::Challenge {
            room,
            connection,
            random,
            time,
            signature: [0; 64],
        };
        let raw = r.encode()?;
        if let Record::Challenge { signature, .. } = &mut r {
            *signature = sign_ciphertext(&raw[7..95], CHALLENGE, service);
        }
        Ok((
            Self {
                connection,
                room,
                digest: Some(hash(&[&r.encode()?])),
                service: service.endpoint_id(),
                issued: time,
            },
            r,
        ))
    }
    /// Verify Q, time, exact record digest, author and expected operator policy.
    pub fn admit(
        &mut self,
        q: Id,
        login: &Record,
        profile: Id,
        namespace: Id,
        mode: Mode,
        now: u64,
    ) -> Result<(Room, Role, EndpointId)> {
        let digest = self.digest.take().ok_or(Error::Replay)?;
        let Record::Login {
            room,
            role,
            author,
            challenge,
            signature,
        } = login
        else {
            return Err(Error::Invalid);
        };
        if now < self.issued || now - self.issued >= 5 {
            return Err(Error::Expired);
        }
        check(
            q == self.connection
                && *challenge == digest
                && self.room == room.digest()
                && (room.profile, room.namespace, room.mode) == (profile, namespace, mode)
                && self.service != *author
                && self.service != room.receiver,
        )?;
        let raw = login.encode()?;
        verify_ciphertext(&raw[7..169], LOGIN, *signature, (*author).into())
            .map_err(|_| Error::Authentication)?;
        Ok((*room, *role, *author))
    }
}

/// One started sequence per attempt. Hosts must also check socket generation and deadlines.
pub struct Flights {
    attempt: Id,
    requester: EndpointId,
    receiver: EndpointId,
    next: u8,
}
impl Flights {
    pub fn start(attempt: Id, requester: EndpointId, receiver: EndpointId) -> Result<Self> {
        check(attempt != LOCAL && requester != receiver)?;
        Ok(Self {
            attempt,
            requester,
            receiver,
            next: 1,
        })
    }
    /// Validate direction, slot, shape and public hello author. No content claims on sealed slots.
    pub fn advance(&mut self, role: Role, record: &Record) -> Result<()> {
        let Record::Flight {
            attempt,
            step,
            payload,
        } = record
        else {
            return Err(Error::Invalid);
        };
        if *attempt != self.attempt
            || *step != self.next
            || (*step % 2 == 1) != (role == Role::Requester)
        {
            return Err(Error::Replay);
        }
        flight_len(*step, payload.len())?;
        if *step <= 2 {
            let hello = ControlMessage::decode(payload).map_err(|_| Error::Invalid)?;
            let (auth, expected) = match (step, hello) {
                (1, ControlMessage::ClientHello { auth: Some(a), .. }) => (a, self.requester),
                (2, ControlMessage::ServerHello { auth: Some(a), .. }) => (a, self.receiver),
                _ => return Err(Error::Invalid),
            };
            check(auth.identity_public_key == expected.to_bytes())?;
        }
        self.next += 1;
        Ok(())
    }
    pub fn complete(&self) -> bool {
        self.next == 7
    }
}
