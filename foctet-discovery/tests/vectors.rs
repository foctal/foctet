use data_encoding::HEXLOWER;
use foctet_core::IdentityKeyPair;
use foctet_discovery::*;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/discovery/v1.json")).unwrap()
}
fn bytes(v: &Value) -> Vec<u8> {
    HEXLOWER.decode(v.as_str().unwrap().as_bytes()).unwrap()
}
fn array<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn equal(actual: impl AsRef<[u8]>, expected: &Value) {
    assert_eq!(HEXLOWER.encode(actual.as_ref()), *expected)
}
fn key(v: &Value, name: &str) -> IdentityKeyPair {
    let k = IdentityKeyPair::from_secret_key_bytes(array(&v["seeds"][name]));
    equal(k.public_key(), &v["public_keys"][name]);
    k
}
#[test]
fn conformance() {
    let v = vectors();
    let input = &v["input"];
    let expected = &v["expected"];
    let a = key(&v, "A");
    let b = key(&v, "B");
    let service = key(&v, "service");
    let aid = a.endpoint_id();
    let bid = b.endpoint_id();
    assert_eq!(aid.to_string(), expected["endpoint_id_A"]);
    assert_eq!(expected["endpoint_id_A"].as_str().unwrap().parse(), Ok(aid));
    let p = array(&input["profile"]);
    let n = array(&input["namespace"]);
    let t = array(&input["attempt"]);
    let q = array(&input["connection"]);
    let now = input["unix_seconds"].as_u64().unwrap();
    let profile = DiscoveryProfile::new(
        p,
        n,
        1,
        "service.example.invalid",
        443,
        ServicePin {
            key: service.endpoint_id(),
            from: now,
            until: now + 60,
        },
    )
    .unwrap();
    let room = Credentials::default().room(p, n, bid, now).unwrap();
    let issue = || {
        Admission::issue(
            &service,
            room.digest(),
            q,
            array(&input["challenge_nonce"]),
            now,
        )
        .unwrap()
    };
    let (mut admission, challenge) = issue();
    equal(challenge.encode().unwrap(), &expected["challenge_record"]);
    let login = challenge
        .login(&profile, room, Role::Requester, &a, now)
        .unwrap();
    equal(login.encode().unwrap(), &expected["login_record"]);
    assert!(
        challenge
            .login(&profile, room, Role::Requester, &a, now + 16)
            .is_err()
    );
    assert!(
        issue()
            .0
            .admit(q, &login, p, n, Mode::Mutual, now + 5)
            .is_err()
    );
    assert!(
        issue()
            .0
            .admit([4; 16], &login, p, n, Mode::Mutual, now)
            .is_err()
    );
    assert!(admission.admit(q, &login, p, n, Mode::Mutual, now).is_ok());
    for bad in v["invalid"].as_array().unwrap() {
        let name = bad["mutate"].as_str().unwrap();
        if bad["operation"] != "xor" {
            assert!(matches!(
                admission.admit(q, &login, p, n, Mode::Mutual, now),
                Err(Error::Replay)
            ));
            continue;
        }
        let mut buf = bytes(if name.starts_with("private") {
            &v["private_case"]["expected"]["init_plaintext"]
        } else {
            &expected[name]
        });
        buf[bad["offset"].as_u64().unwrap() as usize] ^= bad["mask"].as_u64().unwrap() as u8;
        match name {
            "login_record" => assert!(
                Record::decode(&buf)
                    .and_then(|r| issue().0.admit(q, &r, p, n, Mode::Mutual, now))
                    .is_err()
            ),
            "challenge_record" => assert!(Record::decode(&buf).is_err()),
            "private_case.init_plaintext" => assert!(
                Credentials::private(array(&v["private_case"]["secret"]))
                    .unwrap()
                    .verify_init(
                        &array(&v["private_case"]["expected"]["control_binding"]),
                        &buf
                    )
                    .is_err()
            ),
            _ => panic!("unsupported mutation"),
        }
    }
    let gc = &v["guest_case"];
    let card = GuestCard::issue(
        p,
        n,
        bid,
        now,
        gc["expiry"].as_u64().unwrap(),
        array(&gc["secret"]),
    )
    .unwrap();
    let text = card.export();
    assert_eq!(*text, gc["expected"]["card"]);
    assert!(GuestCard::import(&text, p, n, now + 300).is_err());
    assert!(GuestCard::import(&text, p, n, now - 16).is_err());
    let card = GuestCard::import(&text, p, n, now).unwrap();
    for (creds, e) in [
        (Credentials::default(), expected),
        (
            Credentials::private(array(&v["private_case"]["secret"])).unwrap(),
            &v["private_case"]["expected"],
        ),
        (Credentials::guest(card), &gc["expected"]),
    ] {
        let r = creds.room(p, n, bid, now).unwrap();
        if r.mode != Mode::Mutual {
            equal(r.locator, &e["locator"])
        }
        equal(r.digest(), &e["room"]);
        let c = r.binding(t, aid).unwrap();
        equal(c, &e["control_binding"]);
        let init = creds.init(&c, array(&input["nonce_A"]), 1).unwrap();
        equal(init.bytes(), &e["init_plaintext"]);
        let init = creds.verify_init(&c, init.bytes()).unwrap();
        let pick = creds
            .pick(&c, &init, array(&input["nonce_B"]), Carrier::Tcp)
            .unwrap();
        equal(pick.bytes(), &e["pick_plaintext"]);
        let pick = creds.verify_pick(&c, &init, pick.bytes()).unwrap();
        equal(pick.exchange(&c, &init).unwrap(), &e["exchange_id"]);
        if r.mode == Mode::Guest {
            equal(init.comparison(&c), &e["comparison"])
        }
        if r.mode != Mode::Mutual {
            continue;
        }
        let tcp = &v["tcp_case"]["expected"];
        let ca = Candidates {
            leaf: &[],
            offer: &[],
        }
        .encode(Carrier::Tcp, true, aid, bid)
        .unwrap();
        equal(&ca, &e["tcp_initiator_candidates_plaintext"]);
        let cb = Candidates {
            leaf: &[],
            offer: &bytes(&tcp["signed_offer"]),
        }
        .encode(Carrier::Tcp, false, bid, aid)
        .unwrap();
        equal(&cb, &tcp["receiver_candidates_plaintext"]);
        let f = pick.transcript(&c, &init, &ca, &cb);
        equal(f, &tcp["transcript"]);
        equal(confirmation(&f, true), &tcp["confirm_request"]);
        equal(confirmation(&f, false), &tcp["confirm_response"]);
    }
    let lan = &v["lan_case"];
    let r = Credentials::default().room(LOCAL, n, bid, now).unwrap();
    equal(r.digest(), &lan["expected"]["room"]);
    equal(r.hint(now / 60).unwrap(), &lan["expected"]["hint"]);
    let nonce = array(&lan["nonce"]);
    equal(
        Record::Request {
            room: r.digest(),
            requester: aid,
            nonce,
        }
        .encode()
        .unwrap(),
        &lan["expected"]["request_record"],
    );
    equal(
        Record::Reply { nonce, attempt: t }.encode().unwrap(),
        &lan["expected"]["reply_record"],
    );
    let life = &v["lifecycle_case"];
    let l = array(&life["lease"]);
    use Record::*;
    for (name, r) in [
        (
            "registered",
            Registered {
                lease: l,
                expires: now + 120,
            },
        ),
        (
            "renew",
            Renew {
                lease: l,
                counter: 1,
            },
        ),
        (
            "pending",
            Pending {
                attempt: t,
                requester: aid,
                receiver: bid,
                expires: now + 90,
            },
        ),
        ("permit", Permit(t)),
        ("start", Start(t)),
        ("cancel", Cancel(t)),
        ("unavailable", Unavailable),
        ("released", Released(t)),
        ("unregister", Unregister(l)),
        ("delivered", Delivered(t)),
    ] {
        let mut raw = r.encode().unwrap();
        equal(&raw, &life["expected"][name]);
        assert!(Record::decode(&raw).unwrap() == r);
        raw.push(0);
        assert!(Record::decode(&raw).is_err());
    }
}
proptest::proptest! {
    #[test]
    fn canonical_or_rejected(input in proptest::collection::vec(proptest::num::u8::ANY,0..5300)){
        if let Ok(record)=Record::decode(&input){assert_eq!(record.encode().unwrap(),input)}
    }
}

#[test]
fn lease_and_reservation_generations() {
    let a = key(&vectors(), "A").endpoint_id();
    let b = key(&vectors(), "B").endpoint_id();
    let (owner, caller, lease, t) = ([1; 16], [2; 16], [3; 16], [4; 16]);
    let mut reg = Registration::grant(owner, lease, 100).unwrap();
    let mut r = Reservation::reserve(&reg, caller, t, a, b, 102).unwrap();
    assert_eq!(
        validate_pending(&r.pending(), Some(a), b, 102).unwrap(),
        (t, a, 90)
    );
    assert!(validate_pending(&r.pending(), Some(b), b, 102).is_err());
    assert!(r.permit(&reg, caller, &Record::Permit(t), 103).is_err());
    assert!(
        r.permit(&reg, owner, &Record::Permit([5; 16]), 103)
            .is_err()
    );
    assert!(r.permit(&reg, owner, &Record::Permit(t), 103).unwrap() == Record::Start(t));
    assert!(r.permit(&reg, owner, &Record::Permit(t), 103).is_err());
    assert!(
        r.validate_cancel(&reg, caller, &Record::Cancel(t), 104)
            .is_ok()
    );
    assert!(
        r.validate_cancel(&reg, owner, &Record::Cancel(t), 113)
            .is_err()
    );
    let renewal = Record::Renew { lease, counter: 1 };
    assert!(reg.renew(caller, &renewal, 175).is_err());
    assert!(
        reg.renew(owner, &renewal, 175).unwrap()
            == Record::Registered {
                lease,
                expires: 295
            }
    );
    assert!(reg.renew(owner, &renewal, 176).is_err());
    assert!(
        reg.renew(owner, &Record::Renew { lease, counter: 3 }, 176)
            .is_err()
    );
    assert!(reg.live(owner, 295).is_err());
    assert!(reg.live(owner, 174).is_err());
}

#[test]
fn profile_scope_and_negative_bodies() {
    let v = vectors();
    let a = key(&v, "A").endpoint_id();
    let b = key(&v, "B").endpoint_id();
    let pin = ServicePin {
        key: key(&v, "service").endpoint_id(),
        from: 1,
        until: 50,
    };
    for host in [
        "bad.host:443",
        "user@bad.host",
        "example.com/path",
        "127.0.0.1",
        "bad.host?",
        "-bad.host",
        "a..b",
    ] {
        assert!(DiscoveryProfile::new([1; 16], [2; 16], 1, host, 443, pin).is_err());
    }
    let profile = |version| {
        DiscoveryProfile::new([1; 16], [2; 16], version, "example.invalid", 443, pin).unwrap()
    };
    let mut p = profile(2);
    assert!(p.update(profile(1)).is_err());
    p.update(profile(3)).unwrap();
    let mutual = Credentials::default();
    let c = [2; 32];
    for mask in [0, 8, u16::MAX] {
        assert!(mutual.init(&c, [3; 16], mask).is_err())
    }
    let i = mutual.init(&c, [3; 16], 1).unwrap();
    assert!(mutual.pick(&c, &i, [3; 16], Carrier::Tcp).is_err());
    assert!(mutual.pick(&c, &i, [4; 16], Carrier::Punch).is_err());
    let mut bad = i.bytes().to_vec();
    bad[19] = 1;
    assert!(mutual.verify_init(&c, &bad).is_err());
    for carrier in [Carrier::Punch, Carrier::Ice] {
        let valid = Candidates {
            leaf: &[1; 1024],
            offer: &[2; 4096],
        }
        .encode(carrier, true, a, b)
        .unwrap();
        assert!(Candidates::decode(&valid, carrier, true, b, a).is_err());
        assert!(Candidates::decode(&valid, Carrier::Tcp, true, a, b).is_err());
        assert!(Candidates::decode(&valid, carrier, false, a, b).is_err());
        assert!(Candidates::decode(&valid, carrier, true, a, b).is_ok());
        assert!(Candidates::decode(&valid[..valid.len() - 1], carrier, true, a, b).is_err());
    }
}

#[test]
fn quic_transcripts() {
    let v = vectors();
    let cases: Value =
        serde_json::from_str(include_str!("fixtures/discovery/quic-v1.json")).unwrap();
    let a = key(&v, "A").endpoint_id();
    let b = key(&v, "B").endpoint_id();
    let c = array(&v["expected"]["control_binding"]);
    let creds = Credentials::default();
    for (name, carrier) in [("Quic", Carrier::Punch), ("Ice", Carrier::Ice)] {
        let case = &cases[name];
        let i = creds
            .init(&c, array(&v["input"]["nonce_A"]), carrier.bit())
            .unwrap();
        let p = creds
            .pick(&c, &i, array(&v["input"]["nonce_B"]), carrier)
            .unwrap();
        equal(p.exchange(&c, &i).unwrap(), &case["exchange"]);
        let ca = Candidates {
            leaf: &bytes(&case["leaf"]),
            offer: &bytes(&case["signed_A"]),
        }
        .encode(carrier, true, a, b)
        .unwrap();
        let cb = Candidates {
            leaf: &[],
            offer: &bytes(&case["signed_B"]),
        }
        .encode(carrier, false, b, a)
        .unwrap();
        equal(p.transcript(&c, &i, &ca, &cb), &case["transcript"]);
    }
}

#[test]
fn live_control_with_fixed_binding_and_both_key_orders() {
    use foctet_core::{ChannelBinding, MessageEndpoint, ProductionSessionAuth, Session};
    let v = vectors();
    let expected = &v["expected"];
    let t = array(&v["input"]["attempt"]);
    let c: Hash = array(&expected["control_binding"]);
    let init = bytes(&expected["init_plaintext"]);
    for (left, right) in [("A", "B"), ("B", "A")] {
        let a = key(&v, left);
        let b = key(&v, right);
        let (aid, bid) = (a.endpoint_id(), b.endpoint_id());
        let auth = |key, pin: EndpointId, binding: Hash| {
            ProductionSessionAuth::pinned_identity(key, pin.into())
                .with_channel_binding(ChannelBinding::new(binding).unwrap())
                .into_session_auth()
        };
        let (mut caller, request) =
            Session::try_new_initiator_with_auth(Default::default(), auth(a, bid, c)).unwrap();
        let responder = |binding| {
            Session::try_new_responder_with_auth(Default::default(), auth(b.clone(), aid, binding))
                .unwrap()
        };
        let mut wrong = c;
        wrong[0] ^= 1;
        assert!(responder(wrong).handle_control(&request).is_err());
        let mut receiver = responder(c);
        let reply = receiver.handle_control(&request).unwrap().unwrap();
        assert!(caller.handle_control(&reply).unwrap().is_none());
        let mut flights = Flights::start(t, aid, bid).unwrap();
        for (index, hello) in [request, reply].into_iter().enumerate() {
            let payload = hello.encode();
            assert_eq!(
                payload.len(),
                expected["hello_lengths"][index].as_u64().unwrap() as usize
            );
            let record = Record::Flight {
                attempt: t,
                step: index as u8 + 1,
                payload,
            };
            let (role, other) = if index == 0 {
                (Role::Requester, Role::Receiver)
            } else {
                (Role::Receiver, Role::Requester)
            };
            assert!(flights.advance(other, &record).is_err());
            flights.advance(role, &record).unwrap();
            assert!(flights.advance(role, &record).is_err());
        }
        let mut tx = MessageEndpoint::from_session_lease(caller.claim_message_endpoint().unwrap());
        let mut rx =
            MessageEndpoint::from_session_lease(receiver.claim_message_endpoint().unwrap());
        let sealed = tx.seal(0, 0, &init).unwrap();
        assert_eq!(
            sealed.len() - init.len(),
            expected["frame_overhead"].as_u64().unwrap() as usize
        );
        assert_eq!(rx.open(&sealed).unwrap().plaintext, init);
        assert!(rx.open(&sealed).is_err());
    }
}
