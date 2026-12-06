#![no_main]
use foctet_core::{IdentityKeyPair, PeerIdentity, sign_ciphertext};
use foctet_sync::{
    Envelope, Receipt, TrustedDirectory,
    rpc::{Request, Response},
    state::Mutation,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&kind, body)) = data.split_first() else {
        return;
    };
    if body.len() > foctet_sync::MAX_ENVELOPE {
        return;
    }
    let magic = match kind % 7 {
        0 => b"FSE1",
        1 => b"FSR1",
        2 => b"FSD1",
        3 => b"FSQ1",
        4 => b"FSP1",
        _ => b"FSM1",
    };
    let mut wire = magic.to_vec();
    wire.extend_from_slice(body);
    match kind % 7 {
        0 => {
            let _ = Envelope::from_bytes(&wire);
        }
        1 => {
            let _ = Receipt::from_bytes(&wire);
        }
        2 => {
            let _ = TrustedDirectory::verify(&wire, [1; 16], 1, PeerIdentity::new([2; 32]));
        }
        3 => {
            let _ = Request::from_bytes(&wire);
        }
        4 => {
            let _ = Response::from_bytes(&wire);
        }
        5 => {
            let _ = Mutation::from_bytes(&wire);
        }
        _ if body.len() < 1985 => {
            let key = IdentityKeyPair::from_secret_key_bytes([31; 32]);
            let mut offer = sign_ciphertext(body, b"foctet p2p signed offer v1\0", &key).to_vec();
            offer.extend_from_slice(body);
            let _ = foctet_p2p::verify_advertisement(
                &offer,
                PeerIdentity::new(key.public_key()),
                [1; 32],
            );
        }
        _ => {}
    }
});
