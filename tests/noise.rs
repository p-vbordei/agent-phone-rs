use agent_phone::did::{ed25519_priv_to_x25519, ed25519_pub_to_x25519};
use agent_phone::noise::{build_prologue, hmac_blake2s, InitiatorHandshake, ResponderHandshake};
use agent_phone::{encode_did_key, generate_key_pair};

#[test]
fn hmac_blake2s_deterministic_and_distinct() {
    let a = hmac_blake2s(&[1, 2, 3], &[4, 5, 6]);
    let b = hmac_blake2s(&[1, 2, 3], &[4, 5, 6]);
    let c = hmac_blake2s(&[1, 2, 3], &[4, 5, 7]);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn prologue_shape() {
    let p = build_prologue("did:key:zInit", "did:key:zResp");
    let text = String::from_utf8_lossy(&p);
    assert!(text.starts_with("agent-phone/1"));
    assert!(text.contains("did:key:zInit"));
    assert!(text.ends_with("did:key:zResp"));
}

#[test]
fn noise_xk_handshake_round_trip() {
    let init_ed = generate_key_pair();
    let resp_ed = generate_key_pair();
    let init_did = encode_did_key(&init_ed.public_key).unwrap();
    let resp_did = encode_did_key(&resp_ed.public_key).unwrap();
    let prologue = build_prologue(&init_did, &resp_did);

    let init_static_priv = ed25519_priv_to_x25519(&init_ed.private_key);
    let init_static_pub = ed25519_pub_to_x25519(&init_ed.public_key);
    let resp_static_priv = ed25519_priv_to_x25519(&resp_ed.private_key);
    let resp_static_pub = ed25519_pub_to_x25519(&resp_ed.public_key);

    let mut init = InitiatorHandshake::new(
        &prologue,
        init_static_priv,
        init_static_pub,
        resp_static_pub,
    );
    let mut resp = ResponderHandshake::new(&prologue, resp_static_priv, resp_static_pub);

    let m1 = init.write_message_1().unwrap();
    resp.read_message_1(&m1).unwrap();
    let m2 = resp.write_message_2().unwrap();
    init.read_message_2(&m2).unwrap();
    let m3 = init.write_message_3().unwrap();
    resp.read_message_3(&m3).unwrap();

    let mut init_t = init.finish();
    let mut resp_t = resp.finish();

    let ct1 = init_t.send(b"hi from initiator").unwrap();
    assert_eq!(resp_t.recv(&ct1).unwrap(), b"hi from initiator");
    let ct2 = resp_t.send(b"hi back").unwrap();
    assert_eq!(init_t.recv(&ct2).unwrap(), b"hi back");
}

#[test]
fn noise_xk_aborts_on_responder_static_mismatch() {
    let init_ed = generate_key_pair();
    let resp_ed = generate_key_pair();
    let other_ed = generate_key_pair();
    let prologue = build_prologue(
        &encode_did_key(&init_ed.public_key).unwrap(),
        &encode_did_key(&resp_ed.public_key).unwrap(),
    );
    let mut init = InitiatorHandshake::new(
        &prologue,
        ed25519_priv_to_x25519(&init_ed.private_key),
        ed25519_pub_to_x25519(&init_ed.public_key),
        ed25519_pub_to_x25519(&resp_ed.public_key),
    );
    let mut resp = ResponderHandshake::new(
        &prologue,
        ed25519_priv_to_x25519(&other_ed.private_key),
        ed25519_pub_to_x25519(&other_ed.public_key),
    );
    let m1 = init.write_message_1().unwrap();
    assert!(resp.read_message_1(&m1).is_err());
}
