use agent_phone::did::{ed25519_priv_to_x25519, ed25519_pub_to_x25519};
use agent_phone::frame::FrameCipher;
use agent_phone::noise::{build_prologue, InitiatorHandshake, ResponderHandshake};
use agent_phone::{encode_did_key, generate_key_pair};

fn pair() -> (FrameCipher, FrameCipher) {
    let i = generate_key_pair();
    let r = generate_key_pair();
    let prologue = build_prologue(
        &encode_did_key(&i.public_key).unwrap(),
        &encode_did_key(&r.public_key).unwrap(),
    );
    let mut init = InitiatorHandshake::new(
        &prologue,
        ed25519_priv_to_x25519(&i.private_key),
        ed25519_pub_to_x25519(&i.public_key),
        ed25519_pub_to_x25519(&r.public_key),
    );
    let mut resp = ResponderHandshake::new(
        &prologue,
        ed25519_priv_to_x25519(&r.private_key),
        ed25519_pub_to_x25519(&r.public_key),
    );
    let m1 = init.write_message_1().unwrap();
    resp.read_message_1(&m1).unwrap();
    let m2 = resp.write_message_2().unwrap();
    init.read_message_2(&m2).unwrap();
    let m3 = init.write_message_3().unwrap();
    resp.read_message_3(&m3).unwrap();
    (
        FrameCipher::new(init.finish()),
        FrameCipher::new(resp.finish()),
    )
}

#[test]
fn frame_round_trip() {
    let (mut init, mut resp) = pair();
    let wire = init.seal(b"{\"hello\":\"world\"}").unwrap();
    assert_eq!(resp.open(&wire).unwrap(), b"{\"hello\":\"world\"}");
}

#[test]
fn frame_rejects_tampered_ciphertext() {
    let (mut init, mut resp) = pair();
    let mut wire = init.seal(b"x").unwrap();
    wire[0] ^= 0x80;
    assert!(resp.open(&wire).is_err());
}

#[test]
fn seal_rejects_oversize_plaintext() {
    let (mut init, _resp) = pair();
    let huge = vec![0u8; 65520];
    let result = init.seal(&huge);
    assert!(matches!(
        result,
        Err(agent_phone::error::Error::PlaintextTooLarge { .. })
    ));
}
