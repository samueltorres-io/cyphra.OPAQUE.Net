use super::*;

#[test]
fn rejects_malformed_base64() {
    assert!(base64_decode("%%%not-base64%%%").is_err());
}

#[test]
fn enforces_encoded_message_size_limit() {
    let allowed = "A".repeat(MAX_ENCODED_PROTOCOL_MESSAGE_LEN);
    let oversized = "A".repeat(MAX_ENCODED_PROTOCOL_MESSAGE_LEN + 1);

    assert!(base64_decode(&allowed).is_ok());
    assert!(base64_decode(&oversized).is_err());
}

#[test]
fn encode_secret_wipes_its_source() {
    let mut secret = [7u8; 32];
    let encoded = encode_secret(&mut secret);
    assert_eq!(BASE64.decode(&*encoded).unwrap(), [7u8; 32]);
    assert_eq!(secret, [0u8; 32]);
}

#[test]
fn rejects_non_base64_and_empty_protocol_input() {
    let reg = register(PASSWORD);
    assert!(server_start(&reg, "", Some(&reg.record)).is_err());
    assert!(server_start(&reg, "!!!", Some(&reg.record)).is_err());
    assert!(internal_get_server_public_key("").is_err());
}
