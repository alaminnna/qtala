// Fixed QTala format test vector (tests/vectors/qtala-v1.json).
// TEST ONLY keys. Guards format compatibility across versions.
use qtala_core::*;
fn field(json: &str, name: &str) -> Vec<u8> {
    let pat = format!("\"{name}\":\"");
    let start = json.find(&pat).unwrap() + pat.len();
    let end = json[start..].find('"').unwrap() + start;
    (0..end - start)
        .step_by(2)
        .map(|i| u8::from_str_radix(&json[start + i..start + i + 2], 16).unwrap())
        .collect()
}
#[test]
fn fixed_vector_decrypts_and_verifies() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/vectors/qtala-v1.json"
    );
    let json = std::fs::read_to_string(path).unwrap();
    let pt = field(&json, "plaintext_hex");
    assert_eq!(
        decrypt(&field(&json, "secret_hex"), &field(&json, "ciphertext_hex")).unwrap(),
        pt
    );
    verify(
        &field(&json, "identity_public_hex"),
        &pt,
        &field(&json, "signature_hex"),
    )
    .unwrap();
}
