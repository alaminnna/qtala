use std::fs;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_qtala")
}

#[test]
fn cli_refuses_same_in_and_out() {
    let dir = std::env::temp_dir().join(format!("qtala-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let msg = dir.join("msg.bin");
    let pk = dir.join("pub.bin");
    let sk = dir.join("sec.bin");
    fs::write(&msg, b"hello").unwrap();

    // Generate a keypair via CLI.
    let st = Command::new(bin())
        .args(["keygen", pk.to_str().unwrap(), sk.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(st.success());

    // Silent overwrite of existing secret key MUST fail without --force.
    let st_overwrite = Command::new(bin())
        .args(["keygen", pk.to_str().unwrap(), sk.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(
        !st_overwrite.success(),
        "keygen must refuse overwriting existing files without --force"
    );

    // in == out MUST fail on encrypt.
    let st_same = Command::new(bin())
        .args([
            "encrypt",
            pk.to_str().unwrap(),
            msg.to_str().unwrap(),
            msg.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!st_same.success(), "encrypt must reject in == out");

    // Input file must remain untouched.
    assert_eq!(fs::read(&msg).unwrap(), b"hello");

    let _ = fs::remove_dir_all(&dir);
}
