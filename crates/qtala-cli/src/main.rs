//! QTala CLI: keygen / identity / encrypt / decrypt / sign / verify.
//! Secret key files are written 0600 on Unix. Not yet audited.
use std::process::ExitCode;
use zeroize::Zeroize;

fn usage() -> ExitCode {
    eprintln!("qtala keygen <pub.out> <secret.out>\nqtala identity <pub.out> <secret.out>\nqtala encrypt <recipient.pub> <in> <out> [--pad]\nqtala decrypt <secret> <in> <out>\nqtala encrypt-auth <recipient.pub> <sender-identity.secret> <in> <out>\nqtala decrypt-auth <secret> <recipient.pub> <sender-identity.pub> <in> <out>\nqtala sign <identity.secret> <in> <sig.out>\nqtala verify <identity.pub> <in> <sig>");
    ExitCode::from(2)
}
fn read(p: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(p)
}
fn write(p: &str, b: &[u8]) -> std::io::Result<()> {
    std::fs::write(p, b)
}
fn write_secret(p: &str, b: &[u8]) -> std::io::Result<()> {
    write(p, b)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
fn run() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    let e = |x: qtala_core::Error| x.to_string();
    let io = |x: std::io::Error| x.to_string();
    match a.get(1).map(|s| s.as_str()) {
        Some("keygen") if a.len() == 4 => {
            let kp = qtala_core::keypair().map_err(e)?;
            write(&a[2], &kp.public).map_err(io)?;
            write_secret(&a[3], &kp.secret).map_err(io)?;
        }
        Some("identity") if a.len() == 4 => {
            let kp = qtala_core::identity_keypair().map_err(e)?;
            write(&a[2], &kp.public).map_err(io)?;
            write_secret(&a[3], &kp.secret).map_err(io)?;
        }
        Some("encrypt") if a.len() == 5 || (a.len() == 6 && a[5] == "--pad") => {
            let pk = read(&a[2]).map_err(io)?;
            let mut msg = read(&a[3]).map_err(io)?;
            let ct = qtala_core::encrypt_with_options(
                &pk,
                &msg,
                qtala_core::EncryptOptions {
                    pad_to_bucket: a.len() == 6,
                },
            )
            .map_err(e)?;
            msg.zeroize();
            write(&a[4], &ct).map_err(io)?;
        }
        Some("decrypt") if a.len() == 5 => {
            let mut sk = read(&a[2]).map_err(io)?;
            let ct = read(&a[3]).map_err(io)?;
            let pt = qtala_core::decrypt(&sk, &ct).map_err(e)?;
            sk.zeroize();
            write(&a[4], &pt).map_err(io)?;
        }
        Some("encrypt-auth") if a.len() == 6 => {
            let pk = read(&a[2]).map_err(io)?;
            let mut isk = read(&a[3]).map_err(io)?;
            let msg = read(&a[4]).map_err(io)?;
            let ct = qtala_core::encrypt_authenticated(&pk, &isk, &msg).map_err(e)?;
            isk.zeroize();
            write(&a[5], &ct).map_err(io)?;
        }
        Some("decrypt-auth") if a.len() == 7 => {
            let mut sk = read(&a[2]).map_err(io)?;
            let pk = read(&a[3]).map_err(io)?;
            let ipk = read(&a[4]).map_err(io)?;
            let ct = read(&a[5]).map_err(io)?;
            let pt = qtala_core::decrypt_authenticated(&sk, &pk, &ipk, &ct).map_err(e)?;
            sk.zeroize();
            write(&a[6], &pt).map_err(io)?;
        }
        Some("sign") if a.len() == 5 => {
            let mut isk = read(&a[2]).map_err(io)?;
            let msg = read(&a[3]).map_err(io)?;
            let sig = qtala_core::sign(&isk, &msg).map_err(e)?;
            isk.zeroize();
            write(&a[4], &sig).map_err(io)?;
        }
        Some("verify") if a.len() == 5 => {
            let ipk = read(&a[2]).map_err(io)?;
            let msg = read(&a[3]).map_err(io)?;
            let sig = read(&a[4]).map_err(io)?;
            qtala_core::verify(&ipk, &msg, &sig).map_err(e)?;
            println!("signature OK");
        }
        _ => return Err("usage".into()),
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) if m == "usage" => usage(),
        Err(m) => {
            eprintln!("error: {m}");
            ExitCode::FAILURE
        }
    }
}
