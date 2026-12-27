//! QTala CLI: keygen / identity / encrypt / decrypt / sign / verify.
//! Secret key files are created atomically with mode 0600 on Unix (no
//! symlink follow, no silent overwrite — pass `--force` to overwrite).
//! Rejects `in == out`. Not yet independently audited.
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroize;

fn usage() -> ExitCode {
    eprintln!("qtala keygen <pub.out> <secret.out> [--force]\nqtala identity <pub.out> <secret.out> [--force]\nqtala encrypt <recipient.pub> <in> <out> [--pad] [--force]\nqtala decrypt <secret> <in> <out> [--force]\nqtala encrypt-auth <recipient.pub> <sender-identity.secret> <in> <out> [--force]\nqtala decrypt-auth <secret> <recipient.pub> <sender-identity.pub> <in> <out> [--force]\nqtala sign <identity.secret> <in> <sig.out> [--force]\nqtala verify <identity.pub> <in> <sig>");
    ExitCode::from(2)
}
fn read(p: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(p)
}
fn reject_same_file(in_path: &str, out_path: &str) -> Result<(), String> {
    if in_path == out_path {
        return Err("refusing to overwrite input file (in == out)".into());
    }
    if let (Ok(a), Ok(b)) = (
        Path::new(in_path).canonicalize(),
        Path::new(out_path).canonicalize(),
    ) {
        if a == b {
            return Err("refusing to overwrite input file (in == out)".into());
        }
    }
    Ok(())
}
fn write_file_safe(p: &str, b: &[u8], force: bool, secret: bool) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        // Reject symlinks before truncating/overwriting.
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to follow symlink",
                ));
            }
        }
        opts.create(true).truncate(true);
    } else {
        // Atomic exclusive creation: never follows symlinks, never overwrites.
        opts.create_new(true);
    }
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(p)?;
    #[cfg(unix)]
    if secret && force {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let _ = secret;
    f.write_all(b)?;
    f.sync_all()
}
fn run() -> Result<(), String> {
    let raw: Vec<String> = std::env::args().collect();
    let force = raw.iter().skip(1).any(|x| x == "--force");
    let a: Vec<String> = raw
        .into_iter()
        .enumerate()
        .filter(|(i, x)| *i == 0 || x != "--force")
        .map(|(_, x)| x)
        .collect();
    let e = |x: qtala_core::Error| x.to_string();
    let io = |x: std::io::Error| x.to_string();
    match a.get(1).map(|s| s.as_str()) {
        Some("keygen") if a.len() == 4 => {
            let kp = qtala_core::keypair().map_err(e)?;
            write_file_safe(&a[2], &kp.public, force, false).map_err(io)?;
            write_file_safe(&a[3], &kp.secret, force, true).map_err(io)?;
        }
        Some("identity") if a.len() == 4 => {
            let kp = qtala_core::identity_keypair().map_err(e)?;
            write_file_safe(&a[2], &kp.public, force, false).map_err(io)?;
            write_file_safe(&a[3], &kp.secret, force, true).map_err(io)?;
        }
        Some("encrypt") if a.len() == 5 || (a.len() == 6 && a[5] == "--pad") => {
            reject_same_file(&a[3], &a[4])?;
            let pk = read(&a[2]).map_err(io)?;
            let mut msg = read(&a[3]).map_err(io)?;
            let ct = qtala_core::encrypt_with_options(
                &pk,
                &msg,
                qtala_core::EncryptOptions {
                    pad_to_bucket: a.len() == 6,
                },
            );
            msg.zeroize();
            write_file_safe(&a[4], &ct.map_err(e)?, force, false).map_err(io)?;
        }
        Some("decrypt") if a.len() == 5 => {
            reject_same_file(&a[3], &a[4])?;
            let mut sk = read(&a[2]).map_err(io)?;
            let ct = read(&a[3]).map_err(io)?;
            let pt = qtala_core::decrypt(&sk, &ct);
            sk.zeroize();
            let mut pt = pt.map_err(e)?;
            let res = write_file_safe(&a[4], &pt, force, true).map_err(io);
            pt.zeroize();
            res?;
        }
        Some("encrypt-auth") if a.len() == 6 => {
            reject_same_file(&a[4], &a[5])?;
            let pk = read(&a[2]).map_err(io)?;
            let mut isk = read(&a[3]).map_err(io)?;
            let mut msg = read(&a[4]).map_err(io)?;
            let ct = qtala_core::encrypt_authenticated(&pk, &isk, &msg);
            isk.zeroize();
            msg.zeroize();
            write_file_safe(&a[5], &ct.map_err(e)?, force, false).map_err(io)?;
        }
        Some("decrypt-auth") if a.len() == 7 => {
            reject_same_file(&a[5], &a[6])?;
            let mut sk = read(&a[2]).map_err(io)?;
            let pk = read(&a[3]).map_err(io)?;
            let ipk = read(&a[4]).map_err(io)?;
            let ct = read(&a[5]).map_err(io)?;
            let pt = qtala_core::decrypt_authenticated(&sk, &pk, &ipk, &ct);
            sk.zeroize();
            let mut pt = pt.map_err(e)?;
            let res = write_file_safe(&a[6], &pt, force, true).map_err(io);
            pt.zeroize();
            res?;
        }
        Some("sign") if a.len() == 5 => {
            reject_same_file(&a[3], &a[4])?;
            let mut isk = read(&a[2]).map_err(io)?;
            let msg = read(&a[3]).map_err(io)?;
            let sig = qtala_core::sign(&isk, &msg);
            isk.zeroize();
            write_file_safe(&a[4], &sig.map_err(e)?, force, false).map_err(io)?;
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
