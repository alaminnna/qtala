use qtala_core::{
    decrypt, encrypt, encrypt_authenticated, identity_keypair, keypair_with_level, sign, verify,
    IdentityHandle, IdentityPublicHandle, Level, LiteEphemeralPool, PublicKeyHandle,
    SecretKeyHandle, Session, SESSION_SUITE_AES, SESSION_SUITE_AES_SHA256, SESSION_SUITE_CHACHA,
    SESSION_SUITE_CHACHA_SHA256,
};
use std::hint::black_box;
use std::time::Instant;

fn stats_us(v: &mut [f64]) -> (f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    let med = if n.is_multiple_of(2) {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    } else {
        v[n / 2]
    };
    let p95 = v[(((n as f64) * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1)];
    (med, p95)
}

fn bench<F: FnMut()>(name: &str, warmup: usize, iters: usize, mut f: F) {
    for _ in 0..warmup {
        f();
    }
    let mut v = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        v.push(t.elapsed().as_secs_f64() * 1e6);
    }
    let (med, p95) = stats_us(&mut v);
    println!(
        "{:<38} med={:>9.2} us  p95={:>9.2} us  (n={})",
        name, med, p95, iters
    );
}

fn main() {
    let msg = [0x42u8; 32];
    println!("=== QTala v0.10.2 Optimization Comparison (32B msg) ===");

    // --- Max (Triple Seal) ---
    let max_kp = keypair_with_level(Level::Max).unwrap();
    let max_pkh = PublicKeyHandle::from_bytes(&max_kp.public).unwrap();
    let max_skh = SecretKeyHandle::from_bytes(&max_kp.secret).unwrap();
    let max_ct = max_pkh.encrypt(&msg).unwrap();
    bench("Max enc (raw, 1MB hash+copy)", 5, 50, || {
        black_box(encrypt(&max_kp.public, &msg).unwrap());
    });
    bench("Max enc (PublicKeyHandle, cached)", 5, 50, || {
        black_box(max_pkh.encrypt(&msg).unwrap());
    });
    bench("Max dec (raw)", 2, 20, || {
        black_box(decrypt(&max_kp.secret, &max_ct).unwrap());
    });
    bench("Max dec (SecretKeyHandle)", 2, 20, || {
        black_box(max_skh.decrypt(&max_ct).unwrap());
    });

    // --- Balanced (ML-KEM-1024 + X25519) ---
    let bal_kp = keypair_with_level(Level::Balanced).unwrap();
    let bal_pkh = PublicKeyHandle::from_bytes(&bal_kp.public).unwrap();
    let bal_skh = SecretKeyHandle::from_bytes(&bal_kp.secret).unwrap();
    let bal_ct = bal_pkh.encrypt(&msg).unwrap();
    bench("Balanced enc (raw)", 10, 200, || {
        black_box(encrypt(&bal_kp.public, &msg).unwrap());
    });
    bench("Balanced enc (PublicKeyHandle)", 10, 200, || {
        black_box(bal_pkh.encrypt(&msg).unwrap());
    });
    bench("Balanced dec (raw)", 10, 200, || {
        black_box(decrypt(&bal_kp.secret, &bal_ct).unwrap());
    });
    bench("Balanced dec (SecretKeyHandle)", 10, 200, || {
        black_box(bal_skh.decrypt(&bal_ct).unwrap());
    });

    // --- Compact (ML-KEM-768 + X25519) ---
    let cmp_kp = keypair_with_level(Level::Compact).unwrap();
    let cmp_pkh = PublicKeyHandle::from_bytes(&cmp_kp.public).unwrap();
    let cmp_skh = SecretKeyHandle::from_bytes(&cmp_kp.secret).unwrap();
    let cmp_ct = cmp_pkh.encrypt(&msg).unwrap();
    bench("Compact enc (raw)", 10, 200, || {
        black_box(encrypt(&cmp_kp.public, &msg).unwrap());
    });
    bench("Compact enc (PublicKeyHandle)", 10, 200, || {
        black_box(cmp_pkh.encrypt(&msg).unwrap());
    });
    bench("Compact dec (raw)", 10, 200, || {
        black_box(decrypt(&cmp_kp.secret, &cmp_ct).unwrap());
    });
    bench("Compact dec (SecretKeyHandle)", 10, 200, || {
        black_box(cmp_skh.decrypt(&cmp_ct).unwrap());
    });

    // --- Lite (X25519 only, NOT quantum-safe) + Pool ---
    let lite_kp = keypair_with_level(Level::Lite).unwrap();
    let lite_pkh = PublicKeyHandle::from_bytes(&lite_kp.public).unwrap();
    let lite_skh = SecretKeyHandle::from_bytes(&lite_kp.secret).unwrap();
    let lite_ct = lite_pkh.encrypt(&msg).unwrap();
    bench("Lite enc (raw)", 10, 200, || {
        black_box(encrypt(&lite_kp.public, &msg).unwrap());
    });
    bench("Lite enc (PublicKeyHandle)", 10, 200, || {
        black_box(lite_pkh.encrypt(&msg).unwrap());
    });
    let mut pool = LiteEphemeralPool::new(&lite_pkh, 1024).unwrap();
    bench("Lite enc (LiteEphemeralPool, opt-in)", 10, 1000, || {
        black_box(pool.encrypt(&msg).unwrap());
    });
    bench("Lite dec (SecretKeyHandle)", 10, 200, || {
        black_box(lite_skh.decrypt(&lite_ct).unwrap());
    });

    // --- Sign / Verify (ML-DSA-87 + Ed25519) ---
    let id = identity_keypair().unwrap();
    let idh = IdentityHandle::from_secret(&id.secret).unwrap();
    let idph = IdentityPublicHandle::from_bytes(&id.public).unwrap();
    let sig = idh.sign(&msg).unwrap();
    bench("sign (raw)", 5, 100, || {
        black_box(sign(&id.secret, &msg).unwrap());
    });
    bench("sign (IdentityHandle, expanded)", 5, 100, || {
        black_box(idh.sign(&msg).unwrap());
    });
    bench("verify (raw)", 5, 200, || {
        verify(&id.public, &msg, &sig).unwrap();
    });
    bench("verify (IdentityPublicHandle)", 5, 200, || {
        idph.verify(&msg, &sig).unwrap();
    });
    bench("Max auth-enc (raw)", 2, 20, || {
        black_box(encrypt_authenticated(&max_kp.public, &id.secret, &msg).unwrap());
    });
    bench("Max auth-enc (both handles)", 2, 20, || {
        black_box(
            max_pkh
                .encrypt_authenticated_with_handle(&idh, &msg)
                .unwrap(),
        );
    });

    // --- Session ratchet comparison (0x11 vs 0x13 vs 0x12 vs 0x14) ---
    let mut ct_buf = [0u8; 94];
    let mut pt_buf = [0u8; 32];
    for (label, suite) in [
        ("Session 0x11 AES+HKDF-SHA512 rt", SESSION_SUITE_AES),
        ("Session 0x13 AES+HKDF-SHA256 rt", SESSION_SUITE_AES_SHA256),
        ("Session 0x12 ChaCha+HKDF-SHA512 rt", SESSION_SUITE_CHACHA),
        (
            "Session 0x14 ChaCha+HKDF-SHA256 rt",
            SESSION_SUITE_CHACHA_SHA256,
        ),
    ] {
        let (mut s1, hs) = Session::initiate_with_session_suite(&bal_kp.public, suite).unwrap();
        let mut s2 = Session::accept(&bal_kp.secret, &hs).unwrap();
        bench(label, 500, 10_000, || {
            let n = s1.send_into(&msg, &mut ct_buf).unwrap();
            let m = s2.recv_into(&ct_buf[..n], &mut pt_buf).unwrap();
            black_box(&pt_buf[..m]);
        });
    }
}
