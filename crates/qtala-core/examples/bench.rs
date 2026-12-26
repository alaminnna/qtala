use std::time::Instant;
fn main() {
    let t = Instant::now();
    let kp = qtala_core::keypair().unwrap();
    println!("keygen_ms={:.1}", t.elapsed().as_secs_f64() * 1000.0);
    println!("public_key_bytes={}", kp.public.len());
    println!("secret_key_bytes={}", kp.secret.len());
    for size in [32usize, 1024, 1024 * 1024] {
        let msg = vec![0xABu8; size];
        let t = Instant::now();
        let ct = qtala_core::encrypt(&kp.public, &msg).unwrap();
        let enc = t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now();
        let pt = qtala_core::decrypt(&kp.secret, &ct).unwrap();
        let dec = t.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(pt, msg);
        println!(
            "msg_bytes={} ciphertext_bytes={} overhead={} encrypt_ms={:.2} decrypt_ms={:.2}",
            size,
            ct.len(),
            ct.len() - size,
            enc,
            dec
        );
    }
    // throughput small messages
    let n = 20;
    let t = Instant::now();
    for _ in 0..n {
        let _ = qtala_core::encrypt(&kp.public, b"hello").unwrap();
    }
    println!(
        "encrypt_small_msgs_per_sec={:.1}",
        n as f64 / t.elapsed().as_secs_f64()
    );
    let t = Instant::now();
    let id = qtala_core::identity_keypair().unwrap();
    println!(
        "identity_keygen_ms={:.2}",
        t.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "identity_public_bytes={} identity_secret_bytes={}",
        id.public.len(),
        id.secret.len()
    );
    let t = Instant::now();
    let sig = qtala_core::sign(&id.secret, b"bench").unwrap();
    println!(
        "sign_ms={:.2} signature_bytes={}",
        t.elapsed().as_secs_f64() * 1000.0,
        sig.len()
    );
    let t = Instant::now();
    qtala_core::verify(&id.public, b"bench", &sig).unwrap();
    println!("verify_ms={:.2}", t.elapsed().as_secs_f64() * 1000.0);
    let t = Instant::now();
    let act = qtala_core::encrypt_authenticated(&kp.public, &id.secret, b"bench").unwrap();
    println!(
        "auth_encrypt_ms={:.2} auth_ciphertext_bytes={}",
        t.elapsed().as_secs_f64() * 1000.0,
        act.len()
    );
    let (mut s1, hs) = qtala_core::Session::initiate(&kp.public).unwrap();
    let mut s2 = qtala_core::Session::accept(&kp.secret, &hs).unwrap();
    let n = 1000;
    let t = Instant::now();
    for _ in 0..n {
        let m = s1.send(b"hello session").unwrap();
        s2.recv(&m).unwrap();
    }
    println!(
        "session_msgs_per_sec={:.1}",
        n as f64 / t.elapsed().as_secs_f64()
    );
}
