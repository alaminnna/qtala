use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use qtala_core::{keypair_with_level, Level, Session, SUITE_AES_GCM, SUITE_CHACHA};
use sha2::Sha256;
use std::hint::black_box;
use std::time::Instant;

const WARMUP: usize = 500;
const SAMPLES: usize = 10_000;

fn stats_us(v: &mut [f64]) -> (f64, f64, f64) {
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
    (med, p95, v[0])
}

fn report(name: &str, v: &mut [f64]) {
    let (med, p95, min) = stats_us(v);
    let ms = med / 1000.0;
    let mps = if med > 0.0 { 1_000_000.0 / med } else { 0.0 };
    println!(
        "{:<34} med={:>7.3} us ({:.5} ms) | p95={:>7.3} us | min={:>6.3} us | {:>10.0} ops/s",
        name, med, ms, p95, min, mps
    );
}

fn main() {
    let label = std::env::args().nth(1).unwrap_or_else(|| "run".into());
    println!("=== Session God-Mode Benchmark ({label}, n={SAMPLES}, 32B msg) ===");
    let msg = [0x42u8; 32];
    let aad = [0x11u8; 46];

    // 1. Raw AES-256-GCM baseline (no ratchet, pre-initialized cipher)
    let raw_key = [0x77u8; 32];
    let aes = Aes256Gcm::new(&raw_key.into());
    let mut v = Vec::with_capacity(SAMPLES);
    for i in 0..(WARMUP + SAMPLES) {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&(i as u64).to_le_bytes());
        let t = Instant::now();
        let mut buf = msg;
        let tag = aes
            .encrypt_inout_detached((&nonce).into(), &aad, buf.as_mut_slice().into())
            .unwrap();
        black_box((buf, tag));
        if i >= WARMUP {
            v.push(t.elapsed().as_secs_f64() * 1e6);
        }
    }
    report("raw AES-256-GCM (in-place, no KDF)", &mut v);

    // 2. Reference Signal-style symmetric ratchet: HKDF-SHA256 + ChaCha20-Poly1305
    let mut sig_chain = [0x55u8; 32];
    let mut v_sig = Vec::with_capacity(SAMPLES);
    for i in 0..(WARMUP + SAMPLES) {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&(i as u64).to_le_bytes());
        let t = Instant::now();
        let hk = Hkdf::<Sha256>::new(None, &sig_chain);
        let mut mk = [0u8; 32];
        hk.expand(b"msg", &mut mk).unwrap();
        let mut next = [0u8; 32];
        hk.expand(b"next", &mut next).unwrap();
        sig_chain = next;
        let ch = ChaCha20Poly1305::new(&mk.into());
        let mut b = msg;
        let tg = ch
            .encrypt_inout_detached((&nonce).into(), &aad, b.as_mut_slice().into())
            .unwrap();
        black_box((b, tg));
        if i >= WARMUP {
            v_sig.push(t.elapsed().as_secs_f64() * 1e6);
        }
    }
    report("Signal-style HKDF-SHA256+ChaCha", &mut v_sig);

    // 3. QTala Session AES-256-GCM (allocating send/recv)
    let kp_aes = keypair_with_level(Level::Balanced).unwrap();
    let (mut s1, hs) = Session::initiate_with_suite(&kp_aes.public, SUITE_AES_GCM).unwrap();
    let mut s2 = Session::accept(&kp_aes.secret, &hs).unwrap();
    for _ in 0..WARMUP {
        let c = s1.send(&msg).unwrap();
        black_box(s2.recv(&c).unwrap());
    }
    let mut vs = Vec::with_capacity(SAMPLES);
    let mut vr = Vec::with_capacity(SAMPLES);
    let mut vt = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let c = s1.send(&msg).unwrap();
        let t1 = Instant::now();
        let p = s2.recv(&c).unwrap();
        let t2 = Instant::now();
        black_box(p);
        vs.push((t1 - t0).as_secs_f64() * 1e6);
        vr.push((t2 - t1).as_secs_f64() * 1e6);
        vt.push((t2 - t0).as_secs_f64() * 1e6);
    }
    report("QTala AES send (Vec)", &mut vs);
    report("QTala AES recv (Vec)", &mut vr);
    report("QTala AES send+recv (Vec)", &mut vt);

    // 3b. QTala Session AES-256-GCM (zero-alloc in-place)
    let mut ct_buf = [0u8; 94];
    let mut pt_buf = [0u8; 32];
    for _ in 0..WARMUP {
        let n = s1.send_into(&msg, &mut ct_buf).unwrap();
        let m = s2.recv_into(&ct_buf[..n], &mut pt_buf).unwrap();
        black_box(&pt_buf[..m]);
    }
    let mut vsi = Vec::with_capacity(SAMPLES);
    let mut vri = Vec::with_capacity(SAMPLES);
    let mut vti = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let n = s1.send_into(&msg, &mut ct_buf).unwrap();
        let t1 = Instant::now();
        let m = s2.recv_into(&ct_buf[..n], &mut pt_buf).unwrap();
        let t2 = Instant::now();
        black_box(&pt_buf[..m]);
        vsi.push((t1 - t0).as_secs_f64() * 1e6);
        vri.push((t2 - t1).as_secs_f64() * 1e6);
        vti.push((t2 - t0).as_secs_f64() * 1e6);
    }
    report("QTala AES send_into (0-alloc)", &mut vsi);
    report("QTala AES recv_into (0-alloc)", &mut vri);
    report("QTala AES send+recv_into", &mut vti);

    // 4. QTala Session ChaCha20-Poly1305 (zero-alloc in-place)
    let kp_cc = keypair_with_level(Level::Balanced).unwrap();
    let (mut c1, chs) = Session::initiate_with_suite(&kp_cc.public, SUITE_CHACHA).unwrap();
    let mut c2 = Session::accept(&kp_cc.secret, &chs).unwrap();
    for _ in 0..WARMUP {
        let n = c1.send_into(&msg, &mut ct_buf).unwrap();
        let m = c2.recv_into(&ct_buf[..n], &mut pt_buf).unwrap();
        black_box(&pt_buf[..m]);
    }
    let mut csi = Vec::with_capacity(SAMPLES);
    let mut cri = Vec::with_capacity(SAMPLES);
    let mut cti = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let n = c1.send_into(&msg, &mut ct_buf).unwrap();
        let t1 = Instant::now();
        let m = c2.recv_into(&ct_buf[..n], &mut pt_buf).unwrap();
        let t2 = Instant::now();
        black_box(&pt_buf[..m]);
        csi.push((t1 - t0).as_secs_f64() * 1e6);
        cri.push((t2 - t1).as_secs_f64() * 1e6);
        cti.push((t2 - t0).as_secs_f64() * 1e6);
    }
    report("QTala ChaCha send_into (0-alloc)", &mut csi);
    report("QTala ChaCha recv_into (0-alloc)", &mut cri);
    report("QTala ChaCha send+recv_into", &mut cti);
}
