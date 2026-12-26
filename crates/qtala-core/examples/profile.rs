use std::hint::black_box;
use std::time::Instant;

fn stats_ms(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let median = if n.is_multiple_of(2) {
        (samples[n / 2 - 1] + samples[n / 2]) / 2.0
    } else {
        samples[n / 2]
    };
    let p95_idx = ((n as f64) * 0.95).ceil() as usize - 1;
    let p95 = samples[p95_idx.min(n - 1)];
    let min = samples[0];
    (median, p95, min)
}

fn measure<F: FnMut()>(warmup: usize, iters: usize, mut f: F) -> (f64, f64, f64) {
    for _ in 0..warmup {
        f();
    }
    let mut v = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        v.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    stats_ms(&mut v)
}

fn main() {
    let label = std::env::args().nth(1).unwrap_or_else(|| "run".into());
    println!("=== QTala profile: {label} ===");

    // Keygen (10 samples — McEliece keygen takes ~1s+ per sample)
    let (med, p95, min) = measure(1, 10, || {
        black_box(qtala_core::keypair().unwrap());
    });
    println!("keygen_ms:          median={med:.2}  p95={p95:.2}  min={min:.2}  (n=10)");

    let kp = qtala_core::keypair().unwrap();
    let msg32 = [0xABu8; 32];
    let msg1k = vec![0xABu8; 1024];

    // Encrypt 32B (100 samples)
    let (med, p95, min) = measure(10, 100, || {
        black_box(qtala_core::encrypt(&kp.public, &msg32).unwrap());
    });
    println!("encrypt_32b_ms:     median={med:.4}  p95={p95:.4}  min={min:.4}  (n=100)");

    // Encrypt 1KB (100 samples)
    let (med, p95, min) = measure(10, 100, || {
        black_box(qtala_core::encrypt(&kp.public, &msg1k).unwrap());
    });
    println!("encrypt_1kb_ms:     median={med:.4}  p95={p95:.4}  min={min:.4}  (n=100)");

    // Decrypt 32B (100 samples)
    let ct32 = qtala_core::encrypt(&kp.public, &msg32).unwrap();
    let (med, p95, min) = measure(5, 100, || {
        black_box(qtala_core::decrypt(&kp.secret, &ct32).unwrap());
    });
    println!("decrypt_32b_ms:     median={med:.4}  p95={p95:.4}  min={min:.4}  (n=100)");

    // Session send+recv (1000 samples, 32B message)
    let (mut s1, hs) = qtala_core::Session::initiate(&kp.public).unwrap();
    let mut s2 = qtala_core::Session::accept(&kp.secret, &hs).unwrap();
    let mut send_v = Vec::with_capacity(1000);
    let mut recv_v = Vec::with_capacity(1000);
    let mut rt_v = Vec::with_capacity(1000);
    for _ in 0..100 {
        let m = s1.send(&msg32).unwrap();
        black_box(s2.recv(&m).unwrap());
    }
    for _ in 0..1000 {
        let t0 = Instant::now();
        let m = s1.send(&msg32).unwrap();
        let t1 = Instant::now();
        let pt = s2.recv(&m).unwrap();
        let t2 = Instant::now();
        black_box(pt);
        send_v.push((t1 - t0).as_secs_f64() * 1000.0);
        recv_v.push((t2 - t1).as_secs_f64() * 1000.0);
        rt_v.push((t2 - t0).as_secs_f64() * 1000.0);
    }
    let (sm, sp95, smin) = stats_ms(&mut send_v);
    let (rm, rp95, rmin) = stats_ms(&mut recv_v);
    let (tm, tp95, tmin) = stats_ms(&mut rt_v);
    println!(
        "session_send_ms:    median={sm:.5}  p95={sp95:.5}  min={smin:.5}  (n=1000, ~{:.0} msg/s)",
        1000.0 / sm
    );
    println!(
        "session_recv_ms:    median={rm:.5}  p95={rp95:.5}  min={rmin:.5}  (n=1000, ~{:.0} msg/s)",
        1000.0 / rm
    );
    println!(
        "session_rt_ms:      median={tm:.5}  p95={tp95:.5}  min={tmin:.5}  (n=1000, ~{:.0} msg/s)",
        1000.0 / tm
    );
}
