use qtala_core::{decrypt, encrypt, keypair_with_level, Level};
use std::hint::black_box;
use std::time::Instant;

fn stats(v: &mut [f64]) -> (f64, f64) {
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

fn measure<F: FnMut()>(warmup: usize, iters: usize, mut f: F) -> (f64, f64) {
    for _ in 0..warmup {
        f();
    }
    let mut v = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        v.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    stats(&mut v)
}

fn main() {
    let msg = [0xABu8; 32];
    for level in [Level::Lite, Level::Compact, Level::Balanced, Level::Max] {
        let kg_iters = if level == Level::Max { 5 } else { 100 };
        let (kg_m, kg_p) = measure(1, kg_iters, || {
            black_box(keypair_with_level(level).unwrap());
        });
        let kp = keypair_with_level(level).unwrap();
        let (en_m, en_p) = measure(10, 100, || {
            black_box(encrypt(&kp.public, &msg).unwrap());
        });
        let ct = encrypt(&kp.public, &msg).unwrap();
        let (de_m, de_p) = measure(5, 100, || {
            black_box(decrypt(&kp.secret, &ct).unwrap());
        });
        println!(
            "{:<9} pub={:>9}B sec={:>6}B ct_ovh={:>4}B | keygen={:>8.3}ms (p95 {:>8.3}) | enc={:>6.3}ms (p95 {:>6.3}) | dec={:>7.3}ms (p95 {:>7.3})",
            level.as_str(),
            kp.public.len(),
            kp.secret.len(),
            ct.len() - msg.len(),
            kg_m,
            kg_p,
            en_m,
            en_p,
            de_m,
            de_p
        );
    }
}
