use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use std::time::Duration;

mod libsm_bench {
    use libsm::sm2::signature::{Pubkey, Seckey, SigCtx, Signature};

    pub fn sign_message(msg: &[u8], sk: &Seckey, pk: &Pubkey) -> Signature {
        let ctx = SigCtx::new();
        ctx.sign(msg, sk, pk)
    }

    pub fn verify_signature(msg: &[u8], sig: &Signature, pk: &Pubkey) -> bool {
        let ctx = SigCtx::new();
        ctx.verify(msg, pk, sig)
    }

    pub fn generate_keypair() -> (Seckey, Pubkey) {
        let ctx = SigCtx::new();
        let (pk, sk) = ctx.new_keypair();
        (sk, pk)
    }
}

fn bench_batch_sign(c: &mut Criterion) {
    let mut group = c.benchmark_group("batch_sign");
    group.measurement_time(Duration::from_secs(10));

    let msg = b"Hello, this is a test message for SM2 signature benchmark!";
    let iterations = 1000;

    group.bench_function(BenchmarkId::new("libsm", iterations), |b| {
        let (sk, pk) = libsm_bench::generate_keypair();
        b.iter(|| {
            for _ in 0..iterations {
                let _ = libsm_bench::sign_message(black_box(msg), black_box(&sk), black_box(&pk));
            }
        });
    });

    group.finish();
}

fn bench_batch_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("batch_verify");
    group.measurement_time(Duration::from_secs(10));

    let msg = b"Hello, this is a test message for SM2 signature benchmark!";
    let iterations = 1000;

    group.bench_function(BenchmarkId::new("libsm", iterations), |b| {
        let (sk, pk) = libsm_bench::generate_keypair();
        let sig = libsm_bench::sign_message(msg, &sk, &pk);
        b.iter(|| {
            for _ in 0..iterations {
                let _ =
                    libsm_bench::verify_signature(black_box(msg), black_box(&sig), black_box(&pk));
            }
        });
    });

    group.finish();
}

fn bench_throughput_sign(c: &mut Criterion) {
    let mut group = c.benchmark_group("throughput_sign");
    group.measurement_time(Duration::from_secs(10));

    let msg = b"Hello, this is a test message for SM2 signature benchmark!";

    for iterations in [100, 500, 1000].iter() {
        group.bench_with_input(
            BenchmarkId::new("libsm", iterations),
            iterations,
            |b, &iterations| {
                let (sk, pk) = libsm_bench::generate_keypair();
                b.iter(|| {
                    for _ in 0..iterations {
                        let _ = libsm_bench::sign_message(
                            black_box(msg),
                            black_box(&sk),
                            black_box(&pk),
                        );
                    }
                });
            },
        );
    }

    group.finish();
}

fn bench_throughput_verify(c: &mut Criterion) {
    let mut group = c.benchmark_group("throughput_verify");
    group.measurement_time(Duration::from_secs(10));

    let msg = b"Hello, this is a test message for SM2 signature benchmark!";

    for iterations in [100, 500, 1000].iter() {
        group.bench_with_input(
            BenchmarkId::new("libsm", iterations),
            iterations,
            |b, &iterations| {
                let (sk, pk) = libsm_bench::generate_keypair();
                let sig = libsm_bench::sign_message(msg, &sk, &pk);
                b.iter(|| {
                    for _ in 0..iterations {
                        let _ = libsm_bench::verify_signature(
                            black_box(msg),
                            black_box(&sig),
                            black_box(&pk),
                        );
                    }
                });
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_batch_sign,
    bench_batch_verify,
    bench_throughput_sign,
    bench_throughput_verify
);
criterion_main!(benches);
