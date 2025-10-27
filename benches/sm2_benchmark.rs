use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ethereum_types::U256;
use libsm::sm2::{ecc::{EccCtx, Point}, field::{FieldCtx, FieldElem}};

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

fn benchmark_libsm_sign(c: &mut Criterion) {
    let (sk, pk) = libsm_bench::generate_keypair();
    let msg = b"Hello, this is a test message for SM2 signature benchmark!";

    c.bench_function("libsm_sm2_sign", |b| {
        b.iter(|| libsm_bench::sign_message(black_box(msg), black_box(&sk), black_box(&pk)))
    });
}

fn benchmark_libsm_verify(c: &mut Criterion) {
    let (sk, pk) = libsm_bench::generate_keypair();
    let msg = b"Hello, this is a test message for SM2 signature benchmark!";
    let sig = libsm_bench::sign_message(msg, &sk, &pk);

    c.bench_function("libsm_sm2_verify", |b| {
        b.iter(|| libsm_bench::verify_signature(black_box(msg), black_box(&sig), black_box(&pk)))
    });
}

fn rand_elem() -> FieldElem {
    use rand::RngCore;

    let mut rng = rand::thread_rng();
    let mut buf: [u8; 32] = [0; 32];
    rng.fill_bytes(&mut buf);

    FieldElem::from_bytes(&buf)
}

fn rand_u256() -> U256 {
    use rand::RngCore;

    let mut rng = rand::thread_rng();
    let mut buf: [u8; 32] = [0; 32];
    rng.fill_bytes(&mut buf);

    U256::from_big_endian(&buf)
}

fn benchmark_libsm_field(c: &mut Criterion) {
    let x = rand_elem();
    let y = rand_elem();
    let ctx = FieldCtx::new();

    c.bench_function("field_mul", |b| {
        b.iter(|| black_box(ctx.mul(black_box(&x), black_box(&y))))
    });
}

fn benchmark_u256_mul(c: &mut Criterion) {
    let x = rand_u256();
    let y = rand_u256();

    c.bench_function("u256_mul", |b| {
        b.iter(|| black_box(U256::full_mul(black_box(x), black_box(y))))
    });
}

fn benchmark_ecc_add(c: &mut Criterion) {
    let ctx = EccCtx::new();
    let x = ctx.generator();
    let y = ctx.generator();

    c.bench_function("ecc_add", |b| {
        b.iter(|| black_box(ctx.add(&x, &y)))
    });
}

criterion_group!(
    benches,
    // benchmark_libsm_sign,
    // benchmark_u256_mul,
    // benchmark_libsm_field,
    benchmark_ecc_add,
    benchmark_libsm_verify,
);
criterion_main!(benches);
