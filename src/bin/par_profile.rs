use rayon::prelude::*;
use std::hint::black_box;
use std::time::Instant;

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

fn main() {
    let (sk, pk) = libsm_bench::generate_keypair();

    let tasks: Vec<_> = (0..=500000)
        .par_bridge()
        .map(|i| {
            let msg = format!(
                "Hello, this is a test message for SM2 signature benchmark! {}",
                i
            );
            let msg = msg.as_bytes().to_vec();
            let sig = libsm_bench::sign_message(&msg, &sk, &pk);
            (msg, sig)
        })
        .collect();

    let instant = Instant::now();
    tasks.par_iter().for_each(|(msg, sig)| {
        black_box(libsm_bench::verify_signature(msg, &sig, &pk));
    });
    println!("avg time {:?}", instant.elapsed() / 500000);
    // let cnt = CNT.load(std::sync::atomic::Ordering::Acquire);
    // let time = TIME.load(std::sync::atomic::Ordering::Acquire);
    // match guard.report().build() {
    //     Ok(report) => {
    //         let mut file = File::create("profile.pb").unwrap();
    //         let profile = report.pprof().unwrap();

    //         let mut content = Vec::new();
    //         profile.write_to_vec(&mut content).unwrap();
    //         file.write_all(&content).unwrap();
    //     }
    //     Err(_) => {}
    // };
    // println!("Done: cnt {}, avg {} per_time {}", cnt, cnt / 5000, time *1000 /cnt);
}
