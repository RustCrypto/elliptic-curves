//! Ed448 signature benchmarks

#![allow(missing_docs, reason = "benchmark")]

use core::hint::black_box;
use criterion::{
    BenchmarkGroup, Criterion, criterion_group, criterion_main, measurement::Measurement,
};
use ed448_goldilocks::{SecretKey, SigningKey, VerifyingKey};
use hex_literal::hex;

const SECRET_KEY_BYTES: [u8; 57] = hex!(
    "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e"
);

fn signing_key() -> SigningKey {
    SigningKey::from(&SecretKey::from(SECRET_KEY_BYTES))
}

fn bench_keygen<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let seed = SecretKey::from(SECRET_KEY_BYTES);
    group.bench_function("keygen", |b| {
        b.iter(|| SigningKey::from(black_box(&seed)));
    });
}

fn bench_sign<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let sk = black_box(signing_key());
    let msg = black_box(b"example message");
    group.bench_function("sign", |b| b.iter(|| sk.sign_raw(msg)));
}

fn bench_verify<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let vk_bytes = vk.to_bytes();
    let msg = black_box(b"example message");
    let sig = black_box(sk.sign_raw(msg));
    group.bench_function("verify", |b| b.iter(|| vk.verify_raw(&sig, msg)));
    group.bench_function("VerifyingKey::from_bytes", |b| {
        b.iter(|| VerifyingKey::from_bytes(black_box(&vk_bytes)));
    });
}

fn bench_eddsa(c: &mut Criterion) {
    let mut group = c.benchmark_group("EdDSA/Ed448");
    bench_keygen(&mut group);
    bench_sign(&mut group);
    bench_verify(&mut group);
    group.finish();
}

criterion_group!(benches, bench_eddsa);
criterion_main!(benches);
