//! Edwards448, Decaf448 and Curve448 point benchmarks

#![allow(missing_docs, clippy::unwrap_used, reason = "benchmark")]

use core::hint::black_box;
use criterion::{
    BenchmarkGroup, Criterion, criterion_group, criterion_main, measurement::Measurement,
};
use ed448_goldilocks::{
    DecafPoint, DecafScalar, DecafScalarBytes, EdwardsPoint, EdwardsScalar, EdwardsScalarBytes,
    MontgomeryPoint,
};
use hex_literal::hex;

const SCALAR_X_BYTES: [u8; 56] = hex!(
    "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
);
const SCALAR_Y_BYTES: [u8; 56] = hex!(
    "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
);

fn test_edwards_scalar(bytes: &[u8; 56]) -> EdwardsScalar {
    let mut repr = EdwardsScalarBytes::default();
    repr[..56].copy_from_slice(bytes);
    EdwardsScalar::from_bytes_mod_order(&repr)
}

fn test_decaf_scalar(bytes: &[u8; 56]) -> DecafScalar {
    DecafScalar::from_bytes_mod_order(&DecafScalarBytes::from(*bytes))
}

fn test_edwards_point() -> EdwardsPoint {
    EdwardsPoint::GENERATOR * test_edwards_scalar(&SCALAR_Y_BYTES)
}

fn test_decaf_point() -> DecafPoint {
    DecafPoint::GENERATOR * test_decaf_scalar(&SCALAR_Y_BYTES)
}

fn bench_edwards_add<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let p = test_edwards_point();
    let q = EdwardsPoint::GENERATOR;
    group.bench_function("add", |b| b.iter(|| black_box(p) + black_box(q)));
    group.bench_function("double", |b| b.iter(|| black_box(p).double()));
}

fn bench_edwards_mul<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let p = test_edwards_point();
    let s = test_edwards_scalar(&SCALAR_X_BYTES);
    group.bench_function("mul", |b| b.iter(|| black_box(p) * black_box(s)));
    group.bench_function("EdwardsPoint::GENERATOR * scalar", |b| {
        b.iter(|| EdwardsPoint::GENERATOR * black_box(s));
    });
}

fn bench_edwards_encoding<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let p = test_edwards_point();
    let affine = p.to_affine();
    let compressed = affine.compress();
    group.bench_function("to_affine", |b| b.iter(|| black_box(p).to_affine()));
    group.bench_function("compress", |b| b.iter(|| black_box(affine).compress()));
    group.bench_function("decompress", |b| {
        b.iter(|| black_box(compressed).decompress().unwrap());
    });
    group.bench_function("decompress_unchecked", |b| {
        b.iter(|| black_box(compressed).decompress_unchecked().unwrap());
    });
    group.bench_function("is_torsion_free", |b| {
        b.iter(|| black_box(p).is_torsion_free());
    });
}

fn bench_edwards(c: &mut Criterion) {
    let mut group = c.benchmark_group("EdwardsPoint operations");
    bench_edwards_add(&mut group);
    bench_edwards_mul(&mut group);
    bench_edwards_encoding(&mut group);
    group.finish();
}

fn bench_decaf(c: &mut Criterion) {
    let mut group = c.benchmark_group("DecafPoint operations");
    let p = test_decaf_point();
    let q = DecafPoint::GENERATOR;
    let s = test_decaf_scalar(&SCALAR_X_BYTES);
    let compressed = p.compress();
    group.bench_function("add", |b| b.iter(|| black_box(p) + black_box(q)));
    group.bench_function("mul", |b| b.iter(|| black_box(p) * black_box(s)));
    group.bench_function("compress", |b| b.iter(|| black_box(p).compress()));
    group.bench_function("decompress", |b| {
        b.iter(|| black_box(compressed).decompress().unwrap());
    });
    group.finish();
}

fn bench_montgomery(c: &mut Criterion) {
    let mut group = c.benchmark_group("MontgomeryPoint operations");
    let p = test_edwards_point().to_montgomery();
    let s = test_edwards_scalar(&SCALAR_X_BYTES);
    group.bench_function("mul", |b| b.iter(|| &black_box(p) * &black_box(s)));
    group.bench_function("MontgomeryPoint::GENERATOR * scalar", |b| {
        b.iter(|| &MontgomeryPoint::GENERATOR * &black_box(s));
    });
    group.finish();
}

criterion_group!(benches, bench_edwards, bench_decaf, bench_montgomery);
criterion_main!(benches);
