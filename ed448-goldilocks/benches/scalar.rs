//! Ed448 scalar arithmetic benchmarks

#![allow(missing_docs, reason = "benchmark")]

use core::hint::black_box;
use criterion::{
    BenchmarkGroup, Criterion, criterion_group, criterion_main, measurement::Measurement,
};
use ed448_goldilocks::{EdwardsScalar, EdwardsScalarBytes, WideEdwardsScalarBytes};
use hex_literal::hex;

const WIDE_BYTES: [u8; 114] = hex!(
    "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
    "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
    "9b08"
);

fn test_scalar_bytes_x() -> EdwardsScalarBytes {
    EdwardsScalarBytes::from(hex!(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b00"
    ))
}

fn test_scalar_x() -> EdwardsScalar {
    EdwardsScalar::from_bytes_mod_order(&test_scalar_bytes_x())
}

fn test_scalar_y() -> EdwardsScalar {
    EdwardsScalar::from_bytes_mod_order(&EdwardsScalarBytes::from(hex!(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d00"
    )))
}

fn bench_scalar_sub<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let x = test_scalar_x();
    let y = test_scalar_y();
    group.bench_function("sub", |b| b.iter(|| black_box(x) - black_box(y)));
}

fn bench_scalar_add<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let x = test_scalar_x();
    let y = test_scalar_y();
    group.bench_function("add", |b| b.iter(|| black_box(x) + black_box(y)));
}

fn bench_scalar_mul<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let x = test_scalar_x();
    let y = test_scalar_y();
    group.bench_function("mul", |b| b.iter(|| black_box(x) * black_box(y)));
}

fn bench_scalar_square<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let x = test_scalar_x();
    group.bench_function("square", |b| b.iter(|| black_box(x).square()));
}

fn bench_scalar_negate<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let x = test_scalar_x();
    group.bench_function("negate", |b| b.iter(|| -black_box(x)));
}

fn bench_scalar_invert<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let x = test_scalar_x();
    group.bench_function("invert", |b| b.iter(|| black_box(x).invert()));
}

fn bench_scalar_from_bytes_mod_order<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let bytes = test_scalar_bytes_x();
    group.bench_function("from_bytes_mod_order", |b| {
        b.iter(|| EdwardsScalar::from_bytes_mod_order(black_box(&bytes)));
    });
}

fn bench_scalar_from_bytes_mod_order_wide<M: Measurement>(group: &mut BenchmarkGroup<'_, M>) {
    let bytes = WideEdwardsScalarBytes::from(WIDE_BYTES);
    group.bench_function("from_bytes_mod_order_wide", |b| {
        b.iter(|| EdwardsScalar::from_bytes_mod_order_wide(black_box(&bytes)));
    });
}

fn bench_scalar(c: &mut Criterion) {
    let mut group = c.benchmark_group("scalar operations");
    bench_scalar_sub(&mut group);
    bench_scalar_add(&mut group);
    bench_scalar_mul(&mut group);
    bench_scalar_square(&mut group);
    bench_scalar_negate(&mut group);
    bench_scalar_invert(&mut group);
    bench_scalar_from_bytes_mod_order(&mut group);
    bench_scalar_from_bytes_mod_order_wide(&mut group);
    group.finish();
}

criterion_group!(benches, bench_scalar);
criterion_main!(benches);
