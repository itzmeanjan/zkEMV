use std::time::Duration;

use criterion::{BatchSize, Criterion, SamplingMode, criterion_group, criterion_main};
use emv::{CompiledCircuit, Scheme};

#[path = "../tests/common/mod.rs"]
mod common;
use common::{
    mock::{MockTap, circuit_name, compiled_circuit_json, trusted_ca_table},
    session::{issue, receive},
};

const BYTES_PER_KIBIBYTE: f64 = 1024.0;

fn prove_verify(criterion: &mut Criterion) {
    for scheme in Scheme::ALL {
        let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&compiled_circuit_json(scheme)).unwrap().prepare().unwrap();
        let ca_table = trusted_ca_table(scheme);
        let issued = issue();
        let received = receive(&issued);
        let tap = MockTap::of_scheme(&received, scheme);
        let card = tap.card().unwrap();

        let proof = proving_key.prove(&received, &tap.ca_key, &card, None).unwrap();
        verifying_key.verify(issued, &ca_table.lookup_by_proof(&proof).unwrap(), &proof).unwrap();

        println!(
            "{}: proof is {:.1} KiB",
            circuit_name(scheme),
            f64::from(u32::try_from(proof.to_bytes().unwrap().len()).unwrap()) / BYTES_PER_KIBIBYTE
        );

        let mut group = criterion.benchmark_group(circuit_name(scheme));
        group.sample_size(10).sampling_mode(SamplingMode::Flat);

        group.measurement_time(Duration::from_secs(20));
        group.bench_function("prove", |bencher| {
            bencher.iter(|| proving_key.prove(&received, &tap.ca_key, &card, None).unwrap());
        });

        group.warm_up_time(Duration::from_millis(100));
        group.measurement_time(Duration::from_secs(1));
        group.bench_function("verify", |bencher| {
            bencher.iter_batched(
                || {
                    let issued = issue();
                    let received = receive(&issued);
                    let tap = MockTap::of_scheme(&received, scheme);
                    let proof = proving_key.prove(&received, &tap.ca_key, &tap.card().unwrap(), None).unwrap();
                    let ca_key = ca_table.lookup_by_proof(&proof).unwrap();
                    (issued, ca_key, proof)
                },
                |(issued, ca_key, proof)| verifying_key.verify(issued, &ca_key, &proof).unwrap(),
                BatchSize::PerIteration,
            );
        });

        group.finish();
    }
}

criterion_group!(benches, prove_verify);
criterion_main!(benches);
