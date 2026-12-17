mod bin_table;
mod ca_table;
mod card_profile;
mod inputs;
mod layout;
mod merkle;
mod rsa;
mod synthetic;

use std::{
    fs,
    path::{Path, PathBuf},
};

use num_bigint::BigUint;
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};
use serde::Serialize;

use bin_table::BinTable;
use card_profile::CardProfile;
use inputs::Inputs;
use layout::CA_PUBKEY_BIT_LEN;
use rsa::RsaKey;
use synthetic::SyntheticTap;

const GENERATOR: &str = "emv/tests/fixtures";
const SEED: u64 = 2609;

type Rng = ChaCha20Rng;

struct GeneratedFile {
    path: PathBuf,
    contents: String,
}

fn repository_directory() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
}

fn generated_files() -> Vec<GeneratedFile> {
    let circuits_directory = repository_directory().join("circuits");
    let fixtures_directory = circuits_directory.join("fixtures");
    let published_ca_table = fs::read(repository_directory().join("resources/data/certificate-authority-public-keys.json")).unwrap();

    let mut rng = Rng::seed_from_u64(SEED);
    let ca_key = RsaKey::generate(CA_PUBKEY_BIT_LEN, &mut rng);
    let bin_table = BinTable::of_profiles(&CardProfile::ALL);

    let mut files = vec![
        GeneratedFile {
            path: fixtures_directory.join("test-ca-keys.json"),
            contents: ca_table::test_ca_table_json(&ca_key, &published_ca_table),
        },
        GeneratedFile {
            path: fixtures_directory.join("bin-table.json"),
            contents: bin_table.to_json(),
        },
    ];
    for profile in &CardProfile::ALL {
        let package_directory = circuits_directory.join(profile.package);
        let tap = SyntheticTap::generate(profile, &package_directory, &ca_key, &mut rng);
        let static_data_capacity = circuit_global(&package_directory, "STATIC_DATA_MAX_BYTE_LEN");
        files.push(GeneratedFile {
            path: package_directory.join(format!("src/tests/{}.nr", profile.test_vectors_module)),
            contents: Inputs::new(profile, &tap, &ca_key, &bin_table, static_data_capacity).to_noir(),
        });
        files.push(GeneratedFile {
            path: fixtures_directory.join(format!("{}.json", profile.fixture_name)),
            contents: tap.to_json(),
        });
    }
    files
}

#[test]
#[ignore = "rewrites tracked files; run by `make fixtures`"]
fn generate_fixtures() {
    for file in generated_files() {
        fs::write(file.path, file.contents).unwrap();
    }
}

fn circuit_global(package_directory: &Path, name: &str) -> usize {
    let source = fs::read_to_string(package_directory.join("src/main.nr")).unwrap();
    let declaration = format!("global {name}: u32 = ");
    source
        .lines()
        .find_map(|line| line.strip_prefix(&declaration)?.strip_suffix(';')?.parse().ok())
        .unwrap_or_else(|| panic!("{}: no global {name}", package_directory.display()))
}

fn padded_be_bytes(number: &BigUint, byte_len: usize) -> Vec<u8> {
    let bytes = number.to_bytes_be();
    [vec![0; byte_len - bytes.len()], bytes].concat()
}

fn random_bytes(rng: &mut Rng, byte_len: usize) -> Vec<u8> {
    let mut bytes = vec![0; byte_len];
    rng.fill_bytes(&mut bytes);
    bytes
}

fn pretty_json(value: &impl Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap() + "\n"
}
