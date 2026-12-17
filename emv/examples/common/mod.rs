#[path = "../../tests/common/mock.rs"]
mod mock;

use emv::{BinTable, CaTable, Challenge, CompiledCircuit, Issued, Proof, ProvingKey, Scheme, Verified, VerifyingKey, YearMonth};
use mock::MockTap;
use time::OffsetDateTime;

pub(crate) const ORIGIN: &str = "verifier.example";
const TEST_CA_KEY_INDEX: u8 = 0xEE;

pub(crate) struct Phone {
    proving_key: ProvingKey,
}

pub(crate) struct Verifier {
    verifying_key: VerifyingKey,
    trusted_ca_keys: CaTable,
}

pub(crate) struct Response {
    proof: Vec<u8>,
    rid: [u8; 5],
    ca_key_index: u8,
}

pub(crate) fn prepare(scheme: Scheme) -> emv::Result<(Phone, Verifier)> {
    let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(scheme))?.prepare()?;
    Ok((
        Phone { proving_key },
        Verifier {
            verifying_key,
            trusted_ca_keys: mock::test_ca_table(),
        },
    ))
}

impl Phone {
    pub(crate) fn respond(&self, challenge: &[u8], authenticated_origin: &str) -> emv::Result<Response> {
        let challenge = Challenge::from_bytes(challenge, authenticated_origin)?;
        let scheme = self.proving_key.scheme();
        let tap = MockTap::of_scheme(&challenge, scheme);
        let proof = self.proving_key.prove(&challenge, &tap.ca_key, &tap.card()?, Some(&bin_table()?))?;
        Ok(Response {
            proof: proof.to_bytes()?,
            rid: scheme.rid(),
            ca_key_index: TEST_CA_KEY_INDEX,
        })
    }
}

impl Verifier {
    pub(crate) fn check(&self, challenge: Challenge<Issued>, response: &Response) -> emv::Result<Verified> {
        let ca_key = self.trusted_ca_keys.lookup(response.rid, response.ca_key_index)?;
        self.verifying_key.verify(challenge, &ca_key, &Proof::from_bytes(&response.proof)?)
    }
}

pub(crate) fn current_month() -> emv::Result<YearMonth> {
    let now = OffsetDateTime::now_utc();
    YearMonth::new(u16::try_from(now.year()).expect("the year is positive"), now.month().into())
}

pub(crate) fn bin_table() -> emv::Result<BinTable> {
    let path = format!("{}/fixtures/bin-table.json", mock::circuits_directory());
    BinTable::from_json(&std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}")))
}
