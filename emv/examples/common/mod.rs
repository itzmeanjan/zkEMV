#[path = "../../tests/common/mock.rs"]
mod mock;

use emv::{BinTable, CaTable, Challenge, CompiledCircuit, Issued, Origin, Proof, ProvingKeys, Verified, VerifyingKeys, YearMonth};
use mock::MockTap;
pub(crate) use mock::TestCircuit;
use time::OffsetDateTime;

pub(crate) const ORIGIN: &str = "verifier.example";

pub(crate) struct Phone {
    proving_keys: ProvingKeys,
}

pub(crate) struct Verifier {
    accepted_circuits: VerifyingKeys,
    trusted_ca_keys: CaTable,
}

pub(crate) struct Response {
    proof: Vec<u8>,
}

pub(crate) fn prepare() -> emv::Result<(Phone, Verifier)> {
    let mut proving_keys = Vec::new();
    let mut verifying_keys = Vec::new();
    for circuit in TestCircuit::ALL {
        let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(circuit))?.prepare()?;
        proving_keys.push(proving_key);
        verifying_keys.push(verifying_key);
    }
    Ok((
        Phone {
            proving_keys: ProvingKeys::new(proving_keys)?,
        },
        Verifier {
            accepted_circuits: VerifyingKeys::new(verifying_keys)?,
            trusted_ca_keys: mock::test_ca_table(),
        },
    ))
}

impl Phone {
    pub(crate) fn respond(&self, tapped_card: TestCircuit, challenge: &[u8], authenticated_origin: &str) -> emv::Result<Response> {
        let challenge = Challenge::from_bytes(challenge, Origin::try_from(authenticated_origin)?, current_month()?)?;
        let tap = MockTap::of_circuit(&challenge, tapped_card);
        let proof = self.proving_keys.prove(&challenge, &tap.ca_key, &tap.card()?, Some(&bin_table()?))?;
        Ok(Response { proof: proof.to_bytes()? })
    }
}

impl Verifier {
    pub(crate) fn check(&self, challenge: Challenge<Issued>, response: &Response) -> emv::Result<Verified> {
        let proof = Proof::from_bytes(&response.proof)?;
        let ca_key = self.trusted_ca_keys.lookup_by_proof(&proof)?;
        self.accepted_circuits.verify(challenge, &ca_key, &proof)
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
