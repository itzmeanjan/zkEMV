#[path = "../../tests/common/mock.rs"]
mod mock;

use emv::{BinTable, CaTable, Challenge, CompiledCircuit, Issued, Proof, ProvingKey, Scheme, Verified, VerifyingKey, YearMonth};
use mock::MockTap;
use time::OffsetDateTime;

pub(crate) const ORIGIN: &str = "verifier.example";

pub(crate) struct Phone {
    proving_key: ProvingKey,
}

pub(crate) struct Verifier {
    verifying_key: VerifyingKey,
    trusted_ca_keys: CaTable,
}

pub(crate) struct Response {
    proof: Vec<u8>,
}

pub(crate) fn prepare(scheme: Scheme) -> emv::Result<(Phone, Verifier)> {
    let (proving_key, verifying_key) = CompiledCircuit::from_nargo_json(&mock::compiled_circuit_json(scheme))?.prepare()?;
    Ok((
        Phone { proving_key },
        Verifier {
            verifying_key,
            trusted_ca_keys: mock::trusted_ca_table(scheme),
        },
    ))
}

impl Phone {
    pub(crate) fn respond(&self, challenge: &[u8], authenticated_origin: &str) -> emv::Result<Response> {
        let challenge = Challenge::from_bytes(challenge, authenticated_origin, current_month()?)?;
        let tap = MockTap::of_scheme(&challenge, self.proving_key.scheme());
        let proof = self.proving_key.prove(&challenge, &tap.ca_key, &tap.card()?, Some(&bin_table()?))?;
        Ok(Response { proof: proof.to_bytes()? })
    }
}

impl Verifier {
    pub(crate) fn check(&self, challenge: Challenge<Issued>, response: &Response) -> emv::Result<Verified> {
        let proof = Proof::from_bytes(&response.proof)?;
        let ca_key = self.trusted_ca_keys.lookup_by_proof(&proof)?;
        self.verifying_key.verify(challenge, &ca_key, &proof)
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
