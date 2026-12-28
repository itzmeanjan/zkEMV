use emv::{CaTable, Challenge, Issued, Proof, Verified, VerifyingKeys};

pub(crate) struct Verifier {
    ca_table: CaTable,
    keys: VerifyingKeys,
}

impl Verifier {
    pub(crate) fn new(ca_table: CaTable, keys: VerifyingKeys) -> Self {
        Self { ca_table, keys }
    }

    pub(crate) fn verify(&self, challenge: Challenge<Issued>, proof: &[u8]) -> emv::Result<Verified> {
        let proof = Proof::from_bytes(proof)?;
        let ca_key = self.ca_table.lookup_by_proof(&proof)?;
        self.keys.verify(challenge, &ca_key, &proof)
    }
}
