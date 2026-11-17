use std::collections::HashMap;

use emv::{CaTable, Challenge, Issued, Proof, Scheme, Verified, VerifyingKey};

#[derive(Debug, thiserror::Error)]
pub(crate) enum Rejection {
    #[error("this verifier accepts no {0:?} cards")]
    Scheme(Scheme),
    #[error(transparent)]
    Emv(#[from] emv::Error),
}

pub(crate) struct Verifier {
    ca_table: CaTable,
    keys: HashMap<Scheme, VerifyingKey>,
}

impl Verifier {
    pub(crate) fn new(ca_table: CaTable, keys: Vec<VerifyingKey>) -> Self {
        Self {
            ca_table,
            keys: keys.into_iter().map(|k| (k.scheme(), k)).collect(),
        }
    }

    /// The RID decides the scheme, and so the key.
    pub(crate) fn verify(&self, challenge: Challenge<Issued>, rid: [u8; 5], index: u8, proof: &[u8]) -> Result<Verified, Rejection> {
        let ca = self.ca_table.lookup(&challenge, rid, index)?;
        let key = self.keys.get(&ca.scheme()).ok_or(Rejection::Scheme(ca.scheme()))?;
        Ok(key.verify(challenge, &ca, &Proof::from_bytes(proof)?)?)
    }
}
