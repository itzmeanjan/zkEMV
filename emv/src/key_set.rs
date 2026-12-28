use std::collections::{HashMap, hash_map::Entry};

use crate::{BinTable, CaKey, Card, Challenge, CircuitId, CircuitParameters, Error, Issued, Proof, ProvingKey, Received, Result, Verified, VerifyingKey};

pub struct ProvingKeys(HashMap<CircuitParameters, ProvingKey>);

impl ProvingKeys {
    pub fn new(proving_keys: impl IntoIterator<Item = ProvingKey>) -> Result<Self> {
        let mut key_by_parameters = HashMap::new();
        for proving_key in proving_keys {
            match key_by_parameters.entry(proving_key.circuit_parameters()) {
                Entry::Vacant(vacant) => vacant.insert(proving_key),
                Entry::Occupied(occupied) => return Err(Error::DuplicateProvingKey(*occupied.key())),
            };
        }
        Ok(Self(key_by_parameters))
    }

    pub fn prove(&self, challenge: &Challenge<Received>, ca_key: &CaKey, card: &Card, bin_table: Option<&BinTable>) -> Result<Proof> {
        self.0
            .get(&card.circuit_parameters())
            .ok_or(Error::UnsupportedCard(card.circuit_parameters()))?
            .prove(challenge, ca_key, card, bin_table)
    }
}

pub struct VerifyingKeys(HashMap<CircuitId, VerifyingKey>);

impl VerifyingKeys {
    pub fn new(accepted_keys: impl IntoIterator<Item = VerifyingKey>) -> Result<Self> {
        let mut key_by_circuit_id = HashMap::new();
        for verifying_key in accepted_keys {
            match key_by_circuit_id.entry(verifying_key.circuit_id()) {
                Entry::Vacant(vacant) => vacant.insert(verifying_key),
                Entry::Occupied(occupied) => return Err(Error::DuplicateVerifyingKey(*occupied.key())),
            };
        }
        Ok(Self(key_by_circuit_id))
    }

    pub fn verify(&self, challenge: Challenge<Issued>, ca_key: &CaKey, proof: &Proof) -> Result<Verified> {
        self.0
            .get(&proof.circuit_id())
            .ok_or(Error::UnacceptedCircuit(proof.circuit_id()))?
            .verify(challenge, ca_key, proof)
    }
}
