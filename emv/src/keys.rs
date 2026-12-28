use std::{
    io::{self, Read},
    panic::{AssertUnwindSafe, catch_unwind},
};

use anyhow::{Context, ensure};
use noirc_artifacts::program::ProgramArtifact;
use provekit_common::{
    FieldElement, NoirProof, NoirProofScheme, Prover, Verifier,
    file::{deserialize, serialize},
};
use provekit_prover::Prove;
use provekit_r1cs_compiler::NoirProofSchemeBuilder;
use provekit_verifier::Verify;

use crate::{
    BinTable, CaKey, Card, Challenge, CircuitId, CircuitParameters, DisclosedAttributes, Error, Issued, Nullifier, Received, RequestedAttributes, Result,
    witness::PublicInputs,
};

#[cfg(panic = "abort")]
compile_error!("emv catches panics of ProveKit, so it needs `panic = \"unwind\"`");

const PROVEKIT_HEADER_BYTE_LEN: usize = 20;
const DECOMPRESSED_PROOF_MAX_BYTE_LEN_LOG2: u32 = 21;
const DECOMPRESSED_PROOF_MAX_BYTE_LEN: u64 = 1 << DECOMPRESSED_PROOF_MAX_BYTE_LEN_LOG2;

pub struct CompiledCircuit {
    circuit_parameters: CircuitParameters,
    program: ProgramArtifact,
}

impl CompiledCircuit {
    pub fn from_nargo_json(json: &[u8]) -> Result<Self> {
        let program: ProgramArtifact = serde_json::from_slice(json).map_err(Error::InvalidCompiledCircuit)?;
        let circuit_parameters = CircuitParameters::from_circuit_abi(&program.abi)?;
        Ok(Self { circuit_parameters, program })
    }

    pub fn prepare(self) -> Result<(ProvingKey, VerifyingKey)> {
        let proof_scheme = ProveKitOperation::CircuitPreparation.run(|| NoirProofScheme::from_program(self.program))?;
        let prover = Prover::from_noir_proof_scheme(proof_scheme.clone());
        let verifier = Verifier::from_noir_proof_scheme(proof_scheme);
        let circuit_id = ProveKitOperation::Serialization.run(|| CircuitId::from_verifier(&verifier))?;
        Ok((
            ProvingKey {
                circuit_id,
                circuit_parameters: self.circuit_parameters,
                prover,
            },
            VerifyingKey {
                circuit_id,
                circuit_parameters: self.circuit_parameters,
                verifier,
            },
        ))
    }
}

pub struct ProvingKey {
    circuit_id: CircuitId,
    circuit_parameters: CircuitParameters,
    prover: Prover,
}

impl ProvingKey {
    #[must_use]
    pub fn circuit_id(&self) -> CircuitId {
        self.circuit_id
    }

    #[must_use]
    pub fn circuit_parameters(&self) -> CircuitParameters {
        self.circuit_parameters
    }

    pub fn prove(&self, challenge: &Challenge<Received>, ca_key: &CaKey, card: &Card, bin_table: Option<&BinTable>) -> Result<Proof> {
        if card.circuit_parameters() != self.circuit_parameters {
            return Err(Error::UnsupportedCard(card.circuit_parameters()));
        }
        ca_key.check_not_expired(challenge.current_month())?;
        let bin_membership = match challenge.bin_root() {
            None => None,
            Some(root) => {
                let bin_table = bin_table.filter(|bin_table| bin_table.root() == root).ok_or(Error::WrongBinTable)?;
                Some(bin_table.membership(card.certificates().pan_prefix(ca_key)?).ok_or(Error::PanNotInBinTable)?)
            }
        };
        let inputs = PublicInputs::new(self.prover.witness_generator.abi(), challenge, ca_key).with_card(card, bin_membership.as_ref())?;
        let noir_proof = ProveKitOperation::Proving.run(|| self.prover.clone().prove(inputs.into_input_map()))?;
        Ok(Proof {
            circuit_id: self.circuit_id,
            noir_proof,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        ProveKitOperation::Serialization.run(|| Ok(self.circuit_id.prepend_to(&serialize(&self.prover)?)))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (circuit_id, prover): (_, Prover) = ProveKitOperation::Serialization.run(|| {
            let (circuit_id, prover_bytes) = CircuitId::split_from(bytes)?;
            Ok((circuit_id, deserialize(prover_bytes)?))
        })?;
        let circuit_parameters = CircuitParameters::from_circuit_abi(prover.witness_generator.abi())?;
        Ok(Self {
            circuit_id,
            circuit_parameters,
            prover,
        })
    }
}

pub struct VerifyingKey {
    circuit_id: CircuitId,
    circuit_parameters: CircuitParameters,
    verifier: Verifier,
}

impl VerifyingKey {
    #[must_use]
    pub fn circuit_id(&self) -> CircuitId {
        self.circuit_id
    }

    #[must_use]
    pub fn circuit_parameters(&self) -> CircuitParameters {
        self.circuit_parameters
    }

    pub fn verify(&self, challenge: Challenge<Issued>, ca_key: &CaKey, proof: &Proof) -> Result<Verified> {
        if proof.circuit_id != self.circuit_id {
            return Err(Error::UnacceptedCircuit(proof.circuit_id));
        }
        ca_key.check_not_expired(challenge.current_month())?;

        let expected_parameters = PublicInputs::new(&self.verifier.abi, &challenge, ca_key).to_fields()?;
        let proof_public_inputs = proof.unverified_public_inputs();
        let (proof_parameters, proof_outputs) = proof_public_inputs
            .split_at_checked(expected_parameters.len())
            .ok_or(Error::PublicInputsMismatch)?;
        if proof_parameters != expected_parameters {
            return Err(Error::PublicInputsMismatch);
        }
        let &[country, card_type, brand, commercial, nullifier] = proof_outputs else {
            return Err(Error::PublicInputsMismatch);
        };
        let requested_attributes = challenge.into_requested_attributes().unwrap_or(RequestedAttributes::NONE);
        let disclosed_attributes = DisclosedAttributes::from_circuit_outputs(requested_attributes, [country, card_type, brand, commercial])?;

        ProveKitOperation::Verification.run(|| self.verifier.clone().verify(&proof.noir_proof))?;
        Ok(Verified {
            nullifier: Nullifier::from_circuit_output(nullifier),
            disclosed_attributes,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        ProveKitOperation::Serialization.run(|| serialize(&self.verifier))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (circuit_id, verifier) = ProveKitOperation::Serialization.run(|| {
            let verifier: Verifier = deserialize(bytes)?;
            Ok((CircuitId::from_verifier(&verifier)?, verifier))
        })?;
        let circuit_parameters = CircuitParameters::from_circuit_abi(&verifier.abi)?;
        Ok(Self {
            circuit_id,
            circuit_parameters,
            verifier,
        })
    }
}

#[derive(Debug)]
pub struct Verified {
    pub nullifier: Nullifier,
    pub disclosed_attributes: DisclosedAttributes,
}

#[derive(Debug)]
pub struct Proof {
    circuit_id: CircuitId,
    noir_proof: NoirProof,
}

impl Proof {
    #[must_use]
    pub fn circuit_id(&self) -> CircuitId {
        self.circuit_id
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        ProveKitOperation::Serialization.run(|| Ok(self.circuit_id.prepend_to(&serialize(&self.noir_proof)?)))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ProveKitOperation::Serialization.run(|| {
            let (circuit_id, noir_proof_bytes) = CircuitId::split_from(bytes)?;
            UntrustedProofBytes(noir_proof_bytes).check_decompressed_byte_len()?;
            Ok(Self {
                circuit_id,
                noir_proof: deserialize(noir_proof_bytes)?,
            })
        })
    }

    pub(crate) fn unverified_public_inputs(&self) -> &[FieldElement] {
        &self.noir_proof.public_inputs.0
    }
}

struct UntrustedProofBytes<'a>(&'a [u8]);

impl UntrustedProofBytes<'_> {
    fn check_decompressed_byte_len(&self) -> anyhow::Result<()> {
        let compressed = self.0.get(PROVEKIT_HEADER_BYTE_LEN..).context("the proof is truncated")?;
        let mut decoder = zstd::Decoder::new(compressed)?;
        decoder.window_log_max(DECOMPRESSED_PROOF_MAX_BYTE_LEN_LOG2)?;
        let mut bounded_decoder = decoder.take(DECOMPRESSED_PROOF_MAX_BYTE_LEN.saturating_add(1));
        let byte_len = io::copy(&mut bounded_decoder, &mut io::sink()).context("the proof does not decompress as zstd within the size limit")?;
        ensure!(
            byte_len <= DECOMPRESSED_PROOF_MAX_BYTE_LEN,
            "the proof decompresses to more than {DECOMPRESSED_PROOF_MAX_BYTE_LEN} bytes"
        );
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ProveKitOperation {
    CircuitPreparation,
    Proving,
    Verification,
    Serialization,
}

impl ProveKitOperation {
    fn run<T>(self, operation: impl FnOnce() -> anyhow::Result<T>) -> Result<T> {
        catch_unwind(AssertUnwindSafe(operation))
            .unwrap_or_else(|panic_payload| {
                let message = panic_payload
                    .downcast_ref::<&str>()
                    .map(ToString::to_string)
                    .or_else(|| panic_payload.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                Err(anyhow::anyhow!("ProveKit panicked: {message}"))
            })
            .map_err(|cause| match self {
                Self::CircuitPreparation => Error::CircuitPreparation(cause),
                Self::Proving => Error::Proving(cause),
                Self::Verification => Error::InvalidProof(cause),
                Self::Serialization => Error::Serialization(cause),
            })
    }
}
