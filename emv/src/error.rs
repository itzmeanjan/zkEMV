use crate::{CircuitId, CircuitParameters, DataObject};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no available proving key supports the card, which needs {0:?}")]
    UnsupportedCard(CircuitParameters),

    #[error("two proving keys support the same cards, which need {0:?}")]
    DuplicateProvingKey(CircuitParameters),

    #[error("two verifying keys are of the circuit {0}")]
    DuplicateVerifyingKey(CircuitId),

    #[error("{year}-{month:02} is not a month of the years 2000 to 2099")]
    InvalidYearMonth { year: u16, month: u8 },

    #[error("malformed challenge: {0}")]
    MalformedChallenge(&'static str),

    #[error("the challenge's month is not the prover's current month")]
    WrongMonth,

    #[error("a context must be 1 to 255 bytes")]
    InvalidContextLength,

    #[error("an origin must be a DNS host name, without a scheme, port or trailing dot")]
    InvalidOrigin,

    #[error("the OS random number generator failed: {0}")]
    RandomNumberGenerator(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("{field} must be {expected_byte_len} bytes, got {actual_byte_len}")]
    WrongLength {
        field: &'static str,
        expected_byte_len: usize,
        actual_byte_len: usize,
    },

    #[error("the card data has no {0}")]
    MissingDataObject(DataObject),

    #[error("invalid card data: {0}")]
    InvalidCardData(&'static str),

    #[error("invalid CA key table: {0}")]
    InvalidCaTable(&'static str),

    #[error("the CA key table has no key of the circuit's width and exponent 3 for this RID and index, or for this proof")]
    UntrustedCaKey,

    #[error("the CA key expired before the challenge's month")]
    ExpiredCaKey,

    #[error("invalid BIN table: {0}")]
    InvalidBinTable(&'static str),

    #[error("the BIN table is missing or its root is not the challenge's")]
    WrongBinTable,

    #[error("the BIN table has no range for the card's PAN")]
    PanNotInBinTable,

    #[error("the verifier does not accept a proof of the circuit {0}")]
    UnacceptedCircuit(CircuitId),

    #[error("the proof's public inputs are not this challenge and CA key")]
    PublicInputsMismatch,

    #[error("not an emv circuit, its parameters are {0:?}")]
    UnknownCircuit(Vec<String>),

    #[error("invalid compiled circuit: {0}")]
    InvalidCompiledCircuit(#[source] serde_json::Error),

    #[error("ProveKit can't prepare the circuit: {0:#}")]
    CircuitPreparation(#[source] anyhow::Error),

    #[error("ProveKit can't prove these inputs: {0:#}")]
    Proving(#[source] anyhow::Error),

    #[error("invalid proof: {0:#}")]
    InvalidProof(#[source] anyhow::Error),

    #[error("ProveKit can't read or write the bytes: {0:#}")]
    Serialization(#[source] anyhow::Error),
}
