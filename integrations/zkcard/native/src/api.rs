//! The methods behind `zkemv_call`. Requests are JSON with byte strings in hex; binary inputs
//! and outputs (keys, proofs) travel as raw bytes.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, anyhow, bail};
use emv::{
    BinTable, CaTable, Card, CardType, Challenge, CircuitId, CircuitParameters, CountryCode, DisclosedAttributes, Error, FDDA_AMOUNT_AUTHORISED,
    FDDA_CURRENCY_CODE, Issued, OdaMethod, Origin, Proof, ProvingKey, Received, RequestedAttributes, Verified, VerifyingKey, YearMonth,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Default)]
struct State {
    proving_keys: HashMap<CircuitParameters, Arc<ProvingKey>>,
    verifying_keys: HashMap<CircuitId, Arc<VerifyingKey>>,
    ca_table: Option<Arc<CaTable>>,
    bin_table: Option<Arc<BinTable>>,
    issued: HashMap<u64, Challenge<Issued>>,
    next_id: u64,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Mutex::default);

// A panic while holding the lock leaves the maps consistent: every write is a single insert.
fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `method` on a JSON `input` and a binary `blob`. Returns bytes: JSON, or a proof for `prove`.
pub(crate) fn call(method: &str, input: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    let json = |value: serde_json::Value| Ok(value.to_string().into_bytes());
    match method {
        "load_proving_key" => json(load_proving_key(blob)?),
        "load_verifying_key" => json(load_verifying_key(blob)?),
        "load_ca_table" => json(load_ca_table(blob)?),
        "load_bin_table" => json(load_bin_table(blob)?),
        "issue" => json(issue(&parse(input)?)?),
        "forget" => json(forget(&parse(input)?)),
        "receive" => json(receive(&parse(input)?)?),
        "check_card" => json(check_card(&parse(input)?)?),
        "prove" => prove(&parse(input)?),
        "verify" => json(verify(&parse(input)?, blob)?),
        #[cfg(feature = "self-test")]
        "self_test" => json(crate::self_test::run(&parse(input)?)?),
        _ => bail!("unknown method {method}"),
    }
}

fn parse<'a, T: Deserialize<'a>>(input: &'a [u8]) -> Result<T> {
    serde_json::from_slice(input).context("malformed request")
}

fn load_proving_key(bytes: &[u8]) -> Result<serde_json::Value> {
    let key = ProvingKey::from_bytes(bytes)?;
    state().proving_keys.insert(key.circuit_parameters(), Arc::new(key));
    Ok(json!({}))
}

fn load_verifying_key(bytes: &[u8]) -> Result<serde_json::Value> {
    let key = VerifyingKey::from_bytes(bytes)?;
    state().verifying_keys.insert(key.circuit_id(), Arc::new(key));
    Ok(json!({}))
}

fn load_ca_table(json: &[u8]) -> Result<serde_json::Value> {
    let table = CaTable::from_json(json)?;
    state().ca_table = Some(Arc::new(table));
    Ok(json!({}))
}

fn load_bin_table(json: &[u8]) -> Result<serde_json::Value> {
    let table = BinTable::from_json(json)?;
    let root = const_hex::encode(table.root().to_be_bytes());
    state().bin_table = Some(Arc::new(table));
    Ok(json!({ "root": root }))
}

pub(crate) fn proving_key(card: &Card) -> Result<Arc<ProvingKey>> {
    let parameters = card.circuit_parameters();
    Ok(state().proving_keys.get(&parameters).cloned().ok_or(Error::UnsupportedCard(parameters))?)
}

pub(crate) fn verifying_key(proof: &Proof) -> Result<Arc<VerifyingKey>> {
    let circuit_id = proof.circuit_id();
    Ok(state().verifying_keys.get(&circuit_id).cloned().ok_or(Error::UnacceptedCircuit(circuit_id))?)
}

fn ca_table() -> Result<Arc<CaTable>> {
    state().ca_table.clone().ok_or_else(|| anyhow!("no CA table loaded"))
}

fn bin_table() -> Result<Arc<BinTable>> {
    state().bin_table.clone().ok_or_else(|| anyhow!("no BIN table loaded"))
}

/// A BIN table attribute, as named in requests and responses.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttributeName {
    Country,
    CardType,
    Brand,
    Commercial,
}

impl AttributeName {
    const ALL: [Self; 4] = [Self::Country, Self::CardType, Self::Brand, Self::Commercial];

    fn flag(self) -> RequestedAttributes {
        match self {
            Self::Country => RequestedAttributes::COUNTRY,
            Self::CardType => RequestedAttributes::CARD_TYPE,
            Self::Brand => RequestedAttributes::BRAND,
            Self::Commercial => RequestedAttributes::COMMERCIAL,
        }
    }

    fn all_in(requested: RequestedAttributes) -> Vec<Self> {
        Self::ALL.into_iter().filter(|name| requested.contains(name.flag())).collect()
    }
}

/// `null` for each attribute the challenge didn't ask for. The brand is named by `bin_table`.
fn disclosed_json(disclosed: DisclosedAttributes, bin_table: Option<&BinTable>) -> serde_json::Value {
    let card_type = disclosed.card_type.map(|card_type| match card_type {
        CardType::Credit => "credit",
        CardType::Debit => "debit",
        CardType::Prepaid => "prepaid",
    });
    json!({
        "country": disclosed.numeric_country_code.map(CountryCode::to_u16),
        "card_type": card_type,
        "brand": disclosed.brand_code.and_then(|code| bin_table?.brand_name(code)),
        "commercial": disclosed.commercial,
    })
}

#[derive(Debug, Deserialize)]
pub(crate) struct IssueRequest {
    pub(crate) origin: String,
    /// Narrows the nullifier's scope from the origin to this context of the origin.
    pub(crate) context: Option<String>,
    pub(crate) year: u16,
    pub(crate) month: u8,
    /// BIN table attributes to ask for, under the loaded BIN table's root. None if absent.
    #[serde(default)]
    pub(crate) disclose: Vec<AttributeName>,
}

impl IssueRequest {
    pub(crate) fn challenge(&self) -> Result<Challenge<Issued>> {
        let mut challenge = Challenge::issue(Origin::try_from(self.origin.as_str())?, YearMonth::new(self.year, self.month)?)?;
        if let Some(context) = &self.context {
            challenge = challenge.with_context(emv::Context::try_from(context.as_str())?);
        }
        Ok(match self.disclose.iter().map(|name| name.flag()).reduce(|all, flag| all | flag) {
            Some(requested) => challenge.request_attributes(bin_table()?.root(), requested),
            None => challenge,
        })
    }
}

/// The app as verifier: keeps the challenge until `verify` or `forget` takes it by id.
fn issue(request: &IssueRequest) -> Result<serde_json::Value> {
    let challenge = request.challenge()?;
    let bytes = const_hex::encode(challenge.to_bytes());
    let mut state = state();
    let id = state.next_id;
    state.next_id = id.wrapping_add(1);
    state.issued.insert(id, challenge);
    Ok(json!({ "id": id, "challenge": bytes }))
}

#[derive(Debug, Deserialize)]
struct IdRequest {
    id: u64,
}

fn forget(request: &IdRequest) -> serde_json::Value {
    state().issued.remove(&request.id);
    json!({})
}

/// A challenge as the prover got it, with the origin the prover authenticated and its own
/// current month.
#[derive(Debug, Deserialize)]
struct ReceiveRequest {
    #[serde(with = "const_hex")]
    challenge: Vec<u8>,
    origin: String,
    year: u16,
    month: u8,
}

impl ReceiveRequest {
    fn challenge(&self) -> Result<Challenge<Received>> {
        let current_month = YearMonth::new(self.year, self.month)?;
        Ok(Challenge::from_bytes(&self.challenge, Origin::try_from(self.origin.as_str())?, current_month)?)
    }
}

/// The prover's view of a challenge: what the tap must send the card. An fDDA card also signs
/// the fixed amount and currency.
fn receive(request: &ReceiveRequest) -> Result<serde_json::Value> {
    let challenge = request.challenge()?;
    Ok(json!({
        "nonce": const_hex::encode(challenge.nonce()),
        "amount_authorised": const_hex::encode(FDDA_AMOUNT_AUTHORISED),
        "currency_code": const_hex::encode(FDDA_CURRENCY_CODE),
        "disclose": challenge.requested_attributes().map(AttributeName::all_in).unwrap_or_default(),
    }))
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OdaMethodName {
    Dda,
    Fdda,
}

impl From<OdaMethodName> for OdaMethod {
    fn from(name: OdaMethodName) -> Self {
        match name {
            OdaMethodName::Dda => Self::Dda,
            OdaMethodName::Fdda => Self::Fdda,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
struct HexBytes(#[serde(with = "const_hex")] Vec<u8>);

/// What one tap read from the card.
#[derive(Debug, Deserialize)]
struct CardRequest {
    #[serde(deserialize_with = "hex_array::deserialize")]
    rid: [u8; 5],
    /// `8F`: the CA key the card names.
    ca_index: u8,
    oda_method: OdaMethodName,
    /// The records the card signed, in the order of the AFL.
    signed_records: Vec<HexBytes>,
    /// TLV values by tag, both in lowercase hex.
    objects: HashMap<String, HexBytes>,
}

impl CardRequest {
    fn card(&self) -> Result<Card> {
        let signed_records: Vec<_> = self.signed_records.iter().map(|HexBytes(record)| record.clone()).collect();
        Ok(Card::new(self.oda_method.into(), &signed_records, |object| {
            self.objects.get(&const_hex::encode(object.tag())).map(|HexBytes(value)| value.clone())
        })?)
    }
}

#[derive(Debug, Deserialize)]
struct CheckCardRequest {
    card: CardRequest,
}

/// Whether a loaded proving key and a CA key fit the card.
fn check_card(request: &CheckCardRequest) -> Result<serde_json::Value> {
    ca_table()?.lookup(request.card.rid, request.card.ca_index)?;
    proving_key(&request.card.card()?)?;
    Ok(json!({}))
}

#[derive(Debug, Deserialize)]
struct ProveRequest {
    #[serde(flatten)]
    received: ReceiveRequest,
    card: CardRequest,
}

/// Returns the proof's bytes. Blocking and CPU-bound. Needs the BIN table if the challenge
/// asks for BIN attributes.
fn prove(request: &ProveRequest) -> Result<Vec<u8>> {
    let challenge = request.received.challenge()?;
    let ca_key = ca_table()?.lookup(request.card.rid, request.card.ca_index)?;
    let card = request.card.card()?;
    let bin_table = state().bin_table.clone();
    Ok(proving_key(&card)?.prove(&challenge, &ca_key, &card, bin_table.as_deref())?.to_bytes()?)
}

/// Verifies `proof` against the issued challenge `id`, which it consumes.
fn verify(request: &IdRequest, proof: &[u8]) -> Result<serde_json::Value> {
    let challenge = state()
        .issued
        .remove(&request.id)
        .ok_or_else(|| anyhow!("no issued challenge {}", request.id))?;
    let proof = Proof::from_bytes(proof)?;
    let ca_key = ca_table()?.lookup_by_proof(&proof)?;
    Ok(verified_json(&verifying_key(&proof)?.verify(challenge, &ca_key, &proof)?))
}

pub(crate) fn verified_json(verified: &Verified) -> serde_json::Value {
    let bin_table = state().bin_table.clone();
    json!({
        "nullifier": const_hex::encode(verified.nullifier.to_be_bytes()),
        "bin": disclosed_json(verified.disclosed_attributes, bin_table.as_deref()),
    })
}

mod hex_array {
    use serde::{Deserialize, Deserializer, de::Error};

    pub(crate) fn deserialize<'de, D: Deserializer<'de>, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error> {
        let hex = String::deserialize(deserializer)?;
        const_hex::decode_to_array(hex).map_err(Error::custom)
    }
}
