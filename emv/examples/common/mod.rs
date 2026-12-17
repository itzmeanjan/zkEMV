#[path = "../../tests/common/mock.rs"]
mod mock;

use emv::{BinTable, CaTable, Challenge, Issued, Proof, ProvingKey, Scheme, Verified, VerifyingKey, YearMonth, prepare};
use time::OffsetDateTime;

pub(crate) const ORIGIN: &str = "verifier.example";

pub(crate) fn today() -> emv::Result<YearMonth> {
    let now = OffsetDateTime::now_utc();
    YearMonth::new(u16::try_from(now.year()).expect("the year is positive"), now.month().into())
}

pub(crate) fn setup(scheme: Scheme) -> emv::Result<(ProvingKey, VerifyingKey, CaTable)> {
    let (pk, vk) = prepare(&mock::compiled(scheme))?;
    Ok((pk, vk, mock::test_ca_table()))
}

pub(crate) fn bins() -> emv::Result<BinTable> {
    let path = format!("{}/fixtures/bin-table.json", mock::circuits());
    BinTable::from_json(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
}

pub(crate) struct Response {
    proof: Vec<u8>,
    rid: [u8; 5],
    index: u8,
}

pub(crate) fn phone(pk: &ProvingKey, challenge: &[u8], origin: &str) -> emv::Result<Response> {
    let challenge = Challenge::from_bytes(challenge, origin)?;
    let (ca, card) = mock::tap(&challenge, pk.scheme());
    Ok(Response {
        proof: pk.prove(&challenge, &ca, &card, Some(&bins()?))?.to_bytes()?,
        rid: pk.scheme().rid(),
        index: 0xEE,
    })
}

pub(crate) fn check(vk: &VerifyingKey, table: &CaTable, challenge: Challenge<Issued>, response: &Response) -> emv::Result<Verified> {
    let ca = table.lookup(&challenge, response.rid, response.index)?;
    vk.verify(challenge, &ca, &Proof::from_bytes(&response.proof)?)
}
