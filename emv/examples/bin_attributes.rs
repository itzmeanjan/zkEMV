mod common;

use common::{ORIGIN, TestCircuit, bin_table, current_month, prepare};
use emv::{CardType, Challenge, Origin, RequestedAttributes};

fn main() -> emv::Result<()> {
    let root = bin_table()?.root();
    println!("BIN table root 0x{}", const_hex::encode(root.to_be_bytes()));

    let (phone, verifier) = prepare()?;
    for circuit in TestCircuit::ALL {
        let challenge = Challenge::issue(Origin::try_from(ORIGIN)?, current_month()?)?
            .request_attributes(root, RequestedAttributes::CARD_TYPE | RequestedAttributes::COMMERCIAL);

        let response = phone.respond(circuit, &challenge.to_bytes(), ORIGIN)?;
        let disclosed = verifier.check(challenge, &response)?.disclosed_attributes;
        assert_eq!((disclosed.numeric_country_code, disclosed.brand_code), (None, None));

        let outcome = match (disclosed.card_type, disclosed.commercial) {
            (Some(CardType::Prepaid), _) => "❗ refused: prepaid",
            (_, Some(true)) => "❗ refused: commercial",
            _ => "✅ trial granted",
        };
        let card_type = match disclosed.card_type {
            Some(CardType::Credit) => "credit",
            Some(CardType::Debit) => "debit",
            Some(CardType::Prepaid) => "prepaid",
            None => "unknown",
        };
        let holder = if disclosed.commercial == Some(true) { "commercial" } else { "consumer" };
        println!("{circuit:?}: {card_type}, {holder} card, country and brand undisclosed. {outcome}");
    }

    Ok(())
}
