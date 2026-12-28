mod common;

use std::collections::HashSet;

use common::{ORIGIN, TestCircuit, current_month, prepare};
use emv::{Challenge, Origin};

fn main() -> emv::Result<()> {
    let (phone, verifier) = prepare()?;
    let mut claimed = HashSet::new();

    for attempt in 1..=2 {
        let challenge = Challenge::issue(Origin::try_from(ORIGIN)?, current_month()?)?;
        let response = phone.respond(TestCircuit::VisaFdda, &challenge.to_bytes(), ORIGIN)?;
        let nullifier = verifier.check(challenge, &response)?.nullifier;

        let outcome = if claimed.insert(nullifier) {
            "✅ trial granted"
        } else {
            "❗ refused: this card already claimed it"
        };

        println!("attempt {attempt}: nullifier 0x{} {outcome}", const_hex::encode(nullifier.to_be_bytes()));
    }

    let other_origin = "other.example";
    let challenge = Challenge::issue(Origin::try_from(other_origin)?, current_month()?)?;
    let response = phone.respond(TestCircuit::VisaFdda, &challenge.to_bytes(), other_origin)?;
    let nullifier = verifier.check(challenge, &response)?.nullifier;

    assert!(!claimed.contains(&nullifier));
    println!(
        "{other_origin}: nullifier 0x{}, unrelated to {ORIGIN}'s",
        const_hex::encode(nullifier.to_be_bytes())
    );

    Ok(())
}
