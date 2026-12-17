mod common;

use std::collections::HashSet;

use common::{ORIGIN, check, phone, setup, today};
use emv::{Challenge, Scheme};

fn main() -> emv::Result<()> {
    let (pk, vk, table) = setup(Scheme::VisaFdda)?;
    let mut claimed = HashSet::new();

    for attempt in 1..=2 {
        let challenge = Challenge::issue(ORIGIN, today()?)?;
        let response = phone(&pk, &challenge.to_bytes(), ORIGIN)?;
        let nullifier = check(&vk, &table, challenge, &response)?.nullifier;

        let outcome = if claimed.insert(nullifier) {
            "✅ trial granted"
        } else {
            "❗ refused: this card already claimed it"
        };

        println!("attempt {attempt}: nullifier 0x{} {outcome}", const_hex::encode(nullifier.to_bytes()));
    }

    let other = "other.example";
    let challenge = Challenge::issue(other, today()?)?;
    let response = phone(&pk, &challenge.to_bytes(), other)?;
    let nullifier = check(&vk, &table, challenge, &response)?.nullifier;

    assert!(!claimed.contains(&nullifier));
    println!("{other}: nullifier 0x{}, unrelated to {ORIGIN}'s", const_hex::encode(nullifier.to_bytes()));

    Ok(())
}
