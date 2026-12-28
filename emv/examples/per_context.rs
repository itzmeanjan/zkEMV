mod common;

use std::collections::HashSet;

use common::{ORIGIN, TestCircuit, current_month, prepare};
use emv::{Challenge, Context, Origin};

fn main() -> emv::Result<()> {
    let (phone, verifier) = prepare()?;
    let mut voted = HashSet::new();

    for name in ["poll-2026-10", "poll-2026-10", "poll-2026-11"] {
        let challenge = Challenge::issue(Origin::try_from(ORIGIN)?, current_month()?)?.with_context(Context::try_from(name)?);
        let response = phone.respond(TestCircuit::VisaFdda, &challenge.to_bytes(), ORIGIN)?;
        let nullifier = verifier.check(challenge, &response)?.nullifier;

        let outcome = if voted.insert((name, nullifier)) {
            "✅ vote counted"
        } else {
            "❗ refused: this card already voted"
        };

        println!("{name}: nullifier 0x{} {outcome}", const_hex::encode(nullifier.to_be_bytes()));
    }

    Ok(())
}
