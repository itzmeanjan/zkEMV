//! Use case 2, once per card per context: a vote per card in each poll. Votes in different
//! polls carry unrelated nullifiers, so they don't link.
//!
//! `cargo run --release --example per_context`, after compiling the circuits with
//! `nargo compile --workspace`.

mod common;

use std::collections::HashSet;

use common::{ORIGIN, ZERO_USD, check, phone, setup, today};
use emv::{Challenge, Context, Scheme};

fn main() -> emv::Result<()> {
    let (pk, vk, table) = setup(Scheme::VisaFdda)?;
    // In production, a unique database column over (poll, nullifier).
    let mut voted = HashSet::new();

    for name in ["poll-2026-10", "poll-2026-10", "poll-2026-11"] {
        let challenge = Challenge::visa_fdda(ORIGIN, today()?, ZERO_USD)?.with_context(Context::try_from(name)?);
        let response = phone(&pk, &challenge.to_bytes(), ORIGIN)?;
        let nullifier = check(&vk, &table, challenge, &response)?.nullifier;

        let outcome = if voted.insert((name, nullifier)) {
            "✅ vote counted"
        } else {
            "❗ refused: this card already voted"
        };

        println!("{name}: nullifier 0x{} {outcome}", const_hex::encode(nullifier.to_bytes()));
    }

    Ok(())
}
