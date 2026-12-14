use emv::{Challenge, Issued, Received, YearMonth};

pub(crate) mod mock;

pub(crate) const ORIGIN: &str = "verifier.example";

pub(crate) fn today() -> YearMonth {
    YearMonth::new(2026, 9).unwrap()
}

pub(crate) fn issue(today: YearMonth) -> Challenge<Issued> {
    Challenge::issue(ORIGIN, today).unwrap()
}

pub(crate) fn receive(challenge: &Challenge<Issued>) -> Challenge<Received> {
    Challenge::from_bytes(&challenge.to_bytes(), ORIGIN).unwrap()
}
