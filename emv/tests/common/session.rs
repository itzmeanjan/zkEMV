use emv::{Challenge, Issued, Origin, Received, YearMonth};

pub(crate) const ORIGIN: &str = "verifier.example";

pub(crate) fn today() -> YearMonth {
    YearMonth::new(2026, 9).unwrap()
}

pub(crate) fn issue() -> Challenge<Issued> {
    issue_in_month(today())
}

pub(crate) fn issue_in_month(current_month: YearMonth) -> Challenge<Issued> {
    Challenge::issue(Origin::try_from(ORIGIN).unwrap(), current_month).unwrap()
}

pub(crate) fn receive(challenge: &Challenge<Issued>) -> Challenge<Received> {
    receive_at(challenge, ORIGIN)
}

pub(crate) fn receive_at(challenge: &Challenge<Issued>, authenticated_origin: &str) -> Challenge<Received> {
    Challenge::from_bytes(
        &challenge.to_bytes(),
        Origin::try_from(authenticated_origin).unwrap(),
        challenge.current_month(),
    )
    .unwrap()
}
