use emv::{Challenge, Issued, Received, YearMonth};

pub(crate) const ORIGIN: &str = "verifier.example";

pub(crate) fn today() -> YearMonth {
    YearMonth::new(2026, 9).unwrap()
}

pub(crate) fn issue() -> Challenge<Issued> {
    issue_in_month(today())
}

pub(crate) fn issue_in_month(current_month: YearMonth) -> Challenge<Issued> {
    Challenge::issue(ORIGIN, current_month).unwrap()
}

pub(crate) fn receive(challenge: &Challenge<Issued>) -> Challenge<Received> {
    receive_at(challenge, ORIGIN)
}

pub(crate) fn receive_at(challenge: &Challenge<Issued>, authenticated_origin: &str) -> Challenge<Received> {
    Challenge::from_bytes(&challenge.to_bytes(), authenticated_origin, challenge.current_month()).unwrap()
}
