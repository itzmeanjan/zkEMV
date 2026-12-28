use std::{
    collections::HashMap,
    fmt,
    str::FromStr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use emv::{Challenge, Issued, Verified};

const REQUEST_ID_BYTE_LEN: usize = 32;
/// Answered and expired requests stay this many lifetimes, for the page to read the outcome.
const RETENTION_TTL_COUNT: u32 = 2;

/// Names one request. Only [`Requests::issue`] draws one; parsing one names a request
/// without creating it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RequestId([u8; REQUEST_ID_BYTE_LEN]);

impl FromStr for RequestId {
    type Err = Unavailable;

    fn from_str(s: &str) -> Result<Self, Unavailable> {
        const_hex::decode_to_array(s).map(Self).map_err(|_| Unavailable::Unknown)
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&const_hex::encode(self.0))
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Unavailable {
    #[error("no such request")]
    Unknown,
    #[error("the request expired or was answered")]
    Gone,
}

/// The right to record the outcome of a request whose challenge [`Requests::take`] handed
/// out. Not `Clone`: a request gets one outcome.
#[must_use]
#[derive(Debug)]
pub(crate) struct Ticket(RequestId);

#[derive(Clone, Debug)]
pub(crate) enum Status {
    Pending,
    Verifying,
    Verified(Arc<Verified>),
    Rejected(String),
    Expired,
}

enum State {
    Pending(Challenge<Issued>),
    Verifying,
    Answered(Result<Arc<Verified>, String>),
}

struct Entry {
    issued_at: Instant,
    state: State,
}

/// Issued requests, in memory: a [`Challenge<Issued>`] can't be serialized.
pub(crate) struct Requests {
    ttl: Duration,
    entries: Mutex<HashMap<RequestId, Entry>>,
}

impl Requests {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::default(),
        }
    }

    pub(crate) fn issue(&self, challenge: Challenge<Issued>) -> Result<RequestId, getrandom::Error> {
        let mut id = [0; REQUEST_ID_BYTE_LEN];
        getrandom::fill(&mut id)?;
        let id = RequestId(id);
        let retention = self.ttl.saturating_mul(RETENTION_TTL_COUNT);
        let mut entries = self.entries();
        entries.retain(|_, e| e.issued_at.elapsed() < retention);
        entries.insert(
            id,
            Entry {
                issued_at: Instant::now(),
                state: State::Pending(challenge),
            },
        );
        Ok(id)
    }

    pub(crate) fn challenge_bytes(&self, id: RequestId) -> Result<Vec<u8>, Unavailable> {
        match self.entries().get(&id) {
            None => Err(Unavailable::Unknown),
            Some(e) => match &e.state {
                State::Pending(challenge) if !self.expired(e) => Ok(challenge.to_bytes()),
                _ => Err(Unavailable::Gone),
            },
        }
    }

    /// Hands out the challenge to verify an answer against; the request takes no other.
    pub(crate) fn take(&self, id: RequestId) -> Result<(Challenge<Issued>, Ticket), Unavailable> {
        let mut entries = self.entries();
        let entry = entries.get_mut(&id).ok_or(Unavailable::Unknown)?;
        if self.expired(entry) {
            return Err(Unavailable::Gone);
        }
        match std::mem::replace(&mut entry.state, State::Verifying) {
            State::Pending(challenge) => Ok((challenge, Ticket(id))),
            other => {
                entry.state = other;
                Err(Unavailable::Gone)
            }
        }
    }

    pub(crate) fn record(&self, Ticket(id): Ticket, outcome: Result<Arc<Verified>, String>) {
        if let Some(entry) = self.entries().get_mut(&id) {
            entry.state = State::Answered(outcome);
        }
    }

    pub(crate) fn status(&self, id: RequestId) -> Result<Status, Unavailable> {
        let entries = self.entries();
        let entry = entries.get(&id).ok_or(Unavailable::Unknown)?;
        Ok(match &entry.state {
            State::Pending(_) if self.expired(entry) => Status::Expired,
            State::Pending(_) => Status::Pending,
            State::Verifying => Status::Verifying,
            State::Answered(Ok(verified)) => Status::Verified(Arc::clone(verified)),
            State::Answered(Err(error)) => Status::Rejected(error.clone()),
        })
    }

    fn expired(&self, entry: &Entry) -> bool {
        entry.issued_at.elapsed() >= self.ttl
    }

    // Every write is a single assignment or insert, so a poisoned map is still consistent.
    fn entries(&self) -> MutexGuard<'_, HashMap<RequestId, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
