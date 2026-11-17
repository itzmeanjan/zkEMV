use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emv::{BinTable, CardType, Challenge, Disclosed, Disclosure, Scope, Verified, YearMonth};
use qrcode::{QrCode, render::svg};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{
    Config, PublicUrl,
    requests::{RequestId, Requests, Status, Unavailable},
    verifier::Verifier,
};

const QR_MIN_PIXEL_LEN: u32 = 240;

pub(crate) struct Server {
    public_url: PublicUrl,
    origin: String,
    bin_table: BinTable,
    verifier: Verifier,
    requests: Requests,
}

impl Server {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            origin: config.public_url.origin(),
            public_url: config.public_url,
            bin_table: config.bin_table,
            verifier: Verifier::new(config.ca_table, config.verifying_keys),
            requests: Requests::new(config.ttl),
        }
    }
}

pub(crate) enum ApiError {
    Unavailable(Unavailable),
    BadRequest(&'static str),
    Rejected(String),
    Internal(String),
}

impl From<Unavailable> for ApiError {
    fn from(e: Unavailable) -> Self {
        Self::Unavailable(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Unavailable(e @ Unavailable::Unknown) => (StatusCode::NOT_FOUND, e.to_string()),
            Self::Unavailable(e @ Unavailable::Gone) => (StatusCode::GONE, e.to_string()),
            Self::BadRequest(e) => (StatusCode::BAD_REQUEST, e.to_owned()),
            Self::Rejected(e) => (StatusCode::UNPROCESSABLE_ENTITY, e),
            Self::Internal(e) => {
                tracing::error!("{e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_owned())
            }
        };
        (status, Json(json!({ "error": error }))).into_response()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ScopeRequest {
    Unlinkable,
    Verifier,
    /// The event's name; its id is the name's SHA-256.
    Event(String),
}

impl From<ScopeRequest> for Scope {
    fn from(s: ScopeRequest) -> Self {
        match s {
            ScopeRequest::Unlinkable => Self::Unlinkable,
            ScopeRequest::Verifier => Self::Verifier,
            ScopeRequest::Event(name) => Self::Event(Sha256::digest(name.as_bytes()).into()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Attribute {
    Country,
    CardType,
    Brand,
    Commercial,
}

impl From<&Attribute> for Disclosure {
    fn from(a: &Attribute) -> Self {
        match a {
            Attribute::Country => Self::COUNTRY,
            Attribute::CardType => Self::CARD_TYPE,
            Attribute::Brand => Self::BRAND,
            Attribute::Commercial => Self::COMMERCIAL,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct CreateRequest {
    scope: ScopeRequest,
    #[serde(default)]
    disclose: Vec<Attribute>,
}

#[derive(Serialize)]
pub(crate) struct Created {
    id: String,
    url: String,
    link: String,
    qr_svg: String,
}

pub(crate) async fn create(State(server): State<Arc<Server>>, Json(request): Json<CreateRequest>) -> Result<Json<Created>, ApiError> {
    let today = today().ok_or(ApiError::Internal("the clock is outside 2000 to 2099".to_owned()))?;
    let disclosure = request.disclose.iter().fold(Disclosure::NONE, |d, a| d | a.into());
    let challenge = Challenge::issue(&server.origin, request.scope.into(), today)
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .disclose(server.bin_table.root(), disclosure);
    let id = server.requests.issue(challenge).map_err(|e| ApiError::Internal(e.to_string()))?;
    let link = server.public_url.link(id);
    let qr_svg = QrCode::new(link.as_bytes())
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .render::<svg::Color<'_>>()
        .min_dimensions(QR_MIN_PIXEL_LEN, QR_MIN_PIXEL_LEN)
        .build();
    tracing::info!(%id, "issued");
    Ok(Json(Created {
        id: id.to_string(),
        url: server.public_url.request_url(id),
        link,
        qr_svg,
    }))
}

fn today() -> Option<YearMonth> {
    let now = OffsetDateTime::now_utc();
    YearMonth::new(u16::try_from(now.year()).ok()?, now.month().into()).ok()
}

#[derive(Serialize)]
pub(crate) struct ChallengeView {
    challenge: String,
}

pub(crate) async fn challenge(State(server): State<Arc<Server>>, Path(id): Path<String>) -> Result<Json<ChallengeView>, ApiError> {
    let bytes = server.requests.challenge_bytes(id.parse()?)?;
    Ok(Json(ChallengeView {
        challenge: const_hex::encode(bytes),
    }))
}

#[derive(Deserialize)]
pub(crate) struct AnswerQuery {
    rid: String,
    index: String,
}

#[derive(Serialize)]
pub(crate) struct Answered {
    verified: bool,
}

/// The body is [`emv::Proof::to_bytes`]. A malformed query leaves the request open; any
/// proof uses it up.
pub(crate) async fn answer(
    State(server): State<Arc<Server>>,
    Path(id): Path<String>,
    Query(query): Query<AnswerQuery>,
    proof: Bytes,
) -> Result<Json<Answered>, ApiError> {
    let id: RequestId = id.parse()?;
    let rid = const_hex::decode_to_array::<_, 5>(&query.rid).map_err(|_| ApiError::BadRequest("rid must be 5 bytes in hex"))?;
    let [index] = const_hex::decode_to_array::<_, 1>(&query.index).map_err(|_| ApiError::BadRequest("index must be 1 byte in hex"))?;

    let (challenge, ticket) = server.requests.take(id)?;
    let verifying = Arc::clone(&server);
    let outcome = match tokio::task::spawn_blocking(move || verifying.verifier.verify(challenge, rid, index, &proof)).await {
        Ok(verified) => verified.map_err(|e| e.to_string()),
        Err(e) => {
            tracing::error!(%id, "verification task failed: {e}");
            Err("verification failed".to_owned())
        }
    };
    tracing::info!(%id, verified = outcome.is_ok(), "answered");
    server.requests.record(ticket, outcome.clone());
    match outcome {
        Ok(_) => Ok(Json(Answered { verified: true })),
        Err(e) => Err(ApiError::Rejected(e)),
    }
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum StatusView {
    Pending,
    Verifying,
    Verified { nullifier: Option<String>, bin: BinView },
    Rejected { error: String },
    Expired,
}

/// `null` for each attribute not asked for.
#[derive(Serialize)]
pub(crate) struct BinView {
    country: Option<u16>,
    card_type: Option<&'static str>,
    brand: Option<String>,
    commercial: Option<bool>,
}

impl BinView {
    fn new(d: Disclosed, bins: &BinTable) -> Self {
        Self {
            country: d.country,
            card_type: d.card_type.map(|t| match t {
                CardType::Credit => "credit",
                CardType::Debit => "debit",
                CardType::Prepaid => "prepaid",
            }),
            brand: d.brand.and_then(|code| bins.brand(code)).map(str::to_owned),
            commercial: d.commercial,
        }
    }
}

pub(crate) async fn status(State(server): State<Arc<Server>>, Path(id): Path<String>) -> Result<Json<StatusView>, ApiError> {
    Ok(Json(match server.requests.status(id.parse()?)? {
        Status::Pending => StatusView::Pending,
        Status::Verifying => StatusView::Verifying,
        Status::Verified(Verified { nullifier, bin }) => StatusView::Verified {
            nullifier: nullifier.map(|n| const_hex::encode(n.to_bytes())),
            bin: BinView::new(bin, &server.bin_table),
        },
        Status::Rejected(error) => StatusView::Rejected { error },
        Status::Expired => StatusView::Expired,
    }))
}
