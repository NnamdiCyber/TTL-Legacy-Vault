mod config;
mod db;
mod poller;
mod sponsor;

#[cfg(test)]
mod tests;

use axum::{
    extract::{Path, State},
    http::{HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use sqlx::SqlitePool;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use config::Config;
use db::{delete_reminder, get_reminder, init_pool, upsert_reminder, UpsertReminderRequest};
use poller::spawn_reminder_poller;
use sponsor::{
    build_fee_bump_xdr, relay_passkey_checkin, submit_to_soroban_rpc, RelayCheckInRequest,
    SponsorError, SponsorRequest,
};

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Config,
    pub http: reqwest::Client,
}

#[derive(Debug)]
enum ApiError {
    BadRequest(String),
    NotFound(String),
    ServiceUnavailable(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            ApiError::ServiceUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

impl From<SponsorError> for ApiError {
    fn from(err: SponsorError) -> Self {
        match err {
            SponsorError::NotConfigured => ApiError::ServiceUnavailable(err.to_string()),
            SponsorError::InvalidXdr(_)
            | SponsorError::InvalidInput(_)
            | SponsorError::NotEligible(_) => ApiError::BadRequest(err.to_string()),
            SponsorError::InvalidKey(_) | SponsorError::Rpc(_) => {
                ApiError::Internal(err.to_string())
            }
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let mut cors = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([axum::http::header::CONTENT_TYPE]);

    let origins: Vec<HeaderValue> = state
        .config
        .cors_allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    if !origins.is_empty() {
        cors = cors.allow_origin(origins);
    }

    Router::new()
        .route("/health", get(health))
        .route("/api/reminders", post(create_or_update_reminder))
        .route(
            "/api/reminders/:vault_id",
            get(read_reminder).delete(remove_reminder),
        )
        .route("/api/sponsor", post(sponsor_transaction))
        .route("/api/relay/checkin", post(relay_checkin))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn create_or_update_reminder(
    State(state): State<AppState>,
    Json(req): Json<UpsertReminderRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if req.vault_id <= 0 {
        return Err(ApiError::BadRequest("vault_id must be positive".into()));
    }
    if req.notify_before_secs <= 0 {
        return Err(ApiError::BadRequest(
            "notify_before_secs must be positive".into(),
        ));
    }
    if req.email.as_deref().unwrap_or("").trim().is_empty()
        && req.webhook_url.as_deref().unwrap_or("").trim().is_empty()
    {
        return Err(ApiError::BadRequest(
            "at least one of email or webhook_url is required".into(),
        ));
    }

    let reminder = upsert_reminder(&state.db, &req)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok((StatusCode::OK, Json(reminder)))
}

async fn read_reminder(
    State(state): State<AppState>,
    Path(vault_id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    let reminder = get_reminder(&state.db, vault_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound("reminder not found".into()))?;
    Ok(Json(reminder))
}

async fn remove_reminder(
    State(state): State<AppState>,
    Path(vault_id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    let deleted = delete_reminder(&state.db, vault_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    if !deleted {
        return Err(ApiError::NotFound("reminder not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn sponsor_transaction(
    State(state): State<AppState>,
    Json(req): Json<SponsorRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let secret = state
        .config
        .sponsor_secret_key
        .as_deref()
        .ok_or(SponsorError::NotConfigured)?;

    let fee_bump_xdr = build_fee_bump_xdr(
        &req.transaction_xdr,
        secret,
        &state.config.network_passphrase,
        state.config.contract_ttl_vault.as_deref(),
        state.config.max_sponsor_fee_stroops,
    )?;

    let res =
        submit_to_soroban_rpc(&state.http, &state.config.stellar_rpc_url, &fee_bump_xdr).await?;
    Ok(Json(res))
}

async fn relay_checkin(
    State(state): State<AppState>,
    Json(req): Json<RelayCheckInRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let res = relay_passkey_checkin(&state.http, &state.config, &req).await?;
    Ok(Json(res))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ttl_legacy_backend=info,tower_http=info".into()),
        )
        .init();

    let config = Config::from_env();
    let db = init_pool(&config.database_url)
        .await
        .expect("failed to initialize SQLite database");
    let http = reqwest::Client::new();

    spawn_reminder_poller(db.clone(), config.clone(), http.clone());

    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], config.port));
    tracing::info!("listening on {addr}");

    let state = AppState { db, config, http };
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, build_router(state))
        .await
        .expect("server failed");
}
