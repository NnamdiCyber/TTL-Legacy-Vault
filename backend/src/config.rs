#[derive(Clone, Debug)]
pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub stellar_rpc_url: String,
    pub network_passphrase: String,
    pub contract_ttl_vault: Option<String>,
    pub sponsor_secret_key: Option<String>,
    pub max_sponsor_fee_stroops: i64,
    pub cors_allowed_origins: Vec<String>,
    pub reminder_poll_interval_secs: u64,
}

impl Config {
    pub fn from_env() -> Self {
        let port = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://ttl_legacy.db?mode=rwc".to_string());
        let stellar_rpc_url = std::env::var("STELLAR_RPC_URL")
            .unwrap_or_else(|_| "https://soroban-testnet.stellar.org".to_string());
        let network_passphrase = std::env::var("STELLAR_NETWORK_PASSPHRASE")
            .unwrap_or_else(|_| "Test SDF Network ; September 2015".to_string());
        let contract_ttl_vault = std::env::var("CONTRACT_TTL_VAULT")
            .ok()
            .filter(|v| !v.trim().is_empty() && v != "<your-contract-id>");
        let sponsor_secret_key = std::env::var("SPONSOR_SECRET_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let max_sponsor_fee_stroops = std::env::var("MAX_SPONSOR_FEE_STROOPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1_000_000); // 0.1 XLM max per fee-bump
        let cors_allowed_origins = std::env::var("CORS_ALLOWED_ORIGINS")
            .unwrap_or_else(|_| "http://localhost:5173".to_string())
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let reminder_poll_interval_secs = std::env::var("REMINDER_POLL_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);

        Self {
            port,
            database_url,
            stellar_rpc_url,
            network_passphrase,
            contract_ttl_vault,
            sponsor_secret_key,
            max_sponsor_fee_stroops,
            cors_allowed_origins,
            reminder_poll_interval_secs,
        }
    }
}
