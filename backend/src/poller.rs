use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::SqlitePool;

use crate::config::Config;
use crate::db::{list_reminders, mark_reminder_notified};
use crate::sponsor::fetch_vault_on_chain;

pub async fn run_reminder_tick(db: &SqlitePool, config: &Config, http: &reqwest::Client) {
    let Some(contract_id) = config.contract_ttl_vault.as_deref() else {
        return;
    };

    let reminders = match list_reminders(db).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("reminder poller failed to list reminders: {e}");
            return;
        }
    };

    let now = Utc::now().timestamp() as u64;

    for rem in reminders {
        let state = match fetch_vault_on_chain(
            http,
            &config.stellar_rpc_url,
            contract_id,
            &config.network_passphrase,
            rem.vault_id as u64,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("failed to fetch vault {} for reminder: {e}", rem.vault_id);
                continue;
            }
        };

        if !state.is_active {
            continue;
        }

        let deadline = state.last_check_in.saturating_add(state.check_in_interval);
        let notify_at = deadline.saturating_sub(rem.notify_before_secs.max(0) as u64);
        if now < notify_at {
            continue;
        }

        if let Some(ref ts) = rem.last_notified_at {
            if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
                if (dt.timestamp() as u64) >= state.last_check_in {
                    continue;
                }
            }
        }

        let mut delivered = false;
        if let Some(ref url) = rem.webhook_url {
            let payload = serde_json::json!({
                "event": "checkin_reminder",
                "vault_id": rem.vault_id,
                "deadline_unix": deadline,
                "seconds_remaining": deadline.saturating_sub(now),
            });
            match http.post(url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {
                    delivered = true;
                }
                Ok(resp) => {
                    tracing::warn!(
                        "webhook reminder for vault {} returned {}",
                        rem.vault_id,
                        resp.status()
                    );
                }
                Err(e) => {
                    tracing::warn!("webhook reminder for vault {} failed: {e}", rem.vault_id);
                }
            }
        }

        if let Some(ref email) = rem.email {
            tracing::info!(
                "check-in reminder due for vault {} (email={}, deadline={})",
                rem.vault_id,
                email,
                deadline
            );
            delivered = true;
        }

        if delivered {
            if let Err(e) = mark_reminder_notified(db, rem.vault_id).await {
                tracing::warn!("failed to mark reminder notified: {e}");
            }
        }
    }
}

pub fn spawn_reminder_poller(db: SqlitePool, config: Config, http: reqwest::Client) {
    let interval_secs = config.reminder_poll_interval_secs.max(5);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            run_reminder_tick(&db, &config, &http).await;
        }
    });
}
