use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::{sqlite::SqlitePoolOptions, FromRow, SqlitePool};

#[derive(Clone, Debug, Serialize, Deserialize, FromRow, PartialEq, Eq)]
pub struct Reminder {
    pub vault_id: i64,
    pub email: Option<String>,
    pub webhook_url: Option<String>,
    pub notify_before_secs: i64,
    pub last_notified_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertReminderRequest {
    pub vault_id: i64,
    pub email: Option<String>,
    pub webhook_url: Option<String>,
    pub notify_before_secs: i64,
}

pub async fn init_pool(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(database_url)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

pub async fn upsert_reminder(
    pool: &SqlitePool,
    req: &UpsertReminderRequest,
) -> Result<Reminder, sqlx::Error> {
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        r#"
        INSERT INTO reminders (vault_id, email, webhook_url, notify_before_secs, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(vault_id) DO UPDATE SET
            email = excluded.email,
            webhook_url = excluded.webhook_url,
            notify_before_secs = excluded.notify_before_secs
        "#,
    )
    .bind(req.vault_id)
    .bind(&req.email)
    .bind(&req.webhook_url)
    .bind(req.notify_before_secs)
    .bind(&now)
    .execute(pool)
    .await?;

    get_reminder(pool, req.vault_id)
        .await?
        .ok_or(sqlx::Error::RowNotFound)
}

pub async fn get_reminder(
    pool: &SqlitePool,
    vault_id: i64,
) -> Result<Option<Reminder>, sqlx::Error> {
    sqlx::query_as::<_, Reminder>(
        "SELECT vault_id, email, webhook_url, notify_before_secs, last_notified_at, created_at FROM reminders WHERE vault_id = ?1",
    )
    .bind(vault_id)
    .fetch_optional(pool)
    .await
}

pub async fn list_reminders(pool: &SqlitePool) -> Result<Vec<Reminder>, sqlx::Error> {
    sqlx::query_as::<_, Reminder>(
        "SELECT vault_id, email, webhook_url, notify_before_secs, last_notified_at, created_at FROM reminders",
    )
    .fetch_all(pool)
    .await
}

pub async fn mark_reminder_notified(pool: &SqlitePool, vault_id: i64) -> Result<(), sqlx::Error> {
    let now = Utc::now().to_rfc3339();
    sqlx::query("UPDATE reminders SET last_notified_at = ?1 WHERE vault_id = ?2")
        .bind(&now)
        .bind(vault_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_reminder(pool: &SqlitePool, vault_id: i64) -> Result<bool, sqlx::Error> {
    let res = sqlx::query("DELETE FROM reminders WHERE vault_id = ?1")
        .bind(vault_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}
