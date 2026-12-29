CREATE TABLE IF NOT EXISTS reminders (
    vault_id INTEGER PRIMARY KEY,
    email TEXT,
    webhook_url TEXT,
    notify_before_secs INTEGER NOT NULL,
    last_notified_at TEXT,
    created_at TEXT NOT NULL
);
