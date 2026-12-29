export interface ReminderConfig {
  vault_id: number;
  email: string | null;
  webhook_url: string | null;
  notify_before_secs: number;
  last_notified_at: string | null;
  created_at: string;
}

const DEFAULT_BACKEND_URL = 'http://localhost:3000';

export async function saveReminder(
  vaultId: number,
  email: string,
  webhookUrl: string,
  notifyBeforeSecs: number,
  backendUrl = DEFAULT_BACKEND_URL
): Promise<ReminderConfig> {
  const resp = await fetch(`${backendUrl}/api/reminders`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      vault_id: vaultId,
      email: email.trim() || null,
      webhook_url: webhookUrl.trim() || null,
      notify_before_secs: notifyBeforeSecs,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || `Failed to save reminder (${resp.status})`);
  }
  return data;
}

export async function getReminder(
  vaultId: number,
  backendUrl = DEFAULT_BACKEND_URL
): Promise<ReminderConfig | null> {
  const resp = await fetch(`${backendUrl}/api/reminders/${vaultId}`);
  if (resp.status === 404) {
    return null;
  }
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || `Failed to load reminder (${resp.status})`);
  }
  return data;
}

export async function deleteReminder(
  vaultId: number,
  backendUrl = DEFAULT_BACKEND_URL
): Promise<void> {
  const resp = await fetch(`${backendUrl}/api/reminders/${vaultId}`, {
    method: 'DELETE',
  });
  if (!resp.ok && resp.status !== 404) {
    throw new Error(`Failed to delete reminder (${resp.status})`);
  }
}
