import React, { useCallback, useMemo, useState } from 'react';
import ErrorBoundary from './components/ErrorBoundary';
import TtlCountdown from './components/TtlCountdown';
import {
  isWebAuthnSupported,
  registerPasskey,
  signChallengeWithPasskey,
} from './lib/passkey';
import { saveReminder } from './lib/reminders';
import {
  NETWORK_PRESETS,
  NetworkKey,
  SorobanVaultClient,
  VaultData,
  VaultHealthData,
  computeVaultHealth,
  connectFreighter,
  relayPasskeyCheckIn,
  stroopsToXlm,
  xlmToStroops,
} from './lib/soroban';

const DEFAULT_CONTRACT_ID =
  import.meta.env.VITE_CONTRACT_TTL_VAULT || '';
const DEFAULT_BACKEND_URL =
  import.meta.env.VITE_BACKEND_URL || 'http://localhost:3000';

export function App(): React.ReactElement {
  const [network, setNetwork] = useState<NetworkKey>('testnet');
  const [contractId, setContractId] = useState<string>(DEFAULT_CONTRACT_ID);
  const [walletAddress, setWalletAddress] = useState<string>('');
  const [useSponsor, setUseSponsor] = useState<boolean>(false);

  // Create vault form
  const [beneficiaryInput, setBeneficiaryInput] = useState<string>('');
  const [tokenInput, setTokenInput] = useState<string>(
    NETWORK_PRESETS.testnet.xlmSacAddress
  );
  const [intervalSecs, setIntervalSecs] = useState<string>('2592000'); // 30 days
  const [passkeyPubkeyHex, setPasskeyPubkeyHex] = useState<string>('');
  const [passkeyCredId, setPasskeyCredId] = useState<string>('');

  // Vault lookup & state
  const [vaultIdInput, setVaultIdInput] = useState<string>('1');
  const [ownerVaultIds, setOwnerVaultIds] = useState<number[]>([]);
  const [vault, setVault] = useState<VaultData | null>(null);
  const [health, setHealth] = useState<VaultHealthData | null>(null);

  // Vault actions
  const [amountInput, setAmountInput] = useState<string>('10');
  const [newBeneficiaryInput, setNewBeneficiaryInput] = useState<string>('');
  const [reminderEmail, setReminderEmail] = useState<string>('');
  const [reminderWebhook, setReminderWebhook] = useState<string>('');

  const [busy, setBusy] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<{
    kind: 'info' | 'error';
    text: string;
  } | null>(null);

  const preset = NETWORK_PRESETS[network];

  const client = useMemo(() => {
    if (!contractId.trim()) return null;
    try {
      return new SorobanVaultClient(
        preset.rpcUrl,
        contractId.trim(),
        preset.networkPassphrase,
        DEFAULT_BACKEND_URL
      );
    } catch {
      return null;
    }
  }, [preset, contractId]);

  const handleNetworkChange = (next: NetworkKey) => {
    setNetwork(next);
    setTokenInput(NETWORK_PRESETS[next].xlmSacAddress);
  };

  const loadVault = useCallback(
    async (id: number) => {
      if (!client) {
        setStatusMsg({ kind: 'error', text: 'Set a valid Contract ID first.' });
        return;
      }
      setBusy(true);
      try {
        const v = await client.getVault(id);
        setVault(v);
        setHealth(computeVaultHealth(v));
        setVaultIdInput(String(id));
        setStatusMsg({ kind: 'info', text: `Loaded Vault #${id}.` });
      } catch (err) {
        setStatusMsg({
          kind: 'error',
          text: err instanceof Error ? err.message : String(err),
        });
      } finally {
        setBusy(false);
      }
    },
    [client]
  );

  const handleConnectWallet = async () => {
    setBusy(true);
    try {
      const addr = await connectFreighter();
      setWalletAddress(addr);
      setStatusMsg({ kind: 'info', text: `Connected wallet ${addr}` });
      if (client) {
        const ids = await client.getOwnerVaults(addr);
        setOwnerVaultIds(ids);
        if (ids.length > 0) {
          await loadVault(ids[0]);
        }
      }
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterPasskey = async () => {
    setBusy(true);
    try {
      const reg = await registerPasskey(walletAddress || 'TTL-Vault Owner');
      setPasskeyPubkeyHex(reg.publicKeyHex);
      setPasskeyCredId(reg.credentialId);
      localStorage.setItem('ttl_vault_passkey_cred', reg.credentialId);
      setStatusMsg({
        kind: 'info',
        text: 'Browser Passkey created (secp256r1). Ready to attach to vault.',
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!client || !walletAddress) {
      setStatusMsg({
        kind: 'error',
        text: 'Connect Freighter wallet and enter Contract ID first.',
      });
      return;
    }
    setBusy(true);
    try {
      const res = await client.createVault(
        walletAddress,
        beneficiaryInput.trim(),
        tokenInput.trim(),
        Number(intervalSecs),
        passkeyPubkeyHex.trim() || null,
        useSponsor
      );
      const createdId = Number(res.returnValue);
      setStatusMsg({
        kind: 'info',
        text: `Vault #${createdId} created! Tx: ${res.hash}`,
      });
      const ids = await client.getOwnerVaults(walletAddress);
      setOwnerVaultIds(ids);
      if (!Number.isNaN(createdId) && createdId > 0) {
        await loadVault(createdId);
      }
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const runVaultTx = async (label: string, fn: () => Promise<{ hash: string }>) => {
    if (!vault) return;
    setBusy(true);
    try {
      const res = await fn();
      setStatusMsg({ kind: 'info', text: `${label} succeeded! Tx: ${res.hash}` });
      await loadVault(vault.id);
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handlePasskeyCheckIn = async () => {
    if (!client || !vault) {
      setStatusMsg({
        kind: 'error',
        text: 'Enter Contract ID and load a vault first.',
      });
      return;
    }
    setBusy(true);
    try {
      const challenge = await client.getCheckinChallenge(vault.id);
      const credId =
        passkeyCredId || localStorage.getItem('ttl_vault_passkey_cred') || undefined;
      const assertion = await signChallengeWithPasskey(challenge, credId);

      let txHash: string;
      if (!walletAddress || useSponsor) {
        const relayed = await relayPasskeyCheckIn(
          vault.id,
          assertion.signature,
          assertion.authenticatorData,
          assertion.clientDataJSON,
          DEFAULT_BACKEND_URL
        );
        txHash = relayed.hash;
      } else {
        const res = await client.checkInWithPasskey(
          walletAddress,
          vault.id,
          assertion.signature,
          assertion.authenticatorData,
          assertion.clientDataJSON,
          false
        );
        txHash = res.hash;
      }

      setStatusMsg({
        kind: 'info',
        text: `Passkey check-in verified on-chain! Tx: ${txHash}`,
      });
      await loadVault(vault.id);
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveReminder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vault) return;
    setBusy(true);
    try {
      await saveReminder(
        vault.id,
        reminderEmail,
        reminderWebhook,
        86_400,
        DEFAULT_BACKEND_URL
      );
      setStatusMsg({
        kind: 'info',
        text: `Reminder saved for Vault #${vault.id}.`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'error',
        text: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <ErrorBoundary>
      <div className="container">
        <header className="topbar">
          <div className="title-group">
            <h1>TTL-Legacy Vault</h1>
            <p>Passkey-enabled Soroban inheritance vault on Stellar</p>
          </div>
          <div className="row">
            <select
              aria-label="Network"
              value={network}
              onChange={(e) => handleNetworkChange(e.target.value as NetworkKey)}
            >
              <option value="testnet">Testnet</option>
              <option value="mainnet">Mainnet</option>
            </select>
            <button type="button" onClick={handleConnectWallet} disabled={busy}>
              {walletAddress
                ? `${walletAddress.slice(0, 6)}...${walletAddress.slice(-4)}`
                : 'Connect Freighter'}
            </button>
          </div>
        </header>

        {statusMsg && (
          <div className={`status-banner ${statusMsg.kind}`} role="status">
            {statusMsg.text}
          </div>
        )}

        <section className="card">
          <h2>Soroban Configuration</h2>
          <div className="grid">
            <div className="field">
              <label htmlFor="contract-id">TTL Vault Contract ID (C...)</label>
              <input
                id="contract-id"
                value={contractId}
                onChange={(e) => setContractId(e.target.value)}
                placeholder="C..."
              />
            </div>
            <div className="field">
              <label htmlFor="vault-lookup">Load Vault by ID</label>
              <div className="row">
                <input
                  id="vault-lookup"
                  type="number"
                  min="1"
                  value={vaultIdInput}
                  onChange={(e) => setVaultIdInput(e.target.value)}
                />
                <button
                  type="button"
                  onClick={() => loadVault(Number(vaultIdInput))}
                  disabled={busy || !client}
                >
                  Load
                </button>
              </div>
            </div>
          </div>
          <label className="row" style={{ marginTop: 8, fontSize: '0.88rem' }}>
            <input
              type="checkbox"
              checked={useSponsor}
              onChange={(e) => setUseSponsor(e.target.checked)}
            />
            Use backend Fee-Bump Sponsorship (/api/sponsor)
          </label>
          {ownerVaultIds.length > 0 && (
            <div className="row" style={{ marginTop: 10 }}>
              <span style={{ fontSize: '0.85rem', color: 'var(--muted)' }}>
                Your vaults:
              </span>
              {ownerVaultIds.map((id) => (
                <button
                  key={id}
                  type="button"
                  className="secondary"
                  onClick={() => loadVault(id)}
                >
                  #{id}
                </button>
              ))}
            </div>
          )}
        </section>

        <div className="grid">
          <section className="card">
            <h2>Create Vault</h2>
            <form onSubmit={handleCreateVault}>
              <div className="field">
                <label htmlFor="beneficiary">Beneficiary Address (G... or C...)</label>
                <input
                  id="beneficiary"
                  required
                  value={beneficiaryInput}
                  onChange={(e) => setBeneficiaryInput(e.target.value)}
                  placeholder="G..."
                />
              </div>
              <div className="field">
                <label htmlFor="token">SEP-41 Token Contract (default: XLM SAC)</label>
                <input
                  id="token"
                  required
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="interval">Check-In Interval (seconds)</label>
                <input
                  id="interval"
                  type="number"
                  min="60"
                  required
                  value={intervalSecs}
                  onChange={(e) => setIntervalSecs(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="passkey-hex">
                  Passkey secp256r1 Pubkey (optional, 65-byte 04... hex)
                </label>
                <div className="row">
                  <input
                    id="passkey-hex"
                    value={passkeyPubkeyHex}
                    onChange={(e) => setPasskeyPubkeyHex(e.target.value)}
                    placeholder="04..."
                  />
                  <button
                    type="button"
                    className="secondary"
                    onClick={handleRegisterPasskey}
                    disabled={busy || !isWebAuthnSupported()}
                  >
                    Create Passkey
                  </button>
                </div>
              </div>
              <button type="submit" disabled={busy || !client || !walletAddress}>
                Create Vault
              </button>
            </form>
          </section>

          <section className="card">
            <h2>Vault Inspector &amp; Actions</h2>
            {!vault || !health ? (
              <p style={{ color: 'var(--muted)' }}>
                Connect your wallet or load a vault ID to inspect balance, TTL countdown,
                check-ins, and release status.
              </p>
            ) : (
              <>
                <div className="row" style={{ justifyContent: 'space-between', marginBottom: 12 }}>
                  <strong>Vault #{vault.id}</strong>
                  <span
                    className={`badge ${
                      vault.status === 'Released'
                        ? 'releasable'
                        : health.isReleasable
                          ? 'releasable'
                          : health.isExpired
                            ? 'expired'
                            : 'active'
                    }`}
                  >
                    {vault.status === 'Released'
                      ? 'Released'
                      : health.isReleasable
                        ? 'Releasable'
                        : health.isExpired
                          ? 'In Grace Period'
                          : 'Active'}
                  </span>
                </div>

                <div style={{ fontSize: '0.9rem', marginBottom: 12 }}>
                  <div>
                    <strong>Balance:</strong> {stroopsToXlm(vault.balance)} tokens
                  </div>
                  <div>
                    <strong>Next Check-In Deadline:</strong>{' '}
                    <TtlCountdown expiresAt={vault.lastCheckIn + vault.checkInInterval} />
                  </div>
                  <div className="mono">
                    <strong>Owner:</strong> {vault.owner}
                  </div>
                  <div className="mono">
                    <strong>Beneficiary:</strong> {vault.beneficiary}
                  </div>
                  <div>
                    <strong>Passkey:</strong>{' '}
                    {vault.passkeyPubkeyHex
                      ? `Registered (nonce ${vault.passkeyNonce})`
                      : 'Not registered'}
                  </div>
                </div>

                <div className="field">
                  <label htmlFor="tx-amount">Deposit / Withdraw Amount</label>
                  <div className="row">
                    <input
                      id="tx-amount"
                      value={amountInput}
                      onChange={(e) => setAmountInput(e.target.value)}
                    />
                    <button
                      type="button"
                      disabled={busy || !walletAddress || vault.status !== 'Active'}
                      onClick={() =>
                        runVaultTx('Deposit', () =>
                          client!.deposit(
                            walletAddress,
                            vault.id,
                            xlmToStroops(amountInput),
                            useSponsor
                          )
                        )
                      }
                    >
                      Deposit
                    </button>
                    <button
                      type="button"
                      className="secondary"
                      disabled={busy || !walletAddress || vault.status !== 'Active'}
                      onClick={() =>
                        runVaultTx('Withdraw', () =>
                          client!.withdraw(
                            walletAddress,
                            vault.id,
                            xlmToStroops(amountInput),
                            useSponsor
                          )
                        )
                      }
                    >
                      Withdraw
                    </button>
                  </div>
                </div>

                <div className="row" style={{ marginBottom: 14 }}>
                  <button
                    type="button"
                    disabled={busy || !walletAddress || vault.status !== 'Active'}
                    onClick={() =>
                      runVaultTx('Wallet Check-In', () =>
                        client!.checkIn(walletAddress, vault.id, useSponsor)
                      )
                    }
                  >
                    Wallet Check-In
                  </button>
                  <button
                    type="button"
                    disabled={
                      busy ||
                      !vault.passkeyPubkeyHex ||
                      vault.status !== 'Active'
                    }
                    onClick={handlePasskeyCheckIn}
                  >
                    Passkey Check-In
                  </button>
                  <button
                    type="button"
                    className="danger"
                    disabled={busy || !walletAddress || !health.isReleasable}
                    onClick={() =>
                      runVaultTx('Trigger Release', () =>
                        client!.triggerRelease(walletAddress, vault.id, useSponsor)
                      )
                    }
                  >
                    Trigger Release
                  </button>
                </div>

                <div className="field">
                  <label htmlFor="new-beneficiary">Update Beneficiary</label>
                  <div className="row">
                    <input
                      id="new-beneficiary"
                      value={newBeneficiaryInput}
                      onChange={(e) => setNewBeneficiaryInput(e.target.value)}
                      placeholder="G..."
                    />
                    <button
                      type="button"
                      className="secondary"
                      disabled={busy || !walletAddress || !newBeneficiaryInput.trim()}
                      onClick={() =>
                        runVaultTx('Update Beneficiary', () =>
                          client!.updateBeneficiary(
                            walletAddress,
                            vault.id,
                            newBeneficiaryInput.trim(),
                            useSponsor
                          )
                        )
                      }
                    >
                      Update
                    </button>
                  </div>
                </div>

                <form onSubmit={handleSaveReminder} style={{ marginTop: 14 }}>
                  <div className="field">
                    <label htmlFor="rem-email">Optional Check-In Reminder (Email / Webhook)</label>
                    <div className="row">
                      <input
                        id="rem-email"
                        type="email"
                        value={reminderEmail}
                        onChange={(e) => setReminderEmail(e.target.value)}
                        placeholder="you@example.com"
                      />
                      <input
                        aria-label="Webhook URL"
                        value={reminderWebhook}
                        onChange={(e) => setReminderWebhook(e.target.value)}
                        placeholder="https://hooks.example.com/..."
                      />
                      <button type="submit" className="secondary" disabled={busy}>
                        Save Reminder
                      </button>
                    </div>
                  </div>
                </form>
              </>
            )}
          </section>
        </div>
      </div>
    </ErrorBoundary>
  );
}

export default App;
