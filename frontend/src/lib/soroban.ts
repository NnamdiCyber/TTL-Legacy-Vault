import {
  Address,
  BASE_FEE,
  Contract,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk';
import { requestAccess, signTransaction } from '@stellar/freighter-api';
import { hexToBytes, bytesToHex } from './passkey';
export {
  NETWORK_PRESETS,
  type NetworkKey,
  type NetworkPreset,
  stroopsToXlm,
  xlmToStroops,
} from './stellarHelpers';

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export async function relayPasskeyCheckIn(
  vaultId: number,
  signature: Uint8Array,
  authenticatorData: Uint8Array,
  clientDataJSON: Uint8Array,
  backendUrl = 'http://localhost:3000'
): Promise<{ hash: string; status: string }> {
  const resp = await fetch(`${backendUrl}/api/relay/checkin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      vault_id: vaultId,
      signature_hex: bytesToHex(signature),
      authenticator_data_b64: bytesToBase64(authenticatorData),
      client_data_json_b64: bytesToBase64(clientDataJSON),
    }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || `Relay error (${resp.status})`);
  }
  return data;
}

export interface VaultData {
  id: number;
  owner: string;
  beneficiary: string;
  token: string;
  balance: bigint;
  checkInInterval: number;
  lastCheckIn: number;
  gracePeriod: number;
  status: 'Active' | 'Released';
  passkeyPubkeyHex: string | null;
  passkeyNonce: number;
}

export interface VaultHealthData {
  vaultId: number;
  status: 'Active' | 'Released';
  balance: bigint;
  isExpired: boolean;
  isReleasable: boolean;
  secondsUntilExpiry: number;
  secondsUntilRelease: number;
}

export interface TxResult {
  hash: string;
  returnValue?: unknown;
}

function toBytesScVal(bytes: Uint8Array): xdr.ScVal {
  return xdr.ScVal.scvBytes(bytes);
}

function parseVault(raw: Record<string, unknown>): VaultData {
  const statusRaw = raw.status;
  const status =
    statusRaw === 'Released' ||
    (Array.isArray(statusRaw) && statusRaw[0] === 'Released') ||
    statusRaw === 1
      ? 'Released'
      : 'Active';

  let passkeyPubkeyHex: string | null = null;
  if (raw.passkey_pubkey instanceof Uint8Array) {
    passkeyPubkeyHex = Array.from(raw.passkey_pubkey)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  return {
    id: Number(raw.id),
    owner: String(raw.owner),
    beneficiary: String(raw.beneficiary),
    token: String(raw.token),
    balance: BigInt(raw.balance as string | number | bigint),
    checkInInterval: Number(raw.check_in_interval),
    lastCheckIn: Number(raw.last_check_in),
    gracePeriod: Number(raw.grace_period),
    status,
    passkeyPubkeyHex,
    passkeyNonce: Number(raw.passkey_nonce),
  };
}

export async function connectFreighter(): Promise<string> {
  const access = await requestAccess();
  if (access.error) {
    throw new Error(access.error);
  }
  if (!access.address) {
    throw new Error('Freighter did not return a Stellar address');
  }
  return access.address;
}

export function computeVaultHealth(
  vault: VaultData,
  nowSecs = Math.floor(Date.now() / 1000)
): VaultHealthData {
  const expiryAt = vault.lastCheckIn + vault.checkInInterval;
  const releaseAt = expiryAt + vault.gracePeriod;
  const isExpired = vault.status === 'Active' && nowSecs >= expiryAt;
  const isReleasable =
    vault.status === 'Active' && nowSecs >= releaseAt && vault.balance > 0n;
  return {
    vaultId: vault.id,
    status: vault.status,
    balance: vault.balance,
    isExpired,
    isReleasable,
    secondsUntilExpiry: Math.max(0, expiryAt - nowSecs),
    secondsUntilRelease: Math.max(0, releaseAt - nowSecs),
  };
}

export class SorobanVaultClient {
  private server: rpc.Server;
  private contract: Contract;
  private networkPassphrase: string;
  private backendUrl: string;

  constructor(
    rpcUrl: string,
    contractId: string,
    networkPassphrase: string,
    backendUrl = 'http://localhost:3000'
  ) {
    this.server = new rpc.Server(rpcUrl, { allowHttp: rpcUrl.startsWith('http://') });
    this.contract = new Contract(contractId);
    this.networkPassphrase = networkPassphrase;
    this.backendUrl = backendUrl;
  }

  private async simulateRead(
    method: string,
    args: xdr.ScVal[],
    sourceAccount?: string
  ): Promise<unknown> {
    const accountId =
      sourceAccount || 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';
    let account;
    try {
      account = await this.server.getAccount(accountId);
    } catch {
      account = new (await import('@stellar/stellar-sdk')).Account(accountId, '0');
    }

    const tx = new TransactionBuilder(account, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      throw new Error(sim.error || `Simulation failed for ${method}`);
    }
    if (!sim.result) {
      return null;
    }
    return scValToNative(sim.result.retval);
  }

  private async submitWrite(
    signerAddress: string,
    method: string,
    args: xdr.ScVal[],
    useSponsor = false
  ): Promise<TxResult> {
    const account = await this.server.getAccount(signerAddress);
    const built = new TransactionBuilder(account, {
      fee: BASE_FEE,
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(60)
      .build();

    const prepared = await this.server.prepareTransaction(built);
    const signed = await signTransaction(prepared.toXDR(), {
      networkPassphrase: this.networkPassphrase,
      address: signerAddress,
    });
    if (signed.error) {
      throw new Error(signed.error);
    }

    let hash: string;
    if (useSponsor) {
      const resp = await fetch(`${this.backendUrl}/api/sponsor`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ transaction_xdr: signed.signedTxXdr }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || `Sponsor error (${resp.status})`);
      }
      hash = data.hash;
    } else {
      const txObj = TransactionBuilder.fromXDR(
        signed.signedTxXdr,
        this.networkPassphrase
      );
      const sent = await this.server.sendTransaction(txObj);
      if (sent.status === 'ERROR') {
        throw new Error(`Transaction rejected: ${JSON.stringify(sent.errorResult)}`);
      }
      hash = sent.hash;
    }

    const final = await this.pollTransaction(hash);
    return { hash, returnValue: final };
  }

  private async pollTransaction(hash: string): Promise<unknown> {
    for (let i = 0; i < 20; i++) {
      const res = await this.server.getTransaction(hash);
      if (res.status === rpc.Api.GetTransactionStatus.SUCCESS) {
        return res.returnValue ? scValToNative(res.returnValue) : undefined;
      }
      if (res.status === rpc.Api.GetTransactionStatus.FAILED) {
        throw new Error(`Transaction failed on-chain (${hash})`);
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error(`Timed out waiting for transaction ${hash}`);
  }

  async getVault(vaultId: number): Promise<VaultData> {
    const raw = (await this.simulateRead('get_vault', [
      nativeToScVal(vaultId, { type: 'u64' }),
    ])) as Record<string, unknown>;
    return parseVault(raw);
  }

  async getVaultHealth(vaultId: number): Promise<VaultHealthData> {
    const vault = await this.getVault(vaultId);
    return computeVaultHealth(vault);
  }

  async getOwnerVaults(owner: string): Promise<number[]> {
    const res = (await this.simulateRead('get_owner_vaults', [
      new Address(owner).toScVal(),
    ])) as (number | bigint)[] | null;
    return (res || []).map(Number);
  }

  async getCheckinChallenge(vaultId: number): Promise<Uint8Array> {
    const res = await this.simulateRead('get_checkin_challenge', [
      nativeToScVal(vaultId, { type: 'u64' }),
    ]);
    if (res instanceof Uint8Array) {
      return res;
    }
    throw new Error('Unexpected challenge format from contract');
  }

  async createVault(
    owner: string,
    beneficiary: string,
    token: string,
    checkInIntervalSecs: number,
    passkeyPubkeyHex: string | null,
    useSponsor = false
  ): Promise<TxResult> {
    const passkeyArg = passkeyPubkeyHex
      ? xdr.ScVal.scvBytes(hexToBytes(passkeyPubkeyHex))
      : xdr.ScVal.scvVoid();

    return this.submitWrite(
      owner,
      'create_vault',
      [
        new Address(owner).toScVal(),
        new Address(beneficiary).toScVal(),
        new Address(token).toScVal(),
        nativeToScVal(checkInIntervalSecs, { type: 'u64' }),
        passkeyArg,
      ],
      useSponsor
    );
  }

  async deposit(
    owner: string,
    vaultId: number,
    amountStroops: bigint,
    useSponsor = false
  ): Promise<TxResult> {
    return this.submitWrite(
      owner,
      'deposit',
      [
        nativeToScVal(vaultId, { type: 'u64' }),
        nativeToScVal(amountStroops, { type: 'i128' }),
      ],
      useSponsor
    );
  }

  async withdraw(
    owner: string,
    vaultId: number,
    amountStroops: bigint,
    useSponsor = false
  ): Promise<TxResult> {
    return this.submitWrite(
      owner,
      'withdraw',
      [
        nativeToScVal(vaultId, { type: 'u64' }),
        nativeToScVal(amountStroops, { type: 'i128' }),
      ],
      useSponsor
    );
  }

  async checkIn(
    owner: string,
    vaultId: number,
    useSponsor = false
  ): Promise<TxResult> {
    return this.submitWrite(
      owner,
      'check_in',
      [nativeToScVal(vaultId, { type: 'u64' })],
      useSponsor
    );
  }

  async checkInWithPasskey(
    submitterAddress: string,
    vaultId: number,
    signature: Uint8Array,
    authenticatorData: Uint8Array,
    clientDataJSON: Uint8Array,
    useSponsor = false
  ): Promise<TxResult> {
    return this.submitWrite(
      submitterAddress,
      'check_in_with_passkey',
      [
        nativeToScVal(vaultId, { type: 'u64' }),
        toBytesScVal(signature),
        toBytesScVal(authenticatorData),
        toBytesScVal(clientDataJSON),
      ],
      useSponsor
    );
  }

  async updateBeneficiary(
    owner: string,
    vaultId: number,
    newBeneficiary: string,
    useSponsor = false
  ): Promise<TxResult> {
    return this.submitWrite(
      owner,
      'update_beneficiary',
      [
        nativeToScVal(vaultId, { type: 'u64' }),
        new Address(newBeneficiary).toScVal(),
      ],
      useSponsor
    );
  }

  async triggerRelease(
    callerAddress: string,
    vaultId: number,
    useSponsor = false
  ): Promise<TxResult> {
    return this.submitWrite(
      callerAddress,
      'trigger_release',
      [nativeToScVal(vaultId, { type: 'u64' })],
      useSponsor
    );
  }
}
