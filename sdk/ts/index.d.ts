export class MastercoinSdkError extends Error {}

export function parseU64Decimal(value: number | bigint | string, name: string): string;

export interface VersionInfo {
  ok: true;
  abi_version: number;
  crate_version: string;
  target: string;
  capabilities: string[];
}

export interface CreatedWallet {
  ok: true;
  handle: number;
  address: string;
  mnemonic: string;
  recovery_code: string;
  seed_fingerprint: string;
  mcw_base64: string;
  mcw_sha256: string;
  mcw_bytes: number;
  pool_addr: string;
}

export interface AddressClassification {
  ok: true;
  valid: boolean;
  kind: string;
  network?: string;
  script_kind?: string;
  recommended_rail?: string;
  private?: boolean;
  quantum_safe?: boolean;
  label?: string;
  error?: string;
}

export interface SendEstimate {
  ok: true;
  rail: string;
  privacy_level: string;
  quantum_safe: boolean;
  vsize_vb: number;
  estimated_fee_sats: number;
  dust_sats: number;
  blocked_by_quantum_guard: boolean;
  privacy_downgrade_warning: boolean;
}

export class MastercoinSdk {
  static fromBytes(bytes: ArrayBuffer | Uint8Array): Promise<MastercoinSdk>;
  static fromUrl(url: string): Promise<MastercoinSdk>;
  static fromFile(filePath: string): Promise<MastercoinSdk>;

  version(): VersionInfo;
  createWallet(opts: { passphrase: string; poolAddr?: string; kdfRounds?: number }): CreatedWallet;
  unlockMcw(opts: { mcwBase64: string; passphrase: string; poolAddr?: string }): {
    ok: true;
    handle: number;
    address: string;
    seed_fingerprint: string;
    pool_addr: string;
  };
  restoreWallet(opts: {
    mnemonic?: string;
    recoveryCode?: string;
    passphrase: string;
    poolAddr?: string;
    kdfRounds?: number;
  }): {
    ok: true;
    handle: number;
    address: string;
    seed_fingerprint: string;
    mcw_base64: string;
    mcw_sha256: string;
    mcw_bytes: number;
    pool_addr: string;
  };
  lockWallet(handle: number): { ok: true; locked: boolean };
  deriveSubaddress(
    handle: number,
    account?: number,
    index?: number
  ): { ok: true; version: number; account: number; index: number; address: string; spend_pk: string; view_pk: string };
  validateAddress(address: string): AddressClassification;
  buildPaymentUri(opts: {
    recipient: string;
    assetId?: number;
    amountAtomic?: number | bigint | string;
    rails?: string | string[];
    clearinghouse?: string;
    label?: string;
    memo?: string;
    expiresAtUnix?: number | bigint | string;
  }): { ok: true; uri: string };
  estimateSend(opts?: {
    rail?: "shielded_pq" | "qsb_l1" | "gasless_sponsor" | "public_l1";
    feeRateSatVb?: number;
    requireQuantumSafe?: boolean;
    sourceIsShielded?: boolean;
  }): SendEstimate;
}
