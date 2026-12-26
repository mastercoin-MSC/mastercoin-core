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

export const MCPP1_WIRE_BYTES: 76;
export const DEFAULT_PERPS_HALT_BLOCKS: bigint;
export const DCAN_WIRE_BYTES: 65;
export const MAX_DUCTOR_WITNESS_WINDOW: 50000;

export interface Mcpp1Checkpoint {
  version: number;
  epoch: bigint;
  stateRootHex: string;
  markPrice: bigint;
  vaultReservesAtomic: bigint;
  insuranceFundAtomic: bigint;
  accountCount: number;
  protocolFeeBps: number;
}

export interface PerpsHaltEvaluation {
  blocksSinceCheckpoint: bigint;
  haltBlocks: bigint;
  equivocated: boolean;
  forceExitArmed: boolean;
  reason: string;
}

export interface DcanAnchor {
  version: number;
  epochSeq: bigint;
  entryCount: number;
  merkleRootHex: string;
  profileDigestHex: string;
}

export function decodeMcpp1Checkpoint(input: Uint8Array | string): Mcpp1Checkpoint;
export function encodeMcpp1Checkpoint(cp: {
  epoch: number | bigint | string;
  stateRootHex: string;
  markPrice: number | bigint | string;
  vaultReservesAtomic: number | bigint | string;
  insuranceFundAtomic: number | bigint | string;
  accountCount: number;
  protocolFeeBps?: number;
}): Uint8Array;
export function evaluatePerpsHaltStatus(opts: {
  checkpointBlockHeight: number | bigint | string;
  tipHeight: number | bigint | string;
  haltBlocks?: number | bigint | string;
  equivocated?: boolean;
}): PerpsHaltEvaluation;
export function decodeDcanAnchor(input: Uint8Array | string): DcanAnchor;

