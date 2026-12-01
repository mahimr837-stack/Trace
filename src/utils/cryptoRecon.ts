export type CryptoNetwork = 'bitcoin' | 'ethereum';

export interface CryptoTransactionSummary {
  hash: string;
  timestamp: string | null;
  confirmed: boolean;
  explorerUrl: string;
}

export interface CryptoReconResult {
  address: string;
  network: CryptoNetwork;
  unit: 'BTC' | 'ETH';
  balance: string;
  totalReceived: string | null;
  totalSent: string | null;
  txCount: number;
  recentTxs: CryptoTransactionSummary[];
  explorerUrl: string;
  rpcSource?: string;
}

export const MEMPOOL_API_BASE = 'https://mempool.space/api';
export const DEFAULT_ETH_RPC_ENDPOINTS: readonly string[] = [
  'https://ethereum-rpc.publicnode.com',
  'https://1rpc.io/eth',
  'https://cloudflare-eth.com',
];
export const BLOCKSCOUT_ETH_API_BASE = 'https://eth.blockscout.com/api/v2';

const BTC_BASE58_RE = /^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/;
const BTC_BECH32_RE = /^bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,71}$/i;
const ETH_ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;

export class CryptoReconError extends Error {
  status: number;
  code: string;
  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'CryptoReconError';
    this.status = status;
    this.code = code;
  }
}

export function validateCryptoAddress(
  rawAddress: string,
  network: CryptoNetwork,
): { valid: boolean; normalized: string; error?: string } {
  const trimmed = rawAddress.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalized: '',
      error: 'Enter a wallet address to trace.',
    };
  }

  if (network === 'ethereum') {
    if (!ETH_ADDRESS_RE.test(trimmed)) {
      return {
        valid: false,
        normalized: '',
        error:
          'Invalid Ethereum address. Expected 0x followed by 40 hexadecimal characters.',
      };
    }
    return { valid: true, normalized: trimmed };
  }

  if (BTC_BASE58_RE.test(trimmed)) {
    return { valid: true, normalized: trimmed };
  }
  if (BTC_BECH32_RE.test(trimmed)) {
    return { valid: true, normalized: trimmed.toLowerCase() };
  }

  return {
    valid: false,
    normalized: '',
    error:
      'Invalid Bitcoin address. Expected Legacy (1...), P2SH (3...), or Bech32 (bc1...).',
  };
}

export function getAddressExplorerUrl(
  network: CryptoNetwork,
  address: string,
): string {
  return network === 'bitcoin'
    ? `https://mempool.space/address/${encodeURIComponent(address)}`
    : `https://etherscan.io/address/${encodeURIComponent(address)}`;
}

export function getTxExplorerUrl(network: CryptoNetwork, hash: string): string {
  return network === 'bitcoin'
    ? `https://mempool.space/tx/${encodeURIComponent(hash)}`
    : `https://etherscan.io/tx/${encodeURIComponent(hash)}`;
}

/**
 * Formats an integer scaled by `10^scale` into a trimmed decimal string using BigInt.
 */
function formatFixedUnits(
  raw: bigint,
  scale: number,
  maxDecimals: number,
): string {
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const divisor = 10n ** BigInt(scale);
  const whole = abs / divisor;
  const remainder = abs % divisor;

  if (remainder === 0n || maxDecimals <= 0) {
    return `${negative ? '-' : ''}${whole.toString()}`;
  }

  const fracFull = remainder.toString().padStart(scale, '0');
  const fracSliced = fracFull.slice(0, Math.min(scale, maxDecimals)).replace(/0+$/, '');
  if (!fracSliced) {
    return `${negative ? '-' : ''}${whole.toString()}`;
  }
  return `${negative ? '-' : ''}${whole.toString()}.${fracSliced}`;
}

/**
 * Converts a hexadecimal Wei string (e.g., `"0xde0b6b3a7640000"`) into an exact ETH decimal string.
 */
export function weiHexToEth(weiHex: string, maxDecimals = 6): string {
  const cleaned = weiHex.trim().toLowerCase();
  if (!/^0x[0-9a-f]+$/.test(cleaned)) {
    throw new Error(`Invalid hex wei quantity: ${weiHex}`);
  }
  const wei = BigInt(cleaned);
  return formatFixedUnits(wei, 18, maxDecimals);
}

/**
 * Converts satoshis into an exact BTC decimal string.
 */
export function satoshisToBtc(
  satoshis: number | bigint,
  maxDecimals = 8,
): string {
  const value =
    typeof satoshis === 'bigint' ? satoshis : BigInt(Math.trunc(satoshis));
  return formatFixedUnits(value, 8, maxDecimals);
}

/**
 * Converts a JSON-RPC hex quantity (e.g. `"0x1757"`) into a non-negative integer.
 */
export function hexToNonNegativeInt(hex: string): number {
  const cleaned = hex.trim().toLowerCase();
  if (!/^0x[0-9a-f]+$/.test(cleaned)) {
    throw new Error(`Invalid hex integer: ${hex}`);
  }
  return Number(BigInt(cleaned));
}

export function parseBitcoinAddressStats(raw: unknown): {
  balance: string;
  totalReceived: string;
  totalSent: string;
  txCount: number;
} {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Malformed Bitcoin address stats response.');
  }
  const obj = raw as {
    chain_stats?: Record<string, unknown>;
    mempool_stats?: Record<string, unknown>;
  };
  const chain = obj.chain_stats ?? {};
  const mempool = obj.mempool_stats ?? {};

  const toBigIntSafe = (v: unknown): bigint =>
    typeof v === 'number' && Number.isFinite(v) ? BigInt(Math.trunc(v)) : 0n;
  const toIntSafe = (v: unknown): number =>
    typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : 0;

  const funded =
    toBigIntSafe(chain.funded_txo_sum) + toBigIntSafe(mempool.funded_txo_sum);
  const spent =
    toBigIntSafe(chain.spent_txo_sum) + toBigIntSafe(mempool.spent_txo_sum);
  const balanceSats = funded - spent;
  const txCount = toIntSafe(chain.tx_count) + toIntSafe(mempool.tx_count);

  return {
    balance: satoshisToBtc(balanceSats),
    totalReceived: satoshisToBtc(funded),
    totalSent: satoshisToBtc(spent),
    txCount,
  };
}

export function parseBitcoinRecentTxs(
  raw: unknown,
  limit = 5,
): CryptoTransactionSummary[] {
  if (!Array.isArray(raw)) return [];
  const results: CryptoTransactionSummary[] = [];

  for (const item of raw) {
    if (results.length >= limit) break;
    if (!item || typeof item !== 'object') continue;
    const tx = item as {
      txid?: unknown;
      status?: { confirmed?: unknown; block_time?: unknown };
    };
    const hash = typeof tx.txid === 'string' ? tx.txid.trim() : '';
    if (!hash) continue;

    const blockTime = tx.status?.block_time;
    const timestamp =
      typeof blockTime === 'number' && Number.isFinite(blockTime) && blockTime > 0
        ? new Date(blockTime * 1000).toISOString()
        : null;

    results.push({
      hash,
      timestamp,
      confirmed: tx.status?.confirmed === true,
      explorerUrl: getTxExplorerUrl('bitcoin', hash),
    });
  }

  return results;
}

export function parseBlockscoutEthTxs(
  raw: unknown,
  limit = 5,
): CryptoTransactionSummary[] {
  if (!raw || typeof raw !== 'object') return [];
  const items = (raw as { items?: unknown }).items;
  if (!Array.isArray(items)) return [];

  const results: CryptoTransactionSummary[] = [];
  for (const item of items) {
    if (results.length >= limit) break;
    if (!item || typeof item !== 'object') continue;
    const tx = item as {
      hash?: unknown;
      timestamp?: unknown;
      status?: unknown;
    };
    const hash = typeof tx.hash === 'string' ? tx.hash.trim() : '';
    if (!hash) continue;
    const timestamp =
      typeof tx.timestamp === 'string' && tx.timestamp.trim()
        ? tx.timestamp.trim()
        : null;

    results.push({
      hash,
      timestamp,
      confirmed: tx.status !== 'pending',
      explorerUrl: getTxExplorerUrl('ethereum', hash),
    });
  }

  return results;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchImpl: typeof fetch,
  label: string,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      ...init,
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new CryptoReconError(
      isAbort
        ? `${label} timed out after ${Math.round(timeoutMs / 1000)}s.`
        : `${label} network request failed.`,
      504,
      isAbort ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_NETWORK_ERROR',
    );
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchBitcoinWalletRecon(params: {
  address: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<CryptoReconResult> {
  const { address, fetchImpl = fetch, timeoutMs = 12_000 } = params;
  const encoded = encodeURIComponent(address);
  const headers = {
    Accept: 'application/json',
    'User-Agent': 'TraceOSINT/1.0 (+https://github.com/mahimr837-stack/Trace)',
  };

  const [statsRes, txsRes] = await Promise.all([
    fetchWithTimeout(
      `${MEMPOOL_API_BASE}/address/${encoded}`,
      { method: 'GET', headers },
      timeoutMs,
      fetchImpl,
      'Mempool.space address lookup',
    ),
    fetchWithTimeout(
      `${MEMPOOL_API_BASE}/address/${encoded}/txs`,
      { method: 'GET', headers },
      timeoutMs,
      fetchImpl,
      'Mempool.space transactions lookup',
    ).catch(() => null),
  ]);

  if (statsRes.status === 400) {
    throw new CryptoReconError(
      'Invalid Bitcoin address rejected by mempool.space.',
      400,
      'INVALID_ADDRESS',
    );
  }
  if (!statsRes.ok) {
    throw new CryptoReconError(
      `Mempool.space returned HTTP ${statsRes.status}.`,
      statsRes.status === 429 ? 429 : 502,
      'UPSTREAM_ERROR',
    );
  }

  const statsJson = await statsRes.json();
  const parsedStats = parseBitcoinAddressStats(statsJson);

  let recentTxs: CryptoTransactionSummary[] = [];
  if (txsRes && txsRes.ok) {
    try {
      const txsJson = await txsRes.json();
      recentTxs = parseBitcoinRecentTxs(txsJson, 5);
    } catch {
      recentTxs = [];
    }
  }

  return {
    address,
    network: 'bitcoin',
    unit: 'BTC',
    balance: parsedStats.balance,
    totalReceived: parsedStats.totalReceived,
    totalSent: parsedStats.totalSent,
    txCount: parsedStats.txCount,
    recentTxs,
    explorerUrl: getAddressExplorerUrl('bitcoin', address),
    rpcSource: 'mempool.space',
  };
}

async function callEthJsonRpc(params: {
  rpcUrl: string;
  method: 'eth_getBalance' | 'eth_getTransactionCount';
  rpcParams: unknown[];
  id: number;
  timeoutMs: number;
  fetchImpl: typeof fetch;
}): Promise<string> {
  const res = await fetchWithTimeout(
    params.rpcUrl,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        method: params.method,
        params: params.rpcParams,
        id: params.id,
      }),
    },
    params.timeoutMs,
    params.fetchImpl,
    `Ethereum RPC (${params.method})`,
  );

  if (!res.ok) {
    throw new CryptoReconError(
      `Ethereum RPC returned HTTP ${res.status}.`,
      502,
      'UPSTREAM_ERROR',
    );
  }

  const json = (await res.json()) as {
    result?: unknown;
    error?: { message?: string };
  };
  if (json.error) {
    throw new CryptoReconError(
      `Ethereum RPC error: ${json.error.message || 'Unknown RPC error'}`,
      502,
      'UPSTREAM_RPC_ERROR',
    );
  }
  if (typeof json.result !== 'string') {
    throw new CryptoReconError(
      `Ethereum RPC returned invalid result for ${params.method}.`,
      502,
      'UPSTREAM_RPC_ERROR',
    );
  }

  return json.result;
}

export async function fetchEthereumWalletRecon(params: {
  address: string;
  fetchImpl?: typeof fetch;
  rpcUrls?: readonly string[];
  timeoutMs?: number;
}): Promise<CryptoReconResult> {
  const {
    address,
    fetchImpl = fetch,
    rpcUrls = DEFAULT_ETH_RPC_ENDPOINTS,
    timeoutMs = 10_000,
  } = params;

  // Kick off optional keyless recent-tx enrichment in parallel with RPC calls.
  const recentTxsPromise = fetchWithTimeout(
    `${BLOCKSCOUT_ETH_API_BASE}/addresses/${encodeURIComponent(address)}/transactions`,
    {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'TraceOSINT/1.0 (+https://github.com/mahimr837-stack/Trace)',
      },
    },
    8_000,
    fetchImpl,
    'Ethereum Blockscout transactions lookup',
  )
    .then(async (res) => (res.ok ? parseBlockscoutEthTxs(await res.json(), 5) : []))
    .catch(() => [] as CryptoTransactionSummary[]);

  let balanceHex: string | null = null;
  let txCountHex: string | null = null;
  let usedRpc = '';
  let lastError: unknown = null;

  for (const rpcUrl of rpcUrls) {
    try {
      const [bal, nonce] = await Promise.all([
        callEthJsonRpc({
          rpcUrl,
          method: 'eth_getBalance',
          rpcParams: [address, 'latest'],
          id: 1,
          timeoutMs,
          fetchImpl,
        }),
        callEthJsonRpc({
          rpcUrl,
          method: 'eth_getTransactionCount',
          rpcParams: [address, 'latest'],
          id: 2,
          timeoutMs,
          fetchImpl,
        }),
      ]);
      balanceHex = bal;
      txCountHex = nonce;
      usedRpc = rpcUrl;
      break;
    } catch (error) {
      lastError = error;
    }
  }

  if (balanceHex === null || txCountHex === null) {
    if (lastError instanceof CryptoReconError) throw lastError;
    throw new CryptoReconError(
      lastError instanceof Error
        ? lastError.message
        : 'All Ethereum public RPC endpoints failed.',
      502,
      'UPSTREAM_RPC_ERROR',
    );
  }

  const recentTxs = await recentTxsPromise;

  return {
    address,
    network: 'ethereum',
    unit: 'ETH',
    balance: weiHexToEth(balanceHex),
    totalReceived: null,
    totalSent: null,
    txCount: hexToNonNegativeInt(txCountHex),
    recentTxs,
    explorerUrl: getAddressExplorerUrl('ethereum', address),
    rpcSource: usedRpc,
  };
}

export async function runCryptoRecon(params: {
  address: string;
  network: CryptoNetwork;
  fetchImpl?: typeof fetch;
  rpcUrls?: readonly string[];
  timeoutMs?: number;
}): Promise<CryptoReconResult> {
  const validation = validateCryptoAddress(params.address, params.network);
  if (!validation.valid) {
    throw new CryptoReconError(
      validation.error || 'Invalid wallet address.',
      400,
      'INVALID_ADDRESS',
    );
  }

  if (params.network === 'bitcoin') {
    return fetchBitcoinWalletRecon({
      address: validation.normalized,
      fetchImpl: params.fetchImpl,
      timeoutMs: params.timeoutMs,
    });
  }

  return fetchEthereumWalletRecon({
    address: validation.normalized,
    fetchImpl: params.fetchImpl,
    rpcUrls: params.rpcUrls,
    timeoutMs: params.timeoutMs,
  });
}

/**
 * Builds the LLM wallet profiling prompt from chain metrics and recent transactions.
 */
export function buildCryptoWalletAnalysisPrompt(
  recon: CryptoReconResult,
): string {
  const lines: string[] = [
    "Based on this wallet's balance, transaction count, and activity, what can we infer about its nature? Is it a high-volume exchange, a personal cold wallet, a fresh burner, or a mixer? Note any anomalies in the transaction pattern.",
    '',
    `Network: ${recon.network === 'bitcoin' ? 'Bitcoin (BTC)' : 'Ethereum (ETH)'}`,
    `Address: ${recon.address}`,
    `Current Balance: ${recon.balance} ${recon.unit}`,
    `Total Received: ${recon.totalReceived !== null ? `${recon.totalReceived} ${recon.unit}` : 'Unavailable via public JSON-RPC'}`,
    `Total Sent: ${recon.totalSent !== null ? `${recon.totalSent} ${recon.unit}` : 'Unavailable via public JSON-RPC'}`,
    `Transaction Count${recon.network === 'ethereum' ? ' (Outgoing Nonce)' : ''}: ${recon.txCount}`,
    '',
    `Recent Transactions (${recon.recentTxs.length}):`,
  ];

  if (recon.recentTxs.length > 0) {
    for (const tx of recon.recentTxs) {
      lines.push(
        `- ${tx.hash} | ${tx.timestamp ?? 'pending/unconfirmed'} | ${tx.confirmed ? 'confirmed' : 'unconfirmed'}`,
      );
    }
  } else {
    lines.push('- (none available)');
  }

  lines.push(
    '',
    'Keep the profile concise, structured, and grounded strictly in the observed on-chain metrics without overstating attribution.',
  );

  return lines.join('\n');
}

/**
 * Frontend client helper calling `POST /api/osint/crypto-recon`.
 */
export async function runBackendCryptoRecon(params: {
  address: string;
  network: CryptoNetwork;
  fetchImpl?: typeof fetch;
}): Promise<CryptoReconResult> {
  const fetchFn = params.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);

  let res: Response;
  try {
    res = await fetchFn('/api/osint/crypto-recon', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address: params.address.trim(),
        network: params.network,
      }),
      signal: controller.signal,
    });
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    throw new Error(
      isAbort
        ? 'Crypto recon timed out after 30s.'
        : error instanceof Error
          ? `Network error running crypto recon: ${error.message}`
          : 'Network error running crypto recon.',
    );
  } finally {
    clearTimeout(timer);
  }

  const rawText = await res.text().catch(() => '');
  let json: unknown = null;
  if (rawText) {
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
  }

  if (!res.ok) {
    const errMsg =
      json &&
      typeof json === 'object' &&
      typeof (json as { error?: unknown }).error === 'string'
        ? (json as { error: string }).error
        : `Crypto recon failed (HTTP ${res.status}).`;
    throw new Error(errMsg);
  }

  return json as CryptoReconResult;
}
