import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildCryptoWalletAnalysisPrompt,
  CryptoReconError,
  fetchBitcoinWalletRecon,
  fetchEthereumWalletRecon,
  hexToNonNegativeInt,
  parseBitcoinAddressStats,
  parseBitcoinRecentTxs,
  parseBlockscoutEthTxs,
  runBackendCryptoRecon,
  satoshisToBtc,
  validateCryptoAddress,
  weiHexToEth,
} from './cryptoRecon';

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });

describe('Wei-to-ETH and Satoshi-to-BTC conversions', () => {
  it('converts hexadecimal Wei quantities to exact ETH decimals using BigInt', () => {
    assert.equal(weiHexToEth('0x0'), '0');
    assert.equal(weiHexToEth('0xde0b6b3a7640000'), '1'); // 1 ETH
    assert.equal(weiHexToEth('0x1bc16d674ec80000'), '2'); // 2 ETH
    assert.equal(weiHexToEth('0x5083639f65894ddc'), '5.80159'); // 5.801590... ETH
    // Whale balance well above Number.MAX_SAFE_INTEGER (100,000.5 ETH)
    const whaleWeiHex = `0x${(100_000n * 10n ** 18n + 5n * 10n ** 17n).toString(16)}`;
    assert.equal(weiHexToEth(whaleWeiHex), '100000.5');
    assert.throws(() => weiHexToEth('not-hex'), /Invalid hex wei quantity/);
  });

  it('converts satoshis to exact BTC strings and parses hex nonces', () => {
    assert.equal(satoshisToBtc(0), '0');
    assert.equal(satoshisToBtc(100_000_000), '1');
    assert.equal(satoshisToBtc(5_772_247_643), '57.72247643');
    assert.equal(hexToNonNegativeInt('0x0'), 0);
    assert.equal(hexToNonNegativeInt('0x1757'), 5975);
  });
});

describe('validateCryptoAddress', () => {
  it('accepts valid Bitcoin (Base58 & Bech32) and Ethereum addresses', () => {
    assert.deepEqual(
      validateCryptoAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'bitcoin'),
      { valid: true, normalized: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' },
    );
    assert.deepEqual(
      validateCryptoAddress('BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', 'bitcoin'),
      { valid: true, normalized: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    );
    assert.deepEqual(
      validateCryptoAddress('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', 'ethereum'),
      { valid: true, normalized: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045' },
    );
  });

  it('rejects invalid addresses and mismatched networks', () => {
    assert.equal(validateCryptoAddress('', 'bitcoin').valid, false);
    assert.equal(
      validateCryptoAddress('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', 'bitcoin').valid,
      false,
    );
    assert.equal(
      validateCryptoAddress('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'ethereum').valid,
      false,
    );
    assert.equal(validateCryptoAddress('0x12345', 'ethereum').valid, false);
  });
});

describe('Bitcoin mempool.space parsing', () => {
  it('parses chain_stats and mempool_stats into BTC metrics', () => {
    const stats = parseBitcoinAddressStats({
      chain_stats: {
        funded_txo_sum: 250_000_000,
        spent_txo_sum: 100_000_000,
        tx_count: 12,
      },
      mempool_stats: {
        funded_txo_sum: 50_000_000,
        spent_txo_sum: 0,
        tx_count: 1,
      },
    });
    assert.deepEqual(stats, {
      balance: '2',
      totalReceived: '3',
      totalSent: '1',
      txCount: 13,
    });
  });

  it('extracts up to 5 recent BTC transactions with ISO timestamps', () => {
    const rawTxs = Array.from({ length: 8 }, (_, idx) => ({
      txid: `txhash_${idx}`,
      status: {
        confirmed: idx > 0,
        block_time: idx > 0 ? 1700000000 + idx * 60 : undefined,
      },
    }));

    const txs = parseBitcoinRecentTxs(rawTxs, 5);
    assert.equal(txs.length, 5);
    assert.equal(txs[0].hash, 'txhash_0');
    assert.equal(txs[0].confirmed, false);
    assert.equal(txs[0].timestamp, null);
    assert.equal(txs[1].confirmed, true);
    assert.equal(txs[1].timestamp, new Date(1700000060 * 1000).toISOString());
    assert.equal(txs[1].explorerUrl, 'https://mempool.space/tx/txhash_1');
  });

  it('fetches BTC stats and recent transactions cleanly', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith('/txs')) {
        return jsonResponse([
          { txid: 'abc123', status: { confirmed: true, block_time: 1700000000 } },
        ]);
      }
      return jsonResponse({
        chain_stats: {
          funded_txo_sum: 150_000_000,
          spent_txo_sum: 50_000_000,
          tx_count: 4,
        },
        mempool_stats: { funded_txo_sum: 0, spent_txo_sum: 0, tx_count: 0 },
      });
    };

    const res = await fetchBitcoinWalletRecon({
      address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      fetchImpl: mockFetch,
    });

    assert.equal(res.balance, '1');
    assert.equal(res.totalReceived, '1.5');
    assert.equal(res.totalSent, '0.5');
    assert.equal(res.txCount, 4);
    assert.equal(res.recentTxs.length, 1);
    assert.equal(
      res.explorerUrl,
      'https://mempool.space/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
    );
  });
});

describe('Ethereum JSON-RPC failover and Blockscout tx parsing', () => {
  it('parses Blockscout transactions up to limit 5', () => {
    const txs = parseBlockscoutEthTxs({
      items: [
        { hash: '0xaaa', timestamp: '2026-11-29T20:11:35.000000Z', status: 'ok' },
        { hash: '0xbbb', timestamp: null, status: 'pending' },
      ],
    });
    assert.equal(txs.length, 2);
    assert.equal(txs[0].explorerUrl, 'https://etherscan.io/tx/0xaaa');
    assert.equal(txs[1].confirmed, false);
  });

  it('falls back to the next public RPC endpoint when the first returns an RPC error', async () => {
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.includes('blockscout.com')) {
        return jsonResponse({
          items: [{ hash: '0xeth1', timestamp: '2026-11-29T20:11:35Z', status: 'ok' }],
        });
      }
      if (url === 'https://rpc-1.example') {
        return jsonResponse({
          jsonrpc: '2.0',
          error: { code: -32603, message: 'Internal error' },
          id: 1,
        });
      }
      const body = JSON.parse(String(init?.body ?? '{}')) as { method?: string };
      if (body.method === 'eth_getBalance') {
        return jsonResponse({ jsonrpc: '2.0', id: 1, result: '0xde0b6b3a7640000' });
      }
      return jsonResponse({ jsonrpc: '2.0', id: 2, result: '0x2a' });
    };

    const res = await fetchEthereumWalletRecon({
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      fetchImpl: mockFetch,
      rpcUrls: ['https://rpc-1.example', 'https://rpc-2.example'],
    });

    assert.equal(res.network, 'ethereum');
    assert.equal(res.unit, 'ETH');
    assert.equal(res.balance, '1');
    assert.equal(res.txCount, 42);
    assert.equal(res.totalReceived, null);
    assert.equal(res.totalSent, null);
    assert.equal(res.rpcSource, 'https://rpc-2.example');
    assert.equal(res.recentTxs.length, 1);
    assert.equal(
      res.explorerUrl,
      'https://etherscan.io/address/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    );
  });

  it('throws CryptoReconError 504 on timeout across all RPCs', async () => {
    const hangingFetch: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const err = new Error('Aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });

    await assert.rejects(
      () =>
        fetchEthereumWalletRecon({
          address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
          fetchImpl: hangingFetch,
          rpcUrls: ['https://slow-rpc.example'],
          timeoutMs: 30,
        }),
      (err: unknown) =>
        err instanceof CryptoReconError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );
  });
});

describe('buildCryptoWalletAnalysisPrompt and runBackendCryptoRecon', () => {
  it('embeds the exact wallet profiling prompt and metrics', () => {
    const prompt = buildCryptoWalletAnalysisPrompt({
      address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      network: 'ethereum',
      unit: 'ETH',
      balance: '5.80159',
      totalReceived: null,
      totalSent: null,
      txCount: 5975,
      recentTxs: [
        {
          hash: '0x444afba5',
          timestamp: '2026-11-29T20:11:35Z',
          confirmed: true,
          explorerUrl: 'https://etherscan.io/tx/0x444afba5',
        },
      ],
      explorerUrl: 'https://etherscan.io/address/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
    });

    assert.ok(
      prompt.includes(
        "Based on this wallet's balance, transaction count, and activity, what can we infer about its nature? Is it a high-volume exchange, a personal cold wallet, a fresh burner, or a mixer? Note any anomalies in the transaction pattern.",
      ),
    );
    assert.ok(prompt.includes('5.80159 ETH'));
    assert.ok(prompt.includes('5975'));
    assert.ok(prompt.includes('0x444afba5'));
  });

  it('POSTs { address, network } to /api/osint/crypto-recon', async () => {
    let capturedUrl = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedBody = String(init?.body ?? '');
      return jsonResponse({
        address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
        network: 'bitcoin',
        unit: 'BTC',
        balance: '57.72',
        totalReceived: '57.72',
        totalSent: '0',
        txCount: 67617,
        recentTxs: [],
        explorerUrl: 'https://mempool.space/address/1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      });
    };

    const res = await runBackendCryptoRecon({
      address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      network: 'bitcoin',
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, '/api/osint/crypto-recon');
    assert.deepEqual(JSON.parse(capturedBody), {
      address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
      network: 'bitcoin',
    });
    assert.equal(res.balance, '57.72');
  });
});
