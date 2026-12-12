import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Api, errors } from 'telegram';
import {
  buildTelegramLeakAnalysisPrompt,
  MISSING_TELEGRAM_CREDENTIALS_MESSAGE,
  runBackendTelegramGlobalSearch,
  sanitizeTelegramGlobalQuery,
  TELEGRAM_LEAK_ANALYSIS_PROMPT,
  TelegramGlobalSearchError,
} from './telegramGlobalIntel';
import {
  parseTelegramSearchGlobalResponse,
  runTelegramGlobalSearch,
} from './telegramGlobalClient';
import { saveGlobalOsintApiKeys } from './globalSettings';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

function createMemoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.has(key) ? map.get(key)! : null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, String(value));
    },
  };
}

describe('telegramGlobalIntel query sanitization, headers, & LLM prompt', () => {
  it('sanitizes phone numbers, NIDs, and emails and rejects empty/short inputs', () => {
    const okPhone = sanitizeTelegramGlobalQuery('  +880 1711-223344  ');
    assert.equal(okPhone.valid, true);
    if (okPhone.valid) {
      assert.equal(okPhone.query, '+880 1711-223344');
    }

    const okNid = sanitizeTelegramGlobalQuery('19952691234567890');
    assert.equal(okNid.valid, true);

    assert.equal(sanitizeTelegramGlobalQuery('   ').valid, false);
    assert.equal(sanitizeTelegramGlobalQuery('x').valid, false);
  });

  it('passes Telegram MTProto credentials from localStorage in request headers', async () => {
    const mockStorage = createMemoryStorage();
    Object.defineProperty(globalThis, 'localStorage', {
      value: mockStorage,
      configurable: true,
      writable: true,
    });

    saveGlobalOsintApiKeys({
      telegramApiId: '24681357',
      telegramApiHash: '0123456789abcdef0123456789abcdef',
      telegramSession: '1BVtsSessionMockString==',
    });

    let capturedHeaders: Record<string, string> = {};
    let capturedBody: Record<string, unknown> = {};

    const results = await runBackendTelegramGlobalSearch({
      query: '+8801711223344',
      fetchImpl: (async (_url, init) => {
        capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
        capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<
          string,
          unknown
        >;
        return new Response(
          JSON.stringify([
            {
              channelName: 'BD Dump Archive',
              messageText: 'NID: 1995269123 | Phone: +8801711223344',
              date: '2026-03-15T10:00:00.000Z',
              senderId: '77112233',
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }) as typeof fetch,
    });

    assert.equal(capturedHeaders['x-telegram-api-id'], '24681357');
    assert.equal(
      capturedHeaders['x-telegram-api-hash'],
      '0123456789abcdef0123456789abcdef',
    );
    assert.equal(
      capturedHeaders['x-telegram-session'],
      '1BVtsSessionMockString==',
    );
    assert.equal(capturedBody.query, '+8801711223344');
    assert.equal(results.length, 1);
    assert.equal(results[0].channelName, 'BD Dump Archive');

    mockStorage.clear();
  });

  it('embeds the exact leak analysis prompt with message snippets', () => {
    const prompt = buildTelegramLeakAnalysisPrompt({
      query: 'target@dhaka.org',
      results: [
        {
          channelName: 'Combolist Mirror',
          messageText: 'target@dhaka.org:Hunter2025! | NID 8899001122',
          date: '2026-04-01T08:30:00.000Z',
          senderId: '100998877',
        },
      ],
    });

    assert.ok(prompt.includes(TELEGRAM_LEAK_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('Combolist Mirror'));
    assert.ok(prompt.includes('target@dhaka.org:Hunter2025!'));
  });
});

describe('telegramGlobalClient GramJS response parsing & error handling', () => {
  it('parses GramJS SearchGlobal messages across channels, groups, and users', () => {
    const channel = new Api.Channel({
      id: 100555666n as any,
      title: 'BD Telecom Leaks',
      username: 'bd_telecom_leaks',
      photo: new Api.ChatPhotoEmpty(),
      date: 1700000000,
    });

    const user = new Api.User({
      id: 99887766n as any,
      firstName: 'Rahim',
      lastName: 'Uddin',
      username: 'rahim_osint',
    });

    const msg1 = new Api.Message({
      id: 501,
      peerId: new Api.PeerChannel({ channelId: 100555666n as any }),
      fromId: new Api.PeerUser({ userId: 99887766n as any }),
      date: 1712000000,
      message: 'Dump row: +8801711223344 | NID: 1990123456789 | Banani Dhaka',
    });

    // Broadcast channel post without explicit fromId falls back to channel peer ID
    const msg2 = new Api.Message({
      id: 502,
      peerId: new Api.PeerChannel({ channelId: 100555666n as any }),
      date: 1712003600,
      message: 'Combolist batch #14: admin@target.com.bd:Pass123!',
    });

    // Empty message should be skipped
    const emptyMsg = new Api.Message({
      id: 503,
      peerId: new Api.PeerChannel({ channelId: 100555666n as any }),
      date: 1712007200,
      message: '   ',
    });

    const parsed = parseTelegramSearchGlobalResponse({
      messages: [msg1, msg2, emptyMsg],
      chats: [channel],
      users: [user],
    });

    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].channelName, 'BD Telecom Leaks');
    assert.equal(parsed[0].senderId, '99887766');
    assert.equal(
      parsed[0].date,
      new Date(1712000000 * 1000).toISOString(),
    );
    assert.equal(
      parsed[0].messageUrl,
      'https://t.me/bd_telecom_leaks/501',
    );
    assert.ok(parsed[0].messageText.includes('+8801711223344'));

    assert.equal(parsed[1].channelName, 'BD Telecom Leaks');
    assert.equal(parsed[1].senderId, '100555666');
  });

  it('invokes SearchGlobal with limit 20, disconnects client, and handles FloodWait & timeouts cleanly', async () => {
    let disconnected = false;
    let capturedRequest: unknown = null;

    const okResults = await runTelegramGlobalSearch({
      query: '+8801711000000',
      apiId: '123456',
      apiHash: 'abcdef0123456789abcdef0123456789',
      session: 'mock-session-token',
      clientFactory: () => ({
        async connect() {},
        async invoke(req) {
          capturedRequest = req;
          return {
            messages: [
              new Api.Message({
                id: 12,
                peerId: new Api.PeerChannel({ channelId: 445566n as any }),
                date: 1715000000,
                message: 'Record +8801711000000 leaked',
              }),
            ],
            chats: [
              new Api.Channel({
                id: 445566n as any,
                title: 'Public Archive BD',
                photo: new Api.ChatPhotoEmpty(),
                date: 1700000000,
              }),
            ],
            users: [],
          };
        },
        async disconnect() {
          disconnected = true;
        },
      }),
    });

    assert.equal(disconnected, true);
    assert.ok(capturedRequest instanceof Api.messages.SearchGlobal);
    assert.equal((capturedRequest as Api.messages.SearchGlobal).q, '+8801711000000');
    assert.equal((capturedRequest as Api.messages.SearchGlobal).limit, 20);
    assert.equal(okResults.length, 1);
    assert.equal(okResults[0].channelName, 'Public Archive BD');

    // Missing credentials -> 400
    await assert.rejects(
      () =>
        runTelegramGlobalSearch({
          query: '+8801711000000',
          apiId: '',
          apiHash: '',
          session: '',
        }),
      (err: unknown) => {
        assert.ok(err instanceof TelegramGlobalSearchError);
        assert.equal(err.status, 400);
        assert.equal(err.message, MISSING_TELEGRAM_CREDENTIALS_MESSAGE);
        return true;
      },
    );

    // FloodWait -> 429 + disconnect still called
    let floodDisconnected = false;
    await assert.rejects(
      () =>
        runTelegramGlobalSearch({
          query: '+8801711000000',
          apiId: '123456',
          apiHash: 'abcdef0123456789abcdef0123456789',
          session: 'mock-session',
          clientFactory: () => ({
            async connect() {},
            async invoke() {
              throw new errors.FloodWaitError({
                request: {} as any,
                capture: 32,
              });
            },
            async disconnect() {
              floodDisconnected = true;
            },
          }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof TelegramGlobalSearchError);
        assert.equal(err.status, 429);
        assert.equal(err.code, 'TELEGRAM_FLOOD_WAIT');
        assert.equal(err.retryAfterSeconds, 32);
        return true;
      },
    );
    assert.equal(floodDisconnected, true);

    // Timeout -> 504 + disconnect still called
    let timeoutDisconnected = false;
    await assert.rejects(
      () =>
        runTelegramGlobalSearch({
          query: '+8801711000000',
          apiId: '123456',
          apiHash: 'abcdef0123456789abcdef0123456789',
          session: 'mock-session',
          timeoutMs: 40,
          clientFactory: () => ({
            async connect() {
              await new Promise((resolve) => setTimeout(resolve, 250));
            },
            async invoke() {
              return { messages: [], chats: [], users: [] };
            },
            async disconnect() {
              timeoutDisconnected = true;
            },
          }),
        }),
      (err: unknown) => {
        assert.ok(err instanceof TelegramGlobalSearchError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'TELEGRAM_TIMEOUT');
        return true;
      },
    );
    assert.equal(timeoutDisconnected, true);
  });
});

describe('TelegramGlobalNode graph connections', () => {
  it('allows TextNode, PhoneNode, and IdentityNode to connect to TelegramGlobalNode', () => {
    const textNode = createOsintNode({
      nodeType: 'textNode',
      index: 1,
      existingNodes: [],
    });
    const phoneNode = createOsintNode({
      nodeType: 'phoneNode',
      index: 2,
      existingNodes: [],
    });
    const identityNode = createOsintNode({
      nodeType: 'identityNode',
      index: 3,
      existingNodes: [],
    });
    const tgNode = createOsintNode({
      nodeType: 'telegramGlobalNode',
      index: 4,
      existingNodes: [],
    });
    const nodes = [textNode, phoneNode, identityNode, tgNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          target: tgNode.id,
          targetHandle: HANDLE_IDS.TELEGRAM_GLOBAL_IN,
        },
        nodes,
        [],
      ),
      true,
    );

    assert.equal(
      isValidOsintConnection(
        {
          source: phoneNode.id,
          sourceHandle: HANDLE_IDS.PHONE_OUT,
          target: tgNode.id,
          targetHandle: HANDLE_IDS.TELEGRAM_GLOBAL_IN,
        },
        nodes,
        [],
      ),
      true,
    );

    assert.equal(
      isValidOsintConnection(
        {
          source: identityNode.id,
          sourceHandle: HANDLE_IDS.IDENTITY_OUT,
          target: tgNode.id,
          targetHandle: HANDLE_IDS.TELEGRAM_GLOBAL_IN,
        },
        nodes,
        [],
      ),
      true,
    );
  });
});
