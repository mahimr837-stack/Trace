import { Api, errors, sessions, TelegramClient } from 'telegram';
import { LogLevel } from 'telegram/extensions/Logger';
import {
  MAX_TELEGRAM_GLOBAL_RESULTS,
  MISSING_TELEGRAM_CREDENTIALS_MESSAGE,
  sanitizeTelegramGlobalQuery,
  TelegramGlobalSearchError,
  type TelegramGlobalResultItem,
} from './telegramGlobalIntel';

export interface TelegramMtprotoClientLike {
  connect(): Promise<void>;
  invoke(request: unknown): Promise<unknown>;
  disconnect(): Promise<unknown>;
  destroy?(): Promise<unknown>;
}

export type TelegramClientFactory = (params: {
  apiId: number;
  apiHash: string;
  session: string;
  timeoutMs: number;
}) => TelegramMtprotoClientLike;

interface ResolvedChatMeta {
  name: string;
  username: string | null;
}

function toIdString(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed || null;
  }
  if (typeof value === 'number' || typeof value === 'bigint') {
    return String(value);
  }
  if (typeof value === 'object' && typeof (value as { toString?: unknown }).toString === 'function') {
    const str = String(value).trim();
    return str && str !== '[object Object]' ? str : null;
  }
  return null;
}

function extractPeerInfo(peer: unknown): {
  kind: 'channel' | 'chat' | 'user' | null;
  id: string | null;
} {
  if (!peer || typeof peer !== 'object') {
    return { kind: null, id: null };
  }
  const rec = peer as Record<string, unknown>;
  if ('channelId' in rec && rec.channelId !== undefined) {
    return { kind: 'channel', id: toIdString(rec.channelId) };
  }
  if ('chatId' in rec && rec.chatId !== undefined) {
    return { kind: 'chat', id: toIdString(rec.chatId) };
  }
  if ('userId' in rec && rec.userId !== undefined) {
    return { kind: 'user', id: toIdString(rec.userId) };
  }
  return { kind: null, id: null };
}

function normalizeMessageDate(rawDate: unknown): string {
  if (rawDate instanceof Date && !Number.isNaN(rawDate.getTime())) {
    return rawDate.toISOString();
  }
  if (typeof rawDate === 'number' && Number.isFinite(rawDate) && rawDate > 0) {
    // GramJS message dates are Unix epoch seconds; support ms timestamps if > 1e12
    const ms = rawDate > 1_000_000_000_000 ? rawDate : rawDate * 1000;
    return new Date(ms).toISOString();
  }
  if (typeof rawDate === 'string' && rawDate.trim()) {
    const numeric = Number(rawDate);
    if (Number.isFinite(numeric) && numeric > 0) {
      const ms = numeric > 1_000_000_000_000 ? numeric : numeric * 1000;
      return new Date(ms).toISOString();
    }
    const parsed = new Date(rawDate);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toISOString();
    }
    return rawDate.trim();
  }
  return '';
}

/**
 * Parses a GramJS `messages.SearchGlobal` response (`messages.Messages` / `MessagesSlice` / `ChannelMessages`)
 * into normalized `{ channelName, messageText, date, senderId }` records.
 */
export function parseTelegramSearchGlobalResponse(
  rawResponse: unknown,
  limit = MAX_TELEGRAM_GLOBAL_RESULTS,
): TelegramGlobalResultItem[] {
  if (!rawResponse || typeof rawResponse !== 'object') {
    return [];
  }

  const record = rawResponse as {
    messages?: unknown;
    chats?: unknown;
    users?: unknown;
  };

  const rawMessages = Array.isArray(record.messages) ? record.messages : [];
  const rawChats = Array.isArray(record.chats) ? record.chats : [];
  const rawUsers = Array.isArray(record.users) ? record.users : [];

  const chatsById = new Map<string, ResolvedChatMeta>();
  for (const chat of rawChats) {
    if (!chat || typeof chat !== 'object') continue;
    const chatRec = chat as Record<string, unknown>;
    const id = toIdString(chatRec.id);
    if (!id) continue;
    const title =
      typeof chatRec.title === 'string' && chatRec.title.trim()
        ? chatRec.title.trim()
        : null;
    const username =
      typeof chatRec.username === 'string' && chatRec.username.trim()
        ? chatRec.username.trim().replace(/^@+/, '')
        : null;
    const name = title || (username ? `@${username}` : `Channel ${id}`);
    chatsById.set(id, { name, username });
  }

  const usersById = new Map<string, ResolvedChatMeta>();
  for (const user of rawUsers) {
    if (!user || typeof user !== 'object') continue;
    const userRec = user as Record<string, unknown>;
    const id = toIdString(userRec.id);
    if (!id) continue;
    const first =
      typeof userRec.firstName === 'string' ? userRec.firstName.trim() : '';
    const last =
      typeof userRec.lastName === 'string' ? userRec.lastName.trim() : '';
    const fullName = [first, last].filter(Boolean).join(' ');
    const username =
      typeof userRec.username === 'string' && userRec.username.trim()
        ? userRec.username.trim().replace(/^@+/, '')
        : null;
    const name = fullName || (username ? `@${username}` : `User ${id}`);
    usersById.set(id, { name, username });
  }

  const results: TelegramGlobalResultItem[] = [];
  const maxItems = Math.max(1, Math.min(limit, 50));

  for (const rawMsg of rawMessages) {
    if (results.length >= maxItems) break;
    if (!rawMsg || typeof rawMsg !== 'object') continue;

    const msg = rawMsg as Record<string, unknown>;
    const rawText =
      typeof msg.message === 'string'
        ? msg.message
        : typeof msg.text === 'string'
          ? msg.text
          : '';
    const messageText = rawText.replace(/\u0000/g, '').trim();
    if (!messageText) continue;

    const peer = extractPeerInfo(msg.peerId);
    let channelName = 'Unknown Channel';
    let channelUsername: string | null = null;

    if (peer.kind === 'channel' || peer.kind === 'chat') {
      const meta = peer.id ? chatsById.get(peer.id) : undefined;
      if (meta) {
        channelName = meta.name;
        channelUsername = meta.username;
      } else if (peer.id) {
        channelName = `${peer.kind === 'channel' ? 'Channel' : 'Group'} ${peer.id}`;
      }
    } else if (peer.kind === 'user') {
      const meta = peer.id ? usersById.get(peer.id) : undefined;
      if (meta) {
        channelName = meta.name;
        channelUsername = meta.username;
      } else if (peer.id) {
        channelName = `User ${peer.id}`;
      }
    } else if (typeof msg.channelName === 'string' && msg.channelName.trim()) {
      channelName = msg.channelName.trim();
    }

    const fromPeer = extractPeerInfo(msg.fromId);
    const senderId =
      fromPeer.id ??
      toIdString(msg.senderId) ??
      peer.id ??
      null;

    const date = normalizeMessageDate(msg.date);
    const messageId =
      typeof msg.id === 'number' && Number.isFinite(msg.id) && msg.id > 0
        ? msg.id
        : null;
    const messageUrl =
      channelUsername && messageId
        ? `https://t.me/${channelUsername}/${messageId}`
        : null;

    results.push({
      channelName,
      messageText: messageText.slice(0, 2000),
      date,
      senderId,
      channelUsername,
      messageId,
      messageUrl,
    });
  }

  return results;
}

function createDefaultGramJsClient(params: {
  apiId: number;
  apiHash: string;
  session: string;
  timeoutMs: number;
}): TelegramMtprotoClientLike {
  let stringSession: InstanceType<typeof sessions.StringSession>;
  try {
    stringSession = new sessions.StringSession(params.session);
  } catch {
    throw new TelegramGlobalSearchError(
      'Invalid Telegram StringSession format. Provide a valid GramJS StringSession.',
      400,
      'INVALID_TELEGRAM_SESSION',
    );
  }

  const client = new TelegramClient(
    stringSession,
    params.apiId,
    params.apiHash,
    {
      connectionRetries: 1,
      retryDelay: 500,
      autoReconnect: false,
      timeout: Math.max(5, Math.ceil(params.timeoutMs / 1000)),
      useWSS: false,
    },
  );
  client.setLogLevel(LogLevel.NONE);
  return client;
}

function mapTelegramError(error: unknown, timeoutMs: number): TelegramGlobalSearchError {
  if (error instanceof TelegramGlobalSearchError) {
    return error;
  }

  // Detect GramJS FloodWaitError
  const errObj = error && typeof error === 'object' ? (error as Record<string, unknown>) : null;
  const rawMessage =
    error instanceof Error
      ? error.message
      : typeof errObj?.errorMessage === 'string'
        ? errObj.errorMessage
        : 'Telegram global search failed.';

  if (
    error instanceof errors.FloodWaitError ||
    errObj?.name === 'FloodWaitError' ||
    typeof errObj?.seconds === 'number' ||
    /FLOOD_WAIT/i.test(rawMessage) ||
    /wait of \d+ seconds is required/i.test(rawMessage)
  ) {
    let waitSeconds =
      typeof errObj?.seconds === 'number' && Number.isFinite(errObj.seconds)
        ? Math.max(1, Math.ceil(errObj.seconds))
        : undefined;
    if (!waitSeconds) {
      const match =
        /FLOOD_WAIT_(\d+)/i.exec(rawMessage) ??
        /wait of (\d+) seconds/i.exec(rawMessage);
      if (match) {
        waitSeconds = Number(match[1]);
      }
    }
    const waitLabel = waitSeconds ? `${waitSeconds} seconds` : 'a short period';
    return new TelegramGlobalSearchError(
      `Telegram rate limit (FloodWait): please wait ${waitLabel} before searching again.`,
      429,
      'TELEGRAM_FLOOD_WAIT',
      waitSeconds,
    );
  }

  if (
    /timed?\s*out|timeout|ETIMEDOUT|AbortError/i.test(rawMessage) ||
    errObj?.code === 'ETIMEDOUT'
  ) {
    return new TelegramGlobalSearchError(
      `Telegram MTProto search timed out after ${Math.round(timeoutMs / 1000)}s.`,
      504,
      'TELEGRAM_TIMEOUT',
    );
  }

  if (
    /AUTH_KEY_UNREGISTERED|SESSION_REVOKED|SESSION_EXPIRED|USER_DEACTIVATED|AUTH_KEY_DUPLICATED/i.test(
      rawMessage,
    )
  ) {
    return new TelegramGlobalSearchError(
      'Telegram StringSession is unauthorized, expired, or revoked. Generate a fresh GramJS StringSession.',
      401,
      'TELEGRAM_AUTH_FAILED',
    );
  }

  if (/API_ID_INVALID|API_ID_PUBLISHED_FLOOD/i.test(rawMessage)) {
    return new TelegramGlobalSearchError(
      'Invalid Telegram API ID or API Hash.',
      401,
      'INVALID_TELEGRAM_CREDENTIALS',
    );
  }

  return new TelegramGlobalSearchError(
    `Telegram global search failed: ${rawMessage}`,
    502,
    'TELEGRAM_SEARCH_FAILED',
  );
}

async function safeDisconnectClient(client: TelegramMtprotoClientLike | null): Promise<void> {
  if (!client) return;
  const guardTimeout = new Promise<void>((resolve) => {
    const t = setTimeout(resolve, 1500);
    t.unref?.();
  });

  try {
    await Promise.race([Promise.resolve(client.disconnect()), guardTimeout]);
  } catch {
    // Ignore disconnect cleanup errors
  }

  if (typeof client.destroy === 'function') {
    try {
      await Promise.race([Promise.resolve(client.destroy()), guardTimeout]);
    } catch {
      // Ignore destroy cleanup errors
    }
  }
}

/**
 * Connects via GramJS MTProto using the provided user StringSession, executes
 * `messages.SearchGlobal` (limit 20), parses channel messages, and disconnects cleanly.
 */
export async function runTelegramGlobalSearch(params: {
  query: string;
  apiId: string | number;
  apiHash: string;
  session: string;
  limit?: number;
  timeoutMs?: number;
  clientFactory?: TelegramClientFactory;
}): Promise<TelegramGlobalResultItem[]> {
  const sanitized = sanitizeTelegramGlobalQuery(params.query);
  if (!sanitized.valid) {
    throw new TelegramGlobalSearchError(sanitized.error, 400, 'INVALID_QUERY');
  }

  const rawApiId = String(params.apiId ?? '').trim();
  const apiHash = String(params.apiHash ?? '').trim();
  const session = String(params.session ?? '').trim();

  if (!rawApiId || !apiHash || !session) {
    throw new TelegramGlobalSearchError(
      MISSING_TELEGRAM_CREDENTIALS_MESSAGE,
      400,
      'MISSING_TELEGRAM_CREDENTIALS',
    );
  }

  if (!/^\d+$/.test(rawApiId) || Number(rawApiId) <= 0) {
    throw new TelegramGlobalSearchError(
      'Telegram API ID must be a positive numeric integer.',
      400,
      'INVALID_TELEGRAM_CREDENTIALS',
    );
  }

  const numericApiId = Number(rawApiId);
  const limit = Math.max(
    1,
    Math.min(params.limit ?? MAX_TELEGRAM_GLOBAL_RESULTS, 50),
  );
  const timeoutMs = params.timeoutMs ?? 15_000;
  const factory = params.clientFactory ?? createDefaultGramJsClient;

  let client: TelegramMtprotoClientLike | null = null;
  let timeoutHandle: ReturnType<typeof setTimeout> | null = null;

  try {
    client = factory({
      apiId: numericApiId,
      apiHash,
      session,
      timeoutMs,
    });

    const activeClient = client;
    const searchTask = (async () => {
      await activeClient.connect();
      const searchReq = new Api.messages.SearchGlobal({
        q: sanitized.query,
        filter: new Api.InputMessagesFilterEmpty(),
        minDate: 0,
        maxDate: 0,
        offsetRate: 0,
        offsetPeer: new Api.InputPeerEmpty(),
        offsetId: 0,
        limit,
      });
      return activeClient.invoke(searchReq);
    })();

    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutHandle = setTimeout(() => {
        reject(
          new TelegramGlobalSearchError(
            `Telegram MTProto search timed out after ${Math.round(timeoutMs / 1000)}s.`,
            504,
            'TELEGRAM_TIMEOUT',
          ),
        );
      }, timeoutMs);
      timeoutHandle.unref?.();
    });

    const rawResponse = await Promise.race([searchTask, timeoutPromise]);
    return parseTelegramSearchGlobalResponse(rawResponse, limit);
  } catch (error) {
    throw mapTelegramError(error, timeoutMs);
  } finally {
    if (timeoutHandle) {
      clearTimeout(timeoutHandle);
    }
    await safeDisconnectClient(client);
  }
}
