import { readGlobalSettings } from './globalSettings';

export const MAX_TELEGRAM_GLOBAL_RESULTS = 20;
export const MISSING_TELEGRAM_CREDENTIALS_MESSAGE =
  'Telegram API credentials missing.';

export interface TelegramGlobalResultItem {
  channelName: string;
  messageText: string;
  date: string;
  senderId: string | null;
  channelUsername?: string | null;
  messageId?: number | null;
  messageUrl?: string | null;
}

export interface TelegramCredentials {
  apiId: string;
  apiHash: string;
  session: string;
}

export class TelegramGlobalSearchError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;

  constructor(
    message: string,
    status = 500,
    code = 'TELEGRAM_SEARCH_FAILED',
    retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = 'TelegramGlobalSearchError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export type SanitizedTelegramQueryResult =
  | { valid: true; query: string }
  | { valid: false; error: string };

/**
 * Validates and normalizes a Telegram global search query (phone number, NID, email, or keyword).
 */
export function sanitizeTelegramGlobalQuery(
  raw: unknown,
): SanitizedTelegramQueryResult {
  if (typeof raw !== 'string') {
    return {
      valid: false,
      error:
        'Enter a phone number, NID, email, or keyword to search Telegram channels.',
    };
  }

  const cleaned = raw.replace(/[\u0000-\u001F\u007F]+/g, ' ').replace(/\s+/g, ' ').trim();
  if (!cleaned) {
    return {
      valid: false,
      error:
        'Enter a phone number, NID, email, or keyword to search Telegram channels.',
    };
  }

  if (cleaned.length < 2) {
    return {
      valid: false,
      error: 'Telegram search query must be at least 2 characters long.',
    };
  }

  if (cleaned.length > 200) {
    return {
      valid: false,
      error: 'Telegram search query must be 200 characters or fewer.',
    };
  }

  return { valid: true, query: cleaned };
}

/**
 * Reads Telegram MTProto credentials (API ID, API Hash, StringSession) from browser localStorage
 * via GlobalSettings (with fallback checks for direct localStorage keys).
 */
export function readTelegramCredentialsFromStorage(): TelegramCredentials {
  const settings = readGlobalSettings();
  let apiId = settings.telegramApiId.trim();
  let apiHash = settings.telegramApiHash.trim();
  let session = settings.telegramSession.trim();

  try {
    if (typeof globalThis !== 'undefined' && globalThis.localStorage) {
      const s = globalThis.localStorage;
      if (!apiId) {
        apiId = (
          s.getItem('traceboard_telegram_api_id') ??
          s.getItem('telegram_api_id') ??
          s.getItem('telegramApiId') ??
          ''
        ).trim();
      }
      if (!apiHash) {
        apiHash = (
          s.getItem('traceboard_telegram_api_hash') ??
          s.getItem('telegram_api_hash') ??
          s.getItem('telegramApiHash') ??
          ''
        ).trim();
      }
      if (!session) {
        session = (
          s.getItem('traceboard_telegram_session') ??
          s.getItem('telegram_session') ??
          s.getItem('telegramSession') ??
          ''
        ).trim();
      }
    }
  } catch {
    // Ignore storage access errors in non-browser runtimes
  }

  return { apiId, apiHash, session };
}

export const TELEGRAM_LEAK_ANALYSIS_PROMPT =
  "Based on these Telegram search results, what kind of data is leaking? Look for patterns like database dumps, combolists, or doxxing threads. Does the target's query appear in a dangerous context (e.g., alongside passwords, NIDs, or addresses)? Assess the severity of the exposure.";

/**
 * Builds the LLM prompt for Telegram Global Leak Context synthesis.
 */
export function buildTelegramLeakAnalysisPrompt(params: {
  query: string;
  results: TelegramGlobalResultItem[];
}): string {
  const { query, results } = params;
  const formattedItems = results
    .slice(0, MAX_TELEGRAM_GLOBAL_RESULTS)
    .map((item, idx) => {
      const snippet = item.messageText.slice(0, 600);
      const senderPart = item.senderId ? ` | Sender ID: ${item.senderId}` : '';
      return `${idx + 1}. [${item.channelName}] (${item.date}${senderPart})\n${snippet}`;
    })
    .join('\n\n');

  return [
    TELEGRAM_LEAK_ANALYSIS_PROMPT,
    '',
    `Target Search Query: ${query}`,
    `Total Public Channel Matches: ${results.length}`,
    '',
    'Telegram Global Search Snippets:',
    formattedItems || '(No message snippets available)',
  ].join('\n');
}

/**
 * Calls the backend `POST /api/osint/telegram-global` endpoint, passing Telegram MTProto
 * credentials from localStorage in custom request headers.
 */
export async function runBackendTelegramGlobalSearch(params: {
  query: string;
  credentials?: Partial<TelegramCredentials>;
  fetchImpl?: typeof fetch;
}): Promise<TelegramGlobalResultItem[]> {
  const sanitized = sanitizeTelegramGlobalQuery(params.query);
  if (!sanitized.valid) {
    throw new TelegramGlobalSearchError(sanitized.error, 400, 'INVALID_QUERY');
  }

  const stored = readTelegramCredentialsFromStorage();
  const apiId = (params.credentials?.apiId ?? stored.apiId).trim();
  const apiHash = (params.credentials?.apiHash ?? stored.apiHash).trim();
  const session = (params.credentials?.session ?? stored.session).trim();

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };
  if (apiId) headers['x-telegram-api-id'] = apiId;
  if (apiHash) headers['x-telegram-api-hash'] = apiHash;
  if (session) headers['x-telegram-session'] = session;

  const fetchFn = params.fetchImpl ?? fetch;
  const response = await fetchFn('/api/osint/telegram-global', {
    method: 'POST',
    headers,
    body: JSON.stringify({ query: sanitized.query }),
  });

  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const errRecord =
      payload && typeof payload === 'object'
        ? (payload as { error?: unknown; code?: unknown; retryAfterSeconds?: unknown })
        : null;
    const message =
      errRecord && typeof errRecord.error === 'string' && errRecord.error.trim()
        ? errRecord.error.trim()
        : `Telegram global search failed (${response.status}).`;
    const code =
      errRecord && typeof errRecord.code === 'string'
        ? errRecord.code
        : 'TELEGRAM_SEARCH_FAILED';
    const retryAfter =
      errRecord && typeof errRecord.retryAfterSeconds === 'number'
        ? errRecord.retryAfterSeconds
        : undefined;
    throw new TelegramGlobalSearchError(message, response.status, code, retryAfter);
  }

  if (!Array.isArray(payload)) {
    return [];
  }

  return payload
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => ({
      channelName:
        typeof item.channelName === 'string' && item.channelName.trim()
          ? item.channelName.trim()
          : 'Unknown Channel',
      messageText:
        typeof item.messageText === 'string' ? item.messageText : '',
      date:
        typeof item.date === 'string' && item.date.trim()
          ? item.date.trim()
          : '',
      senderId:
        typeof item.senderId === 'string' && item.senderId.trim()
          ? item.senderId.trim()
          : item.senderId != null
            ? String(item.senderId)
            : null,
      channelUsername:
        typeof item.channelUsername === 'string' && item.channelUsername.trim()
          ? item.channelUsername.trim()
          : null,
      messageId:
        typeof item.messageId === 'number' && Number.isFinite(item.messageId)
          ? item.messageId
          : null,
      messageUrl:
        typeof item.messageUrl === 'string' && item.messageUrl.trim()
          ? item.messageUrl.trim()
          : null,
    }));
}
