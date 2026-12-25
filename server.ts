import 'dotenv/config';
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express, { type Request, type Response } from 'express';
import { WebSocket, WebSocketServer } from 'ws';
import { GoogleGenAI, type GenerateContentResponse } from '@google/genai';
import {
  buildAnthropicRequest,
  buildOpenAiCompatibleRequest,
  DEFAULT_LOCAL_LLM_BASE_URL,
  extractAnthropicResponseText,
  extractOpenAiResponseText,
  getProviderMeta,
  INVALID_GEMINI_MODEL_ERROR,
  isValidGeminiModelName,
  LLM_PROVIDERS,
  LOCAL_AI_CONNECTION_ERROR_CODE,
  LOCAL_AI_CONNECTION_ERROR_MESSAGE,
  MODAL_REQUEST_TIMEOUT_MS,
  normalizeProviderModel,
  parseAvailableModelsResponse,
  readApiErrorMessage,
  resolveLocalChatCompletionsUrl,
  resolveLocalTagsUrl,
  resolveModelsEndpointUrl,
  type LlmProviderId,
} from './src/utils/llmProviders';
import type { CustomProviderType } from './src/utils/globalSettings';
import {
  GEOSPY_PREDICT_ENDPOINT,
  parseGeoSpyResponse,
} from './src/utils/geoSpy';
import { checkUsername, OSINT_PLATFORMS } from './src/utils/nativeOsint';
import {
  buildShodanUpstreamUrl,
  normalizeShodanResponse,
} from './src/utils/shodanOsint';
import {
  ArchiveReconError,
  buildWaybackCdxUrl,
  parseWaybackCdxResponse,
  runWaybackArchiveRecon,
  sanitizeArchiveTarget,
} from './src/utils/archiveOsint';
import {
  buildOpenAiDalleRequest,
  DALLE_MODEL_ID,
  extractOpenAiDalleImageUrl,
  IMAGEN_MODEL_ID,
} from './src/utils/suspectComposite';
import { extractImageMetadataFromBuffer } from './src/utils/imageMeta';
import { extractDeepImageMetadata } from './src/utils/imageMetaDeep';
import {
  buildReverseImageDeepLink,
  isPublicHttpImageUrl,
  normalizeReverseImageEngineId,
  parseScrapedReverseSearchHtml,
  type ReverseImageEngineId,
  type ReverseImageSearchResult,
} from './src/utils/reverseSearch';
import {
  sanitizeIdentityQuery,
  type IdentityQueryType,
} from './src/utils/identitySearch';
import {
  runIdentityCorrelationPipeline,
  runSherlockScan,
  SHERLOCK_SOURCE_LABEL,
} from './src/utils/sherlockEngine';
import {
  runDomainRecon,
  sanitizeDomainInput,
} from './src/utils/domainRecon';
import {
  BreachLookupError,
  checkEmailBreaches,
  sanitizeBreachQuery,
  USERNAME_BREACH_UNSUPPORTED_MESSAGE,
  type BreachQueryType,
} from './src/utils/breachIntel';
import {
  CryptoReconError,
  runCryptoRecon,
  validateCryptoAddress,
  type CryptoNetwork,
} from './src/utils/cryptoRecon';
import {
  runWebRecon,
  sanitizeWebReconUrl,
  WebReconError,
} from './src/utils/webRecon';
import {
  IpIntelError,
  runIpIntel,
  validatePublicIp,
} from './src/utils/ipIntel';
import {
  parseAndAnalyzePhoneNumber,
  PhoneIntelError,
} from './src/utils/phoneIntelParser';
import {
  CodeReconError,
  runGitHubCodeRecon,
  sanitizeCodeReconQuery,
} from './src/utils/codeRecon';
import {
  GeoLocateError,
  runReverseGeocode,
  validateCoordinates,
} from './src/utils/geoLocate';
import { TextExtractError } from './src/utils/textExtract';
import { extractEntitiesFromText } from './src/utils/textExtractParser';
import {
  RedditIntelError,
  runRedditIntel,
  sanitizeRedditUsername,
} from './src/utils/redditIntel';
import {
  BlueskyIntelError,
  runBlueskyIntel,
  sanitizeBlueskyHandle,
} from './src/utils/blueskyIntel';
import { EmailIntelError } from './src/utils/emailIntel';
import { runEmailIntel } from './src/utils/emailIntelDns';
import {
  MAX_WEB_SEARCH_RESULTS,
  runDuckDuckGoSearch,
  sanitizeWebSearchQuery,
  WebSearchError,
} from './src/utils/webSearch';
import {
  runRdapDomainLookup,
  sanitizeWhoisDomain,
  WhoisLookupError,
} from './src/utils/whoisIntel';
import {
  runOtxThreatIntel,
  sanitizeThreatIndicator,
  ThreatIntelError,
} from './src/utils/threatIntel';
import {
  DocMetaError,
  MAX_DOC_META_BYTES,
  sanitizeDocMetaUrl,
} from './src/utils/docMeta';
import {
  downloadAndExtractDocMeta,
  extractPdfMetadataFromBuffer,
} from './src/utils/docMetaParser';
import {
  sanitizeTraceUrl,
  traceUrlRedirects,
  URL_TRACE_MAX_HOPS,
  UrlTraceError,
} from './src/utils/urlTrace';
import {
  MAX_PASTE_RAW_CHARS,
  MAX_TOP_PASTES,
  PasteIntelError,
  runPsbdmpPasteSearch,
  sanitizePasteQuery,
} from './src/utils/pasteIntel';
import {
  API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL_ERROR,
  canFallbackToServerEnvKey,
  createIpRateLimitMiddleware,
  createNonLoopbackPinMiddleware,
  DEFAULT_JSON_BODY_LIMIT,
  DEFAULT_RATE_LIMIT_MAX,
  DEFAULT_RATE_LIMIT_WINDOW_MS,
  getLocalLanAddresses,
  isAllowedWsOrigin,
  isKnownDefaultProviderBaseUrl,
  isLoopbackAddress,
  isValidPinMatch,
  LARGE_BODY_ROUTES,
  LARGE_JSON_BODY_LIMIT,
  PinAttemptTracker,
  requiresCallerKeyForCustomBaseUrl,
  securityHeadersMiddleware,
} from './src/utils/serverSecurity';
import { safeFetch, SafeFetchError } from './src/utils/safeFetch';
import {
  FaviconHashError,
  sanitizeFaviconDomain,
} from './src/utils/faviconHash';
import { fetchAndHashFavicon } from './src/utils/faviconHashServer';
import {
  runSubdomainTakeoverCheck,
  sanitizeSubdomainInput,
  TakeoverCheckError,
} from './src/utils/takeoverCheck';
import {
  CveSearchError,
  MAX_CVE_RESULTS,
  runNvdCveSearch,
  sanitizeCveQuery,
} from './src/utils/cveSearch';
import {
  runS3BucketScan,
  S3_REQUEST_TIMEOUT_MS,
  S3ScanError,
  sanitizeS3Target,
} from './src/utils/s3Scan';
import {
  MAX_TWITTER_TWEETS,
  runTwitterSyndicationIntel,
  sanitizeTwitterUsername,
  TwitterIntelError,
} from './src/utils/twitterIntel';
import {
  runUrlhausIntel,
  sanitizeUrlhausQuery,
  UrlhausIntelError,
} from './src/utils/urlhausIntel';
import {
  runVtReputationLookup,
  sanitizeVtTarget,
  VtReputationError,
} from './src/utils/vtReputation';
import {
  BikroySearchError,
  MAX_BIKROY_RESULTS,
  sanitizeBikroyQuery,
} from './src/utils/bikroyIntel';
import { runBikroySearch } from './src/utils/bikroyScraper';
import {
  BdjobsSearchError,
  MAX_BDJOBS_RESULTS,
  sanitizeBdjobsQuery,
} from './src/utils/bdjobsIntel';
import { runBdjobsSearch } from './src/utils/bdjobsScraper';
import {
  MAX_TELEGRAM_GLOBAL_RESULTS,
  MISSING_TELEGRAM_CREDENTIALS_MESSAGE,
  sanitizeTelegramGlobalQuery,
  TelegramGlobalSearchError,
} from './src/utils/telegramGlobalIntel';
import { runTelegramGlobalSearch } from './src/utils/telegramGlobalClient';
import {
  executeOverpassSearch,
  MAX_OVERPASS_RESULTS,
  OverpassGeoError,
  parseBoundingBoxInput,
  parseOverpassFeaturesInput,
} from './src/utils/overpassGeo';

// Prefer IPv4 DNS resolution so outbound fetch calls (Gemini, Wayback, OSINT) never stall on broken IPv6 routes.
try {
  dns.setDefaultResultOrder('ipv4first');
} catch {
  // Ignore on runtimes that do not support setDefaultResultOrder
}

const AI_REQUEST_TIMEOUT_MS = 60_000;
const GEMINI_REST_BASE =
  'https://generativelanguage.googleapis.com/v1beta/models';
const DEFAULT_GEMINI_MODEL = 'gemini-1.5-flash';
const GEMINI_FALLBACK_MODELS = [
  'gemini-1.5-flash',
  'gemini-2.0-flash',
  'gemini-2.5-flash',
] as const;
const IMAGEN_FALLBACK_MODELS = [
  IMAGEN_MODEL_ID,
  'imagen-3.0-generate-002',
  'imagen-4.0-generate-001',
] as const;

interface InlineImageInput {
  mimeType: string;
  data: string;
}

interface ImageGenerateBody {
  provider?: LlmProviderId;
  apiKey?: string;
  baseUrl?: string;
  providerType?: CustomProviderType;
  model?: string;
  prompt?: string;
  images?: InlineImageInput[];
}

interface LlmGenerateBody {
  provider?: LlmProviderId;
  apiKey?: string;
  baseUrl?: string;
  providerType?: CustomProviderType;
  model?: string;
  promptText?: string;
  messages?: Array<{ role: string; content: unknown }>;
  images?: InlineImageInput[];
  systemPrompt?: string;
}

interface ProviderModelsBody {
  baseUrl?: string;
  apiKey?: string;
  providerType?: CustomProviderType;
}

interface GeoSpyProxyBody {
  imageBase64?: string;
  mimeType?: string;
  fileName?: string;
}

interface ShodanProxyBody {
  query?: string;
  apiKey?: string;
}

interface ArchiveProxyBody {
  url?: string;
}

function isValidHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function isLocalLoopbackUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    return (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '[::1]' ||
      host === '0.0.0.0'
    );
  } catch {
    return false;
  }
}

const PROVIDER_ENV_KEYS: Record<LlmProviderId, string> = {
  google: 'GEMINI_API_KEY',
  anthropic: 'ANTHROPIC_API_KEY',
  openai: 'OPENAI_API_KEY',
  openrouter: 'OPENROUTER_API_KEY',
  abliteration: 'ABLITERATION_API_KEY',
  deepseek: 'DEEPSEEK_API_KEY',
  mistral: 'MISTRAL_API_KEY',
  local: 'LOCAL_LLM_BASE_URL',
  modal: 'MODAL_API_KEY',
};

class LocalAiUnavailableError extends Error {
  readonly status = 503;
  readonly code = LOCAL_AI_CONNECTION_ERROR_CODE;

  constructor(message = LOCAL_AI_CONNECTION_ERROR_MESSAGE) {
    super(message);
    this.name = 'LocalAiUnavailableError';
  }
}

const MISSING_API_KEY_MESSAGE =
  'Please set your API key in the Dashboard Settings.';
const MISSING_API_KEY_CODE = 'MISSING_API_KEY';

const PLACEHOLDER_ENV_VALUES = new Set([
  'MY_GEMINI_API_KEY',
  'YOUR_ACTUAL_KEY_HERE',
  'YOUR_GEMINI_API_KEY_HERE',
]);

class MissingApiKeyError extends Error {
  readonly status = 401;
  readonly code = MISSING_API_KEY_CODE;
  readonly providerName: string;
  readonly envVarName: string;

  constructor(providerName: string, envVarName: string) {
    super(MISSING_API_KEY_MESSAGE);
    this.name = 'MissingApiKeyError';
    this.providerName = providerName;
    this.envVarName = envVarName;
  }
}

class UpstreamTimeoutError extends Error {
  readonly status = 504;
  readonly code = 'UPSTREAM_TIMEOUT';

  constructor(label: string, timeoutMs: number, customMessage?: string) {
    super(
      customMessage ??
        `${label} request timed out after ${Math.round(timeoutMs / 1000)} seconds.`,
    );
    this.name = 'UpstreamTimeoutError';
  }
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  label: string,
  customTimeoutMessage?: string,
): Promise<globalThis.Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new UpstreamTimeoutError(label, timeoutMs, customTimeoutMessage);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function runWithAbortTimeout<T>(
  task: (signal: AbortSignal) => Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new UpstreamTimeoutError(label, timeoutMs));
    }, timeoutMs);
  });

  try {
    return await Promise.race([task(controller.signal), timeoutPromise]);
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new UpstreamTimeoutError(label, timeoutMs);
    }
    throw error;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function describeErrorCause(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = (error as { cause?: unknown }).cause;
  if (cause instanceof Error) {
    const code = (cause as NodeJS.ErrnoException).code;
    return code ? `${cause.message} (${code})` : cause.message;
  }
  return error.message;
}

function extractReadableErrorMessage(rawMessage: string): string {
  const trimmed = rawMessage.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        error?: { message?: unknown; status?: unknown } | string;
        message?: unknown;
      };
      if (
        parsed?.error &&
        typeof parsed.error === 'object' &&
        typeof parsed.error.message === 'string' &&
        parsed.error.message.trim()
      ) {
        return parsed.error.message.trim();
      }
      if (typeof parsed?.error === 'string' && parsed.error.trim()) {
        return parsed.error.trim();
      }
      if (typeof parsed?.message === 'string' && parsed.message.trim()) {
        return parsed.message.trim();
      }
    } catch {
      // Keep rawMessage when not valid JSON
    }
  }
  return trimmed;
}

function readServerEnvKey(envVarName: string): string {
  const raw = process.env[envVarName];
  if (!raw || typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || PLACEHOLDER_ENV_VALUES.has(trimmed)) return '';
  return trimmed;
}

function sanitizeClientApiKey(candidate: unknown): string {
  if (typeof candidate !== 'string') return '';
  const trimmed = candidate.trim();
  if (!trimmed || PLACEHOLDER_ENV_VALUES.has(trimmed)) return '';
  return trimmed;
}

/**
 * Extracts a client-supplied API key from the JSON body or request headers
 * (`x-api-key` or `Authorization: Bearer <key>`).
 */
function extractRequestApiKey(
  req: Request,
  bodyApiKey?: unknown,
): string | undefined {
  const fromBody = sanitizeClientApiKey(bodyApiKey);
  if (fromBody) return fromBody;

  const fromXApiKey = sanitizeClientApiKey(req.header('x-api-key'));
  if (fromXApiKey) return fromXApiKey;

  const authHeader = req.header('authorization');
  if (typeof authHeader === 'string' && authHeader.trim()) {
    const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    const fromAuth = sanitizeClientApiKey(bearerMatch ? bearerMatch[1] : authHeader);
    if (fromAuth) return fromAuth;
  }

  return undefined;
}

function resolveEffectiveApiKey(
  clientApiKey: string | undefined,
  envVarName: string,
  baseUrl?: string,
): string {
  const fromClient = sanitizeClientApiKey(clientApiKey);
  if (fromClient) {
    return fromClient;
  }
  if (!canFallbackToServerEnvKey(envVarName, baseUrl)) {
    return '';
  }
  return readServerEnvKey(envVarName);
}

function extractCustomHeaderKey(
  req: Request,
  headerNames: string | string[],
): string | undefined {
  const names = Array.isArray(headerNames) ? headerNames : [headerNames];
  for (const name of names) {
    const raw = req.headers[name.toLowerCase()];
    const candidate = Array.isArray(raw) ? raw[0] : raw;
    const cleaned = sanitizeClientApiKey(candidate);
    if (cleaned) return cleaned;
  }
  return undefined;
}

function resolveApiKeyFromHeaderOrEnv(
  req: Request,
  headerNames: string | string[],
  envVarName: string,
  bodyFallback?: unknown,
): { key: string; source: 'request' | 'env' | 'none' } {
  const fromHeader = extractCustomHeaderKey(req, headerNames);
  if (fromHeader) return { key: fromHeader, source: 'request' };

  const fromBody = sanitizeClientApiKey(bodyFallback);
  if (fromBody) return { key: fromBody, source: 'request' };

  const fromGeneric = extractRequestApiKey(req);
  if (fromGeneric) return { key: fromGeneric, source: 'request' };

  const fromEnv = readServerEnvKey(envVarName);
  if (fromEnv) return { key: fromEnv, source: 'env' };

  return { key: '', source: 'none' };
}

function getKeySourceLabel(
  requestApiKey: string | undefined,
  envVarName: string,
  baseUrl?: string,
): 'request' | 'env' | 'none' {
  if (sanitizeClientApiKey(requestApiKey)) return 'request';
  if (canFallbackToServerEnvKey(envVarName, baseUrl) && readServerEnvKey(envVarName)) {
    return 'env';
  }
  return 'none';
}

function getGeminiClient(clientApiKey?: string): GoogleGenAI {
  const apiKey = resolveEffectiveApiKey(clientApiKey, 'GEMINI_API_KEY');
  if (!apiKey) {
    throw new MissingApiKeyError('Google', 'GEMINI_API_KEY');
  }
  return new GoogleGenAI({ apiKey });
}

function sanitizeInlineImages(images?: InlineImageInput[]): InlineImageInput[] {
  if (!Array.isArray(images)) return [];
  return images.filter(
    (img): img is InlineImageInput =>
      Boolean(img) &&
      typeof img.mimeType === 'string' &&
      typeof img.data === 'string',
  );
}

function buildGeminiParts(
  promptText: string,
  images?: InlineImageInput[],
): Array<
  | { inlineData: { mimeType: string; data: string } }
  | { text: string }
> {
  const inlineParts = sanitizeInlineImages(images).map((part) => ({
    inlineData: {
      mimeType: part.mimeType,
      data: part.data,
    },
  }));

  return [...inlineParts, { text: promptText }];
}

function formatServerProviderError(
  providerName: string,
  envVarName: string,
  error: unknown,
): {
  status: number;
  message: string;
  code?: string;
} {
  if (error instanceof MissingApiKeyError) {
    return {
      status: 401,
      code: MISSING_API_KEY_CODE,
      message: MISSING_API_KEY_MESSAGE,
    };
  }

  if (error instanceof UpstreamTimeoutError) {
    return {
      status: 504,
      code: 'UPSTREAM_TIMEOUT',
      message: error.message,
    };
  }

  const rawMessage =
    error instanceof Error
      ? error.message
      : `${providerName} API request failed on the server.`;
  const readable = extractReadableErrorMessage(rawMessage);

  if (rawMessage.includes(MISSING_API_KEY_MESSAGE)) {
    return {
      status: 401,
      code: MISSING_API_KEY_CODE,
      message: MISSING_API_KEY_MESSAGE,
    };
  }

  if (
    (error instanceof Error && error.name === 'AbortError') ||
    /timed out/i.test(rawMessage)
  ) {
    return {
      status: 504,
      code: 'UPSTREAM_TIMEOUT',
      message: `${providerName} request timed out after 60 seconds.`,
    };
  }

  if (
    rawMessage.includes('API_KEY_INVALID') ||
    rawMessage.includes('API key not valid') ||
    rawMessage.includes('PERMISSION_DENIED') ||
    rawMessage.includes('is not configured on the server') ||
    rawMessage.includes('401') ||
    rawMessage.includes('invalid x-api-key') ||
    rawMessage.includes('Incorrect API key')
  ) {
    return {
      status: 401,
      code: 'INVALID_API_KEY',
      message: `${readable} Please check your ${providerName} API key in Dashboard Settings (or ${envVarName} on the server).`,
    };
  }

  if (rawMessage.includes('NOT_FOUND') || rawMessage.includes('is not found')) {
    return {
      status: 404,
      code: 'MODEL_NOT_FOUND',
      message: `${readable} Try selecting a supported model (e.g., ${DEFAULT_GEMINI_MODEL}) in Dashboard Settings.`,
    };
  }

  if (rawMessage.includes('RESOURCE_EXHAUSTED') || rawMessage.includes('429')) {
    return {
      status: 429,
      message: `${readable} Check quota or billing for ${providerName} (${envVarName}).`,
    };
  }

  if (rawMessage.includes('INVALID_ARGUMENT') || rawMessage.includes('400')) {
    return {
      status: 400,
      message: readable,
    };
  }

  if (rawMessage === 'fetch failed') {
    return {
      status: 502,
      message: `Failed to reach ${providerName} API (${describeErrorCause(error)}).`,
    };
  }

  return {
    status: 500,
    message: readable,
  };
}

function extractGeminiRestText(payload: unknown): string {
  if (!payload || typeof payload !== 'object') return '';
  const candidates = (payload as { candidates?: unknown }).candidates;
  if (!Array.isArray(candidates) || candidates.length === 0) return '';
  const first = candidates[0] as {
    content?: { parts?: unknown };
  };
  const parts = first?.content?.parts;
  if (!Array.isArray(parts)) return '';
  return parts
    .map((part) => {
      if (part && typeof part === 'object' && 'text' in part) {
        const t = (part as { text?: unknown }).text;
        return typeof t === 'string' ? t : '';
      }
      return '';
    })
    .join('')
    .trim();
}

/**
 * Direct raw fetch() POST to the Gemini REST API (bypasses @google/genai SDK).
 * Calls `https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent?key=...`
 * with a 35s AbortController timeout and automatic 404 fallback across supported Flash models.
 */
async function callGeminiRestGenerateContent(params: {
  apiKey: string;
  model: string;
  promptText: string;
  images: InlineImageInput[];
  systemPrompt?: string;
  timeoutMs?: number;
}): Promise<{ text: string; modelUsed: string }> {
  const {
    apiKey,
    model,
    promptText,
    images,
    systemPrompt,
    timeoutMs = AI_REQUEST_TIMEOUT_MS,
  } = params;

  const cleanImages = sanitizeInlineImages(images);
  const parts: Array<
    | { inline_data: { mime_type: string; data: string } }
    | { text: string }
  > = [
    ...cleanImages.map((img) => ({
      inline_data: {
        mime_type: img.mimeType,
        data: img.data,
      },
    })),
    { text: promptText },
  ];

  const candidateModels: string[] = [model];
  for (const fallback of GEMINI_FALLBACK_MODELS) {
    if (!candidateModels.includes(fallback)) {
      candidateModels.push(fallback);
    }
  }

  let lastError: Error | null = null;

  for (const targetModel of candidateModels) {
    const endpoint = `${GEMINI_REST_BASE}/${encodeURIComponent(targetModel)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const requestBody: Record<string, unknown> = {
      contents: [
        {
          role: 'user',
          parts,
        },
      ],
    };

    if (systemPrompt?.trim()) {
      requestBody.system_instruction = {
        parts: [{ text: systemPrompt.trim() }],
      };
    }

    // Disable hidden thinking tokens on 2.5-flash so OSINT queries respond in ~1-2s instead of stalling
    if (targetModel === 'gemini-2.5-flash') {
      requestBody.generationConfig = {
        thinkingConfig: { thinkingBudget: 0 },
      };
    }

    const upstreamRes = await fetchWithTimeout(
      endpoint,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(requestBody),
      },
      timeoutMs,
      `Google Gemini (${targetModel})`,
      'Network timeout to Google API',
    );

    const rawText = await upstreamRes.text().catch(() => '');
    let json: unknown = null;
    if (rawText) {
      try {
        json = JSON.parse(rawText);
      } catch {
        json = null;
      }
    }

    if (!upstreamRes.ok) {
      const errMsg =
        (json ? readApiErrorMessage(json, upstreamRes.status) : '') ||
        rawText.trim() ||
        `Google Gemini API returned HTTP ${upstreamRes.status}.`;
      const err = new Error(errMsg);

      // If this specific model ID is deprecated/not found (404) on the user's API key, try next fallback model
      if (
        upstreamRes.status === 404 ||
        errMsg.includes('NOT_FOUND') ||
        errMsg.includes('is not found')
      ) {
        console.warn(
          `[api] Gemini REST model "${targetModel}" returned 404 (${errMsg}); trying next fallback...`,
        );
        lastError = err;
        continue;
      }

      throw err;
    }

    const text =
      extractGeminiRestText(json) ||
      'Gemini returned an empty response for this inspection.';
    return { text, modelUsed: targetModel };
  }

  throw lastError ?? new Error('No supported Gemini model was found for this API key.');
}

/**
 * Direct raw fetch() POST to the Google Imagen REST API (bypasses @google/genai SDK).
 */
async function callGoogleImagenRest(params: {
  apiKey: string;
  prompt: string;
  timeoutMs?: number;
}): Promise<{ base64Bytes: string; modelUsed: string }> {
  const { apiKey, prompt, timeoutMs = AI_REQUEST_TIMEOUT_MS } = params;
  let lastError: Error | null = null;

  for (const candidateModel of IMAGEN_FALLBACK_MODELS) {
    const endpoint = `${GEMINI_REST_BASE}/${encodeURIComponent(candidateModel)}:predict?key=${encodeURIComponent(apiKey)}`;
    const upstreamRes = await fetchWithTimeout(
      endpoint,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          instances: [{ prompt }],
          parameters: {
            sampleCount: 1,
            aspectRatio: '1:1',
            outputOptions: { mimeType: 'image/jpeg' },
          },
        }),
      },
      timeoutMs,
      `Google Imagen (${candidateModel})`,
      'Network timeout to Google API',
    );

    const rawText = await upstreamRes.text().catch(() => '');
    let json: unknown = null;
    if (rawText) {
      try {
        json = JSON.parse(rawText);
      } catch {
        json = null;
      }
    }

    if (!upstreamRes.ok) {
      const errMsg =
        (json ? readApiErrorMessage(json, upstreamRes.status) : '') ||
        rawText.trim() ||
        `Google Imagen API returned HTTP ${upstreamRes.status}.`;
      const err = new Error(errMsg);
      if (
        upstreamRes.status === 404 ||
        errMsg.includes('NOT_FOUND') ||
        errMsg.includes('is not found')
      ) {
        console.warn(
          `[api] Imagen REST model "${candidateModel}" returned 404; trying next fallback...`,
        );
        lastError = err;
        continue;
      }
      throw err;
    }

    const predictions = (json as { predictions?: Array<{ bytesBase64Encoded?: unknown }> } | null)
      ?.predictions;
    const base64Bytes =
      Array.isArray(predictions) &&
      typeof predictions[0]?.bytesBase64Encoded === 'string'
        ? predictions[0].bytesBase64Encoded
        : '';

    if (base64Bytes) {
      return { base64Bytes, modelUsed: candidateModel };
    }
    lastError = new Error(`Imagen API (${candidateModel}) returned no generated image bytes.`);
  }

  throw lastError ?? new Error('Google Imagen failed to generate image bytes.');
}

async function executeProviderGeneration(params: {
  provider: LlmProviderId;
  apiKey?: string;
  baseUrl?: string;
  providerType?: CustomProviderType;
  model: string;
  promptText: string;
  messages?: Array<{ role: string; content: unknown }>;
  images: InlineImageInput[];
  systemPrompt?: string;
}): Promise<string> {
  const {
    provider,
    apiKey,
    baseUrl,
    providerType,
    model,
    promptText,
    messages,
    images,
    systemPrompt,
  } = params;

  const cleanBaseUrl = typeof baseUrl === 'string' ? baseUrl.trim().replace(/\/+$/, '') : '';

  if (provider === 'local') {
    const localBaseUrl = cleanBaseUrl || DEFAULT_LOCAL_LLM_BASE_URL;
    const targetUrl = resolveLocalChatCompletionsUrl(localBaseUrl);
    const resolvedLocalModel =
      model.trim() || getProviderMeta('local').defaultModel;
    const spec = buildOpenAiCompatibleRequest({
      provider: 'local',
      apiKey: '',
      model: resolvedLocalModel,
      promptText,
      images,
      systemPrompt,
      baseUrl: localBaseUrl,
    });
    // Explicitly strip any Authorization header for local Ollama / LM Studio servers
    const localHeaders: Record<string, string> = { ...spec.headers };
    delete localHeaders.Authorization;
    delete localHeaders.authorization;

    const requestBody =
      Array.isArray(messages) && messages.length > 0 && !promptText
        ? {
            model: resolvedLocalModel,
            messages,
          }
        : spec.body;

    let upstreamRes: globalThis.Response;
    try {
      upstreamRes = await fetchWithTimeout(
        targetUrl,
        {
          method: 'POST',
          headers: localHeaders,
          body: JSON.stringify(requestBody),
        },
        AI_REQUEST_TIMEOUT_MS,
        'Local AI',
      );
    } catch (error) {
      if (
        error instanceof UpstreamTimeoutError ||
        (error instanceof Error &&
          /fetch failed|econnrefused|enotfound|econnreset|etimedout|network/i.test(
            `${error.message} ${describeErrorCause(error)}`,
          ))
      ) {
        throw new LocalAiUnavailableError(LOCAL_AI_CONNECTION_ERROR_MESSAGE);
      }
      throw new LocalAiUnavailableError(LOCAL_AI_CONNECTION_ERROR_MESSAGE);
    }

    const json = (await upstreamRes.json().catch(() => null)) as unknown;
    if (!upstreamRes.ok) {
      throw new Error(readApiErrorMessage(json, upstreamRes.status));
    }
    return (
      extractOpenAiResponseText(json) ||
      'Local AI returned an empty response for this inspection.'
    );
  }

  if (provider === 'modal') {
    if (!cleanBaseUrl) {
      throw new Error(
        'Modal Base URL is required (e.g., https://<your-username>--vllm-server.modal.run/v1).',
      );
    }
    const targetUrl = resolveLocalChatCompletionsUrl(cleanBaseUrl);
    const resolvedModalModel =
      model.trim() || getProviderMeta('modal').defaultModel;
    const optionalBearerKey =
      resolveEffectiveApiKey(apiKey, 'MODAL_API_KEY', cleanBaseUrl) || '';
    const spec = buildOpenAiCompatibleRequest({
      provider: 'modal',
      apiKey: optionalBearerKey,
      model: resolvedModalModel,
      promptText,
      images,
      systemPrompt,
      baseUrl: cleanBaseUrl,
    });
    const requestBody =
      Array.isArray(messages) && messages.length > 0 && !promptText
        ? {
            model: resolvedModalModel,
            messages,
          }
        : spec.body;

    // 60-second AbortController timeout to accommodate serverless GPU cold starts on Modal
    const upstreamRes = await fetchWithTimeout(
      targetUrl,
      {
        method: 'POST',
        headers: spec.headers,
        body: JSON.stringify(requestBody),
      },
      MODAL_REQUEST_TIMEOUT_MS,
      'Modal Serverless',
      'Modal serverless endpoint timed out after 60 seconds (GPU cold start may still be booting).',
    );
    const json = (await upstreamRes.json().catch(() => null)) as unknown;
    if (!upstreamRes.ok) {
      throw new Error(readApiErrorMessage(json, upstreamRes.status));
    }
    return (
      extractOpenAiResponseText(json) ||
      'Modal returned an empty response for this inspection.'
    );
  }

  if (cleanBaseUrl) {
    const resolvedType: CustomProviderType =
      providerType === 'anthropic' ? 'anthropic' : 'openai';
    const fallbackEnvVar =
      resolvedType === 'anthropic'
        ? 'ANTHROPIC_API_KEY'
        : isKnownDefaultProviderBaseUrl(cleanBaseUrl, 'OPENROUTER_API_KEY')
          ? 'OPENROUTER_API_KEY'
          : 'OPENAI_API_KEY';
    const effectiveCustomKey =
      resolveEffectiveApiKey(apiKey, fallbackEnvVar, cleanBaseUrl) || '';

    if (!effectiveCustomKey && !isLocalLoopbackUrl(cleanBaseUrl)) {
      throw new MissingApiKeyError('Custom Provider', fallbackEnvVar);
    }

    if (resolvedType === 'anthropic') {
      const spec = buildAnthropicRequest({
        apiKey: effectiveCustomKey,
        model: model.trim() || getProviderMeta('anthropic').defaultModel,
        promptText,
        images,
        systemPrompt,
        baseUrl: cleanBaseUrl,
      });
      const upstreamRes = await fetchWithTimeout(
        spec.url,
        {
          method: 'POST',
          headers: spec.headers,
          body: JSON.stringify(spec.body),
        },
        AI_REQUEST_TIMEOUT_MS,
        'Anthropic Custom Provider',
      );
      const json = (await upstreamRes.json().catch(() => null)) as unknown;
      if (!upstreamRes.ok) {
        throw new Error(readApiErrorMessage(json, upstreamRes.status));
      }
      return (
        extractAnthropicResponseText(json) ||
        'Provider returned an empty response for this inspection.'
      );
    }

    const appOrigin =
      readServerEnvKey('APP_URL') || 'http://localhost:3000';
    const spec = buildOpenAiCompatibleRequest({
      provider: cleanBaseUrl.toLowerCase().includes('openrouter.ai')
        ? 'openrouter'
        : 'openai',
      apiKey: effectiveCustomKey,
      model: model.trim() || getProviderMeta('openai').defaultModel,
      promptText,
      images,
      systemPrompt,
      origin: appOrigin,
      baseUrl: cleanBaseUrl,
    });
    const upstreamRes = await fetchWithTimeout(
      spec.url,
      {
        method: 'POST',
        headers: spec.headers,
        body: JSON.stringify(spec.body),
      },
      AI_REQUEST_TIMEOUT_MS,
      'Custom Provider',
    );
    const json = (await upstreamRes.json().catch(() => null)) as unknown;
    if (!upstreamRes.ok) {
      throw new Error(readApiErrorMessage(json, upstreamRes.status));
    }
    return (
      extractOpenAiResponseText(json) ||
      'Provider returned an empty response for this inspection.'
    );
  }

  const meta = getProviderMeta(provider);
  const envVarName = PROVIDER_ENV_KEYS[provider] ?? meta.envVarName;
  const resolvedModel = normalizeProviderModel(provider, model);

  if (provider === 'google') {
    const effectiveGeminiKey = resolveEffectiveApiKey(apiKey, 'GEMINI_API_KEY');
    if (!effectiveGeminiKey) {
      throw new MissingApiKeyError('Google', 'GEMINI_API_KEY');
    }
    const result = await callGeminiRestGenerateContent({
      apiKey: effectiveGeminiKey,
      model: resolvedModel,
      promptText,
      images,
      systemPrompt,
      timeoutMs: AI_REQUEST_TIMEOUT_MS,
    });
    return result.text;
  }

  const effectiveApiKey = resolveEffectiveApiKey(apiKey, envVarName);
  if (!effectiveApiKey) {
    throw new MissingApiKeyError(meta.name, envVarName);
  }

  if (provider === 'anthropic') {
    const spec = buildAnthropicRequest({
      apiKey: effectiveApiKey,
      model: resolvedModel,
      promptText,
      images,
      systemPrompt,
    });
    const upstreamRes = await fetchWithTimeout(
      spec.url,
      {
        method: 'POST',
        headers: spec.headers,
        body: JSON.stringify(spec.body),
      },
      AI_REQUEST_TIMEOUT_MS,
      'Anthropic',
    );
    const json = (await upstreamRes.json().catch(() => null)) as unknown;
    if (!upstreamRes.ok) {
      throw new Error(readApiErrorMessage(json, upstreamRes.status));
    }
    return (
      extractAnthropicResponseText(json) ||
      'Anthropic returned an empty response for this inspection.'
    );
  }

  const appOrigin =
    readServerEnvKey('APP_URL') || 'http://localhost:3000';
  const spec = buildOpenAiCompatibleRequest({
    provider,
    apiKey: effectiveApiKey,
    model: resolvedModel,
    promptText,
    images,
    systemPrompt,
    origin: appOrigin,
  });

  const upstreamRes = await fetchWithTimeout(
    spec.url,
    {
      method: 'POST',
      headers: spec.headers,
      body: JSON.stringify(spec.body),
    },
    AI_REQUEST_TIMEOUT_MS,
    meta.name,
  );
  const json = (await upstreamRes.json().catch(() => null)) as unknown;
  if (!upstreamRes.ok) {
    throw new Error(readApiErrorMessage(json, upstreamRes.status));
  }
  return (
    extractOpenAiResponseText(json) ||
    `${meta.name} returned an empty response for this inspection.`
  );
}

let isServerStarted = false;

const WS_CLOSE_UNAUTHORIZED = 4001;
const WS_AUTH_TIMEOUT_MS = 5_000;

function generateSyncPin(): string {
  return crypto.randomInt(100_000, 1_000_000).toString();
}

export async function startServer() {
  if (isServerStarted) return;
  isServerStarted = true;
  const app = express();
  const host = process.env.HOST?.trim() || '127.0.0.1';
  const port = Number(process.env.PORT) || 3000;
  const wsPin = generateSyncPin();
  const pinAttemptTracker = new PinAttemptTracker();
  const allowedOrigins = (
    process.env.CORS_ORIGINS ||
    'http://127.0.0.1:3000,http://localhost:3000,http://localhost:5173'
  )
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  const configuredLanIps = [
    ...(process.env.LAN_IP
      ? process.env.LAN_IP.split(',').map((ip) => ip.trim()).filter(Boolean)
      : []),
    ...getLocalLanAddresses(),
  ];
  const osintTimeoutMs = Number(process.env.OSINT_TIMEOUT_MS) || 5_000;

  const defaultJsonParser = express.json({ limit: DEFAULT_JSON_BODY_LIMIT });
  const largeJsonParser = express.json({ limit: LARGE_JSON_BODY_LIMIT });
  const identitySearchRateLimit = createIpRateLimitMiddleware({
    maxRequests: DEFAULT_RATE_LIMIT_MAX,
    windowMs: DEFAULT_RATE_LIMIT_WINDOW_MS,
    label: '/api/osint/identity-search',
  });
  const domainReconRateLimit = createIpRateLimitMiddleware({
    maxRequests: DEFAULT_RATE_LIMIT_MAX,
    windowMs: DEFAULT_RATE_LIMIT_WINDOW_MS,
    label: '/api/osint/domain-recon',
  });

  app.use(securityHeadersMiddleware);
  app.use(
    cors({
      origin(origin, callback) {
        // Allow requests with no Origin header (curl, native mobile clients, same-origin).
        if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
        return callback(null, false);
      },
    }),
  );
  // Global 1mb JSON body limit; upload/LLM/project-save routes use route-specific 50mb parser.
  app.use((req, res, next) => {
    if (LARGE_BODY_ROUTES.has(req.path)) {
      next();
      return;
    }
    defaultJsonParser(req, res, next);
  });
  // Require X-Trace-Pin header matching wsPin for all non-loopback /api/* requests (loopback exempt).
  app.use(
    '/api',
    createNonLoopbackPinMiddleware({
      expectedPin: wsPin,
      pinAttemptTracker,
    }),
  );

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok' });
  });

  // Loopback-only endpoint so the local desktop canvas can automatically pair with the /sync WebSocket.
  // Remote LAN clients receive 403 and must manually enter the 6-digit PIN printed in the terminal.
  app.get('/api/sync/pin', (req: Request, res: Response) => {
    if (!isLoopbackAddress(req.socket.remoteAddress)) {
      res.status(403).json({
        error: 'WebSocket PIN lookup is restricted to localhost. Enter the PIN from the terminal.',
      });
      return;
    }
    res.json({ pin: wsPin });
  });

  // Returns server-side configuration status for all providers without exposing any secret values
  app.get('/api/providers/status', (_req: Request, res: Response) => {
    const providers = Object.fromEntries(
      LLM_PROVIDERS.map((p) => [
        p.id,
        Boolean(readServerEnvKey(p.envVarName)),
      ]),
    ) as Record<LlmProviderId, boolean>;

    res.json({
      providers,
      geospy: Boolean(readServerEnvKey('GEOSPY_API_KEY')),
    });
  });

  // Fetches available models from any OpenAI-compatible or Anthropic provider endpoint (`${baseUrl}/models`)
  app.post('/api/providers/models', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as ProviderModelsBody;
    const rawBaseUrl =
      typeof body.baseUrl === 'string' ? body.baseUrl.trim() : '';
    const providerType: CustomProviderType =
      body.providerType === 'anthropic' ? 'anthropic' : 'openai';
    const requestApiKey = extractRequestApiKey(req, body.apiKey);

    if (!rawBaseUrl || !isValidHttpUrl(rawBaseUrl)) {
      res.status(400).json({
        error: 'A valid http:// or https:// baseUrl is required.',
      });
      return;
    }

    const modelsUrl = resolveModelsEndpointUrl(rawBaseUrl, providerType);
    const keySource = requestApiKey ? 'request' : 'none';
    console.log(
      `[api] POST /api/providers/models received (providerType=${providerType}, url=${modelsUrl}, keySource=${keySource})`,
    );

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (providerType === 'anthropic') {
      headers['anthropic-version'] = '2023-06-01';
      if (requestApiKey) {
        headers['x-api-key'] = requestApiKey;
      }
    } else if (requestApiKey) {
      headers.Authorization = `Bearer ${requestApiKey}`;
    }

    try {
      let upstreamRes = await safeFetch(modelsUrl, {
        method: 'GET',
        headers,
        timeoutMs: 20_000,
        maxBytes: 5 * 1024 * 1024,
        label: 'Provider Models',
      });

      // Convenience fallback when an OpenAI-compatible provider exposes `/v1/models` instead of `/models`
      if (
        upstreamRes.status === 404 &&
        providerType === 'openai' &&
        !/\/v1\/models$/i.test(modelsUrl)
      ) {
        const cleanBase = rawBaseUrl.replace(/\/+$/, '');
        const fallbackUrl = `${cleanBase}/v1/models`;
        const fallbackRes = await safeFetch(fallbackUrl, {
          method: 'GET',
          headers,
          timeoutMs: 20_000,
          maxBytes: 5 * 1024 * 1024,
          label: 'Provider Models',
        });
        if (fallbackRes.ok) {
          upstreamRes = fallbackRes;
        }
      }

      const rawText = await upstreamRes.text().catch(() => '');
      let json: unknown = null;
      if (rawText) {
        try {
          json = JSON.parse(rawText);
        } catch {
          json = null;
        }
      }

      if (!upstreamRes.ok) {
        const errMsg =
          (json ? readApiErrorMessage(json, upstreamRes.status) : '') ||
          `Failed to fetch models (HTTP ${upstreamRes.status}).`;
        console.error(
          `[api] POST /api/providers/models upstream error (${upstreamRes.status}): ${errMsg}`,
        );
        res.status(upstreamRes.status).json({ error: errMsg });
        return;
      }

      const models = parseAvailableModelsResponse(json);
      console.log(
        `[api] POST /api/providers/models succeeded (count=${models.length}, url=${modelsUrl})`,
      );
      res.json({ models });
    } catch (error) {
      if (error instanceof SafeFetchError) {
        console.error(`[api] POST /api/providers/models blocked/failed: ${error.message}`);
        res.status(error.status).json({ error: error.message, code: error.code });
        return;
      }
      const isTimeout = error instanceof UpstreamTimeoutError;
      const message = isTimeout
        ? error.message
        : `Failed to fetch models from ${modelsUrl} (${describeErrorCause(error)}).`;
      console.error(`[api] POST /api/providers/models failed: ${message}`);
      res.status(isTimeout ? 504 : 502).json({ error: message });
    }
  });

  // Health check & model discovery for optional Local AI (Ollama / LM Studio)
  app.get('/api/local/status', async (req: Request, res: Response) => {
    const rawBaseUrl =
      typeof req.query.baseUrl === 'string' && req.query.baseUrl.trim()
        ? req.query.baseUrl.trim().replace(/\/+$/, '')
        : DEFAULT_LOCAL_LLM_BASE_URL;

    if (!isValidHttpUrl(rawBaseUrl)) {
      res.status(400).json({
        ok: false,
        error: 'baseUrl must be a valid http:// or https:// URL.',
      });
      return;
    }

    const tagsUrl = resolveLocalTagsUrl(rawBaseUrl);
    let hostPort = 'localhost:11434';
    try {
      hostPort = new URL(tagsUrl).host || 'localhost:11434';
    } catch {
      hostPort = 'localhost:11434';
    }

    const localHeaders: Record<string, string> = {
      Accept: 'application/json',
    };

    try {
      let endpointUsed = tagsUrl;
      let upstreamRes = await safeFetch(tagsUrl, {
        method: 'GET',
        headers: localHeaders,
        timeoutMs: 5_000,
        maxBytes: 2 * 1024 * 1024,
        allowLoopback: true,
        label: 'Local AI Status',
      });

      // LM Studio serves OpenAI-compatible `/v1/models` rather than Ollama's `/api/tags`
      if (upstreamRes.status === 404) {
        const modelsFallbackUrl = resolveModelsEndpointUrl(rawBaseUrl, 'openai');
        const fallbackRes = await safeFetch(modelsFallbackUrl, {
          method: 'GET',
          headers: localHeaders,
          timeoutMs: 5_000,
          maxBytes: 2 * 1024 * 1024,
          allowLoopback: true,
          label: 'Local AI Models',
        });
        if (fallbackRes.ok) {
          upstreamRes = fallbackRes;
          endpointUsed = modelsFallbackUrl;
        }
      }

      const rawText = await upstreamRes.text().catch(() => '');
      let json: unknown = null;
      if (rawText) {
        try {
          json = JSON.parse(rawText);
        } catch {
          json = null;
        }
      }

      if (!upstreamRes.ok) {
        res.status(503).json({
          ok: false,
          error: `Ollama not detected on ${hostPort}`,
          code: LOCAL_AI_CONNECTION_ERROR_CODE,
        });
        return;
      }

      const models = parseAvailableModelsResponse(json);
      console.log(
        `[api] GET /api/local/status succeeded (endpoint=${endpointUsed}, models=${models.length})`,
      );
      res.json({
        ok: true,
        provider: 'local',
        baseUrl: rawBaseUrl,
        endpoint: endpointUsed,
        models,
      });
    } catch (error) {
      if (
        error instanceof SafeFetchError &&
        (error.code === 'SSRF_BLOCKED' || error.code === 'INVALID_URL')
      ) {
        console.warn(
          `[api] GET /api/local/status blocked (target=${tagsUrl}): ${error.message}`,
        );
        res.status(400).json({
          ok: false,
          error: error.message,
          code: error.code,
        });
        return;
      }
      console.warn(
        `[api] GET /api/local/status failed (target=${tagsUrl}): ${describeErrorCause(error)}`,
      );
      res.status(503).json({
        ok: false,
        error: `Ollama not detected on ${hostPort}`,
        code: LOCAL_AI_CONNECTION_ERROR_CODE,
      });
    }
  });

  // Unified server-side proxy route for all LLM providers (custom OpenAI-compatible/Anthropic baseUrl + built-in providers + optional Local AI)
  const handleLlmGenerate = async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as LlmGenerateBody;
    const promptText =
      typeof body.promptText === 'string' ? body.promptText.trim() : '';
    const rawMessages = Array.isArray(body.messages) ? body.messages : undefined;

    const providerId: LlmProviderId =
      body.provider &&
      LLM_PROVIDERS.some((p) => p.id === body.provider)
        ? body.provider
        : 'google';

    if (
      !promptText &&
      !((providerId === 'local' || providerId === 'modal') && rawMessages && rawMessages.length > 0)
    ) {
      res.status(400).json({ error: 'promptText is required.' });
      return;
    }

    const customBaseUrl =
      typeof body.baseUrl === 'string'
        ? body.baseUrl.trim().replace(/\/+$/, '')
        : '';
    if (customBaseUrl && !isValidHttpUrl(customBaseUrl)) {
      res.status(400).json({
        error: 'baseUrl must be a valid http:// or https:// URL.',
      });
      return;
    }

    if (providerId === 'local') {
      const localBaseUrl = customBaseUrl || DEFAULT_LOCAL_LLM_BASE_URL;
      const rawModel = typeof body.model === 'string' ? body.model.trim() : '';
      const resolvedLocalModel =
        rawModel || getProviderMeta('local').defaultModel;
      const systemPrompt =
        typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
      const images = sanitizeInlineImages(body.images);

      console.log(
        `[api] POST ${req.path} received (provider=local, model=${resolvedLocalModel}, baseUrl=${localBaseUrl}, auth=stripped, images=${images.length}, promptChars=${promptText.length})`,
      );

      try {
        const text = await executeProviderGeneration({
          provider: 'local',
          apiKey: '',
          baseUrl: localBaseUrl,
          model: resolvedLocalModel,
          promptText,
          messages: rawMessages,
          images,
          systemPrompt,
        });
        console.log(
          `[api] POST ${req.path} succeeded (provider=local, model=${resolvedLocalModel}, responseChars=${text.length})`,
        );
        res.json({ text });
      } catch (error) {
        if (error instanceof LocalAiUnavailableError) {
          console.error(
            `[api] POST ${req.path} local connection error (baseUrl=${localBaseUrl}): ${error.message}`,
          );
          res.status(error.status).json({
            error: error.message,
            code: error.code,
          });
          return;
        }
        const formatted = formatServerProviderError(
          'Local AI',
          'LOCAL_LLM_BASE_URL',
          error,
        );
        console.error(
          `[api] POST ${req.path} failed (status=${formatted.status}, provider=local, model=${resolvedLocalModel}): ${formatted.message}`,
        );
        res.status(formatted.status).json({
          error: formatted.message,
          ...(formatted.code ? { code: formatted.code } : {}),
        });
      }
      return;
    }

    if (providerId === 'modal') {
      if (!customBaseUrl) {
        res.status(400).json({
          error:
            'Modal Base URL is required (e.g., https://<your-username>--vllm-server.modal.run/v1).',
        });
        return;
      }
      const rawModel = typeof body.model === 'string' ? body.model.trim() : '';
      const resolvedModalModel =
        rawModel || getProviderMeta('modal').defaultModel;
      const systemPrompt =
        typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
      const images = sanitizeInlineImages(body.images);
      const requestApiKey = extractRequestApiKey(req, body.apiKey);
      if (
        requiresCallerKeyForCustomBaseUrl({
          baseUrl: customBaseUrl,
          providerOrEnvVar: 'MODAL_API_KEY',
          requestApiKey,
        })
      ) {
        res.status(400).json({
          error: API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL_ERROR,
        });
        return;
      }
      const modalKeySource = getKeySourceLabel(
        requestApiKey,
        'MODAL_API_KEY',
        customBaseUrl,
      );

      console.log(
        `[api] POST ${req.path} received (provider=modal, model=${resolvedModalModel}, baseUrl=${customBaseUrl}, keySource=${modalKeySource}, timeoutMs=${MODAL_REQUEST_TIMEOUT_MS}, images=${images.length}, promptChars=${promptText.length})`,
      );

      try {
        const text = await executeProviderGeneration({
          provider: 'modal',
          apiKey: requestApiKey,
          baseUrl: customBaseUrl,
          model: resolvedModalModel,
          promptText,
          messages: rawMessages,
          images,
          systemPrompt,
        });
        console.log(
          `[api] POST ${req.path} succeeded (provider=modal, model=${resolvedModalModel}, responseChars=${text.length})`,
        );
        res.json({ text });
      } catch (error) {
        const formatted = formatServerProviderError(
          'Modal Serverless',
          'MODAL_API_KEY',
          error,
        );
        console.error(
          `[api] POST ${req.path} failed (status=${formatted.status}, provider=modal, model=${resolvedModalModel}): ${formatted.message}`,
        );
        res.status(formatted.status).json({
          error: formatted.message,
          ...(formatted.code ? { code: formatted.code } : {}),
        });
      }
      return;
    }

    const customProviderType: CustomProviderType | undefined = customBaseUrl
      ? body.providerType === 'anthropic'
        ? 'anthropic'
        : 'openai'
      : undefined;

    const rawModel = typeof body.model === 'string' ? body.model.trim() : '';
    if (
      !customBaseUrl &&
      rawModel &&
      (rawModel.toLowerCase().includes('gemini') || providerId === 'google') &&
      !isValidGeminiModelName(rawModel)
    ) {
      console.error(
        `[api] POST ${req.path} rejected (400 INVALID_GEMINI_MODEL: "${rawModel}")`,
      );
      res.status(400).json({ error: INVALID_GEMINI_MODEL_ERROR });
      return;
    }

    const meta = getProviderMeta(providerId);
    const envVarName = customBaseUrl
      ? customProviderType === 'anthropic'
        ? 'ANTHROPIC_API_KEY'
        : isKnownDefaultProviderBaseUrl(customBaseUrl, 'OPENROUTER_API_KEY')
          ? 'OPENROUTER_API_KEY'
          : 'OPENAI_API_KEY'
      : PROVIDER_ENV_KEYS[providerId] ?? meta.envVarName;
    const resolvedModel = customBaseUrl
      ? rawModel || meta.defaultModel
      : normalizeProviderModel(providerId, body.model);
    const systemPrompt =
      typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
    const images = sanitizeInlineImages(body.images);
    const requestApiKey = extractRequestApiKey(req, body.apiKey);

    if (
      customBaseUrl &&
      requiresCallerKeyForCustomBaseUrl({
        baseUrl: customBaseUrl,
        providerOrEnvVar: envVarName,
        requestApiKey,
      })
    ) {
      res.status(400).json({
        error: API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL_ERROR,
      });
      return;
    }

    const keySource = getKeySourceLabel(
      requestApiKey,
      envVarName,
      customBaseUrl || undefined,
    );

    console.log(
      `[api] POST ${req.path} received (provider=${customBaseUrl ? `custom:${customProviderType}` : providerId}, model=${resolvedModel}, baseUrl=${customBaseUrl || 'default'}, keySource=${keySource}, images=${images.length}, promptChars=${promptText.length})`,
    );

    if (
      keySource === 'none' &&
      !(customBaseUrl && isLocalLoopbackUrl(customBaseUrl))
    ) {
      console.error(
        `[api] POST ${req.path} rejected (401 MISSING_API_KEY for provider=${providerId})`,
      );
      res.status(401).json({
        error: MISSING_API_KEY_MESSAGE,
        code: MISSING_API_KEY_CODE,
      });
      return;
    }

    try {
      const text = await executeProviderGeneration({
        provider: providerId,
        apiKey: requestApiKey,
        baseUrl: customBaseUrl || undefined,
        providerType: customProviderType,
        model: resolvedModel,
        promptText,
        images,
        systemPrompt,
      });
      console.log(
        `[api] POST ${req.path} succeeded (provider=${customBaseUrl ? `custom:${customProviderType}` : providerId}, model=${resolvedModel}, responseChars=${text.length})`,
      );
      res.json({ text });
    } catch (error) {
      const formatted = formatServerProviderError(
        customBaseUrl ? 'Custom Provider' : meta.name,
        envVarName,
        error,
      );
      console.error(
        `[api] POST ${req.path} failed (status=${formatted.status}, provider=${providerId}, model=${resolvedModel}): ${formatted.message}`,
      );
      res.status(formatted.status).json({
        error: formatted.message,
        ...(formatted.code ? { code: formatted.code } : {}),
      });
    }
  };

  app.post('/api/llm/generate', largeJsonParser, handleLlmGenerate);
  app.post('/api/llm/complete', largeJsonParser, handleLlmGenerate);

  // Dedicated Gemini generation endpoint
  app.post('/api/gemini/generate', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as LlmGenerateBody;
    const promptText =
      typeof body.promptText === 'string' ? body.promptText.trim() : '';

    if (!promptText) {
      res.status(400).json({ error: 'promptText is required.' });
      return;
    }

    const rawModel = typeof body.model === 'string' ? body.model.trim() : '';
    if (rawModel && !isValidGeminiModelName(rawModel)) {
      console.error(
        `[api] POST /api/gemini/generate rejected (400 INVALID_GEMINI_MODEL: "${rawModel}")`,
      );
      res.status(400).json({ error: INVALID_GEMINI_MODEL_ERROR });
      return;
    }

    const resolvedModel = normalizeProviderModel('google', body.model);
    const systemPrompt =
      typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
    const images = sanitizeInlineImages(body.images);
    const requestApiKey = extractRequestApiKey(req, body.apiKey);
    const keySource = getKeySourceLabel(requestApiKey, 'GEMINI_API_KEY');

    console.log(
      `[api] POST /api/gemini/generate received (model=${resolvedModel}, keySource=${keySource}, images=${images.length})`,
    );

    if (keySource === 'none') {
      console.error('[api] POST /api/gemini/generate rejected (401 MISSING_API_KEY)');
      res.status(401).json({
        error: MISSING_API_KEY_MESSAGE,
        code: MISSING_API_KEY_CODE,
      });
      return;
    }

    try {
      const text = await executeProviderGeneration({
        provider: 'google',
        apiKey: requestApiKey,
        model: resolvedModel,
        promptText,
        images,
        systemPrompt,
      });
      console.log(
        `[api] POST /api/gemini/generate succeeded (model=${resolvedModel}, responseChars=${text.length})`,
      );
      res.json({ text });
    } catch (error) {
      const formatted = formatServerProviderError(
        'Google',
        'GEMINI_API_KEY',
        error,
      );
      console.error(
        `[api] POST /api/gemini/generate failed (status=${formatted.status}, model=${resolvedModel}): ${formatted.message}`,
      );
      res.status(formatted.status).json({
        error: formatted.message,
        ...(formatted.code ? { code: formatted.code } : {}),
      });
    }
  });

  // Dedicated Gemini streaming endpoint
  app.post('/api/gemini/stream', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as LlmGenerateBody;
    const promptText =
      typeof body.promptText === 'string' ? body.promptText.trim() : '';

    if (!promptText) {
      res.status(400).json({ error: 'promptText is required.' });
      return;
    }

    const rawModel = typeof body.model === 'string' ? body.model.trim() : '';
    if (rawModel && !isValidGeminiModelName(rawModel)) {
      console.error(
        `[api] POST /api/gemini/stream rejected (400 INVALID_GEMINI_MODEL: "${rawModel}")`,
      );
      res.status(400).json({ error: INVALID_GEMINI_MODEL_ERROR });
      return;
    }

    const resolvedModel = normalizeProviderModel('google', body.model);
    const systemPrompt =
      typeof body.systemPrompt === 'string' ? body.systemPrompt.trim() : '';
    const requestApiKey = extractRequestApiKey(req, body.apiKey);
    const keySource = getKeySourceLabel(requestApiKey, 'GEMINI_API_KEY');

    console.log(
      `[api] POST /api/gemini/stream received (model=${resolvedModel}, keySource=${keySource})`,
    );

    let ai: GoogleGenAI;
    try {
      ai = getGeminiClient(requestApiKey);
    } catch (error) {
      const formatted = formatServerProviderError(
        'Google',
        'GEMINI_API_KEY',
        error,
      );
      console.error(
        `[api] POST /api/gemini/stream failed before stream (status=${formatted.status}): ${formatted.message}`,
      );
      res.status(formatted.status).json({
        error: formatted.message,
        ...(formatted.code ? { code: formatted.code } : {}),
      });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    try {
      const parts = buildGeminiParts(promptText, body.images);

      const streamResponse = await runWithAbortTimeout(
        (abortSignal) =>
          ai.models.generateContentStream({
            model: resolvedModel,
            contents: { parts },
            config: {
              abortSignal,
              ...(systemPrompt ? { systemInstruction: systemPrompt } : {}),
            },
          }),
        AI_REQUEST_TIMEOUT_MS,
        `Google Gemini Stream (${resolvedModel})`,
      );

      for await (const chunk of streamResponse) {
        const c = chunk as GenerateContentResponse;
        const chunkText = c.text ?? '';
        if (chunkText) {
          res.write(`data: ${JSON.stringify({ text: chunkText })}\n\n`);
        }
      }
      res.write('data: [DONE]\n\n');
      res.end();
    } catch (error) {
      const formatted = formatServerProviderError(
        'Google',
        'GEMINI_API_KEY',
        error,
      );
      console.error(
        `[api] POST /api/gemini/stream error (status=${formatted.status}): ${formatted.message}`,
      );
      res.write(`data: ${JSON.stringify({ error: formatted.message })}\n\n`);
      res.end();
    }
  });

  // Server-side GeoSpy geolocation proxy endpoint using GEOSPY_API_KEY
  app.post('/api/osint/geospy', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as GeoSpyProxyBody;
    const imageBase64 =
      typeof body.imageBase64 === 'string' ? body.imageBase64.trim() : '';
    const mimeType =
      typeof body.mimeType === 'string' && body.mimeType.trim()
        ? body.mimeType.trim()
        : 'image/jpeg';
    const fileName =
      typeof body.fileName === 'string' && body.fileName.trim()
        ? body.fileName.trim()
        : 'evidence.jpg';

    if (!imageBase64) {
      res.status(400).json({ error: 'imageBase64 is required.' });
      return;
    }

    const requestKey = extractRequestApiKey(req);
    const geoSpyKey = resolveEffectiveApiKey(requestKey, 'GEOSPY_API_KEY');
    console.log(
      `[api] POST /api/osint/geospy received (file=${fileName}, keySource=${getKeySourceLabel(requestKey, 'GEOSPY_API_KEY')})`,
    );

    if (!geoSpyKey) {
      console.error('[api] POST /api/osint/geospy rejected (401 MISSING_API_KEY)');
      res.status(401).json({
        error:
          'GEOSPY_API_KEY is not configured. Add GEOSPY_API_KEY in .env or pass a key.',
        code: MISSING_API_KEY_CODE,
      });
      return;
    }

    try {
      const binaryBuffer = Buffer.from(imageBase64, 'base64');
      const blob = new Blob([binaryBuffer], { type: mimeType });
      const formData = new FormData();
      formData.append('file', blob, fileName);

      const upstreamRes = await fetchWithTimeout(
        GEOSPY_PREDICT_ENDPOINT,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${geoSpyKey}`,
          },
          body: formData,
        },
        AI_REQUEST_TIMEOUT_MS,
        'GeoSpy',
      );

      if (!upstreamRes.ok) {
        let errorDetail = `GeoSpy API request failed (${upstreamRes.status}).`;
        try {
          const errorJson = (await upstreamRes.json()) as {
            detail?: unknown;
            error?: unknown;
            message?: unknown;
          };
          const candidate =
            errorJson.detail ?? errorJson.message ?? errorJson.error;
          if (typeof candidate === 'string' && candidate.trim()) {
            errorDetail = candidate.trim();
          }
        } catch {
          // Ignore non-JSON error body
        }
        console.error(
          `[api] POST /api/osint/geospy upstream error (${upstreamRes.status}): ${errorDetail}`,
        );
        res.status(upstreamRes.status).json({ error: errorDetail });
        return;
      }

      const data = (await upstreamRes.json()) as unknown;
      const prediction = parseGeoSpyResponse(data);
      if (!prediction) {
        console.error('[api] POST /api/osint/geospy invalid prediction payload');
        res.status(502).json({
          error: 'GeoSpy response did not include valid lat/lng coordinates.',
        });
        return;
      }
      res.json({ prediction });
    } catch (error) {
      const formatted = formatServerProviderError(
        'GeoSpy',
        'GEOSPY_API_KEY',
        error,
      );
      console.error(
        `[api] POST /api/osint/geospy failed (status=${formatted.status}): ${formatted.message}`,
      );
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // Native JS username pivot endpoint (7 platforms in parallel with soft-404 & WAF handling)
  const PIVOT_USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
  app.post('/api/osint/pivot', async (req: Request, res: Response) => {
    const username =
      req.body && typeof (req.body as { username?: unknown }).username === 'string'
        ? (req.body as { username: string }).username.trim()
        : '';

    if (!PIVOT_USERNAME_RE.test(username)) {
      res.status(400).json({
        error:
          'Invalid or missing "username" (allowed: A-Z a-z 0-9 . _ -, max 64).',
      });
      return;
    }

    try {
      const { found, checks } = await checkUsername(username, {
        timeoutMs: osintTimeoutMs,
      });
      res.json({ username, source: 'native', found, checks });
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Server username pivot failed.';
      console.error(`[api] POST /api/osint/pivot failed: ${message}`);
      res.status(500).json({ error: message });
    }
  });

  // Server-side Shodan Host Search / IP Lookup proxy endpoint (bypasses browser CORS)
  app.post('/api/osint/shodan', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as ShodanProxyBody;
    const query = typeof body.query === 'string' ? body.query.trim() : '';
    if (!query) {
      res.status(400).json({ error: 'query is required.' });
      return;
    }

    const { key: shodanKey, source: keySource } = resolveApiKeyFromHeaderOrEnv(
      req,
      ['x-shodan-key', 'x-shodan-api-key'],
      'SHODAN_API_KEY',
      body.apiKey,
    );
    console.log(
      `[api] POST /api/osint/shodan received (query=${query}, keySource=${keySource})`,
    );

    if (!shodanKey) {
      res.status(400).json({
        error:
          'Please set your Shodan API key in Global Settings → API Keys (or SHODAN_API_KEY in .env).',
        code: 'MISSING_SHODAN_API_KEY',
      });
      return;
    }

    const { url: upstreamUrl, mode } = buildShodanUpstreamUrl(query, shodanKey);

    try {
      const upstreamRes = await fetchWithTimeout(
        upstreamUrl,
        {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'User-Agent': 'Trace-OSINT/1.0',
          },
        },
        15_000,
        'Shodan',
      );

      const payload = (await upstreamRes.json().catch(() => null)) as unknown;
      if (!upstreamRes.ok) {
        const message = readApiErrorMessage(payload, upstreamRes.status);
        console.error(
          `[api] POST /api/osint/shodan upstream error (${upstreamRes.status}): ${message}`,
        );
        res.status(upstreamRes.status).json({ error: message });
        return;
      }

      const normalized = normalizeShodanResponse(payload, mode);
      res.json({
        query,
        mode,
        total: normalized.total,
        results: normalized.results,
      });
    } catch (error) {
      const isTimeout = error instanceof UpstreamTimeoutError;
      const message = isTimeout
        ? error.message
        : `Shodan lookup failed on the server (${describeErrorCause(error)}).`;
      console.error(`[api] POST /api/osint/shodan failed: ${message}`);
      res.status(isTimeout ? 504 : 502).json({ error: message });
    }
  });

  // Server-side Wayback Machine CDX API proxy endpoint (bypasses browser CORS)
  app.post('/api/osint/archive', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as ArchiveProxyBody;
    const rawUrl = typeof body.url === 'string' ? body.url.trim() : '';
    if (!rawUrl || /\s/.test(rawUrl)) {
      res.status(400).json({ error: 'A valid target url is required.' });
      return;
    }

    const cdxUrl = buildWaybackCdxUrl(rawUrl, 20);
    console.log(`[api] POST /api/osint/archive received (url=${rawUrl})`);

    try {
      const upstreamRes = await fetchWithTimeout(
        cdxUrl,
        {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'User-Agent': 'Trace-OSINT/1.0',
          },
        },
        AI_REQUEST_TIMEOUT_MS,
        'Wayback Machine CDX',
      );

      if (!upstreamRes.ok) {
        console.error(
          `[api] POST /api/osint/archive upstream HTTP ${upstreamRes.status} for ${rawUrl}`,
        );
        res.status(upstreamRes.status).json({
          error: `Wayback Machine CDX API returned HTTP ${upstreamRes.status}.`,
        });
        return;
      }

      const payload = (await upstreamRes.json().catch(() => null)) as unknown;
      const snapshots = parseWaybackCdxResponse(payload);
      console.log(
        `[api] POST /api/osint/archive succeeded (url=${rawUrl}, snapshots=${snapshots.length})`,
      );
      res.json({
        url: rawUrl,
        snapshots,
      });
    } catch (error) {
      const isTimeout = error instanceof UpstreamTimeoutError;
      const message = isTimeout
        ? error.message
        : `Wayback Machine archive lookup failed (${describeErrorCause(error)}).`;
      console.error(`[api] POST /api/osint/archive failed: ${message}`);
      res.status(isTimeout ? 504 : 502).json({ error: message });
    }
  });

  // Server-side Image OSINT & EXIF Metadata Extraction endpoint (accepts image URL or base64 payload)
  app.post('/api/osint/image-meta', largeJsonParser, async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      imageUrl?: unknown;
      imageBase64?: unknown;
      image?: unknown;
      fileName?: unknown;
    };
    const rawBase64 =
      typeof body.imageBase64 === 'string' ? body.imageBase64.trim() : '';
    const rawUrl =
      typeof body.imageUrl === 'string' ? body.imageUrl.trim() : '';
    const rawFallback =
      typeof body.image === 'string' ? body.image.trim() : '';
    let resolvedFileName =
      typeof body.fileName === 'string' && body.fileName.trim()
        ? body.fileName.trim()
        : undefined;

    const candidate = rawBase64 || rawUrl || rawFallback;
    if (!candidate) {
      res.status(400).json({
        error: 'Provide an imageUrl or imageBase64 payload.',
      });
      return;
    }

    const MAX_IMAGE_BYTES = 25 * 1024 * 1024;
    let imageBuffer: Buffer | null = null;

    try {
      // 1. Base64 data URL (e.g. data:image/jpeg;base64,...)
      const dataUrlMatch = /^data:([^;]+);base64,(.+)$/s.exec(candidate);
      if (dataUrlMatch) {
        const b64Payload = dataUrlMatch[2].replace(/\s+/g, '');
        imageBuffer = Buffer.from(b64Payload, 'base64');
      } else if (isValidHttpUrl(candidate)) {
        // 2. Public remote HTTP/HTTPS image URL (SSRF-hardened with streaming 25 MB cap)
        console.log(
          `[api] POST /api/osint/image-meta fetching remote URL (${candidate.slice(0, 120)})`,
        );
        const upstreamRes = await safeFetch(candidate, {
          method: 'GET',
          headers: {
            Accept: 'image/*,*/*;q=0.8',
            'User-Agent': 'Trace-OSINT/1.0',
          },
          timeoutMs: 20_000,
          maxBytes: MAX_IMAGE_BYTES,
          label: 'Image Metadata Fetch',
        });
        if (!upstreamRes.ok) {
          res.status(upstreamRes.status >= 400 ? upstreamRes.status : 502).json({
            error: `Failed to fetch remote image (HTTP ${upstreamRes.status}).`,
          });
          return;
        }
        imageBuffer = Buffer.from(await upstreamRes.arrayBuffer());
        if (!resolvedFileName) {
          try {
            const base = path.posix.basename(
              new URL(upstreamRes.url || candidate).pathname,
            );
            if (base && base !== '/') resolvedFileName = decodeURIComponent(base);
          } catch {
            // ignore URL basename error
          }
        }
      } else if (candidate.startsWith('/src/assets/')) {
        // 3. Local bundled sample asset path (strictly confined to src/assets or dist/src/assets)
        const serverRoot = path.dirname(fileURLToPath(import.meta.url));
        const rel = candidate.replace(/^\/+/, '');
        const candidates = [
          path.resolve(serverRoot, rel),
          path.resolve(serverRoot, 'dist', rel),
        ];
        const allowedRoots = [
          path.resolve(serverRoot, 'src', 'assets') + path.sep,
          path.resolve(serverRoot, 'dist', 'src', 'assets') + path.sep,
        ];
        for (let i = 0; i < candidates.length; i += 1) {
          const resolved = candidates[i];
          if (
            resolved.startsWith(allowedRoots[i]) &&
            fs.existsSync(resolved)
          ) {
            imageBuffer = await fsp.readFile(resolved);
            if (!resolvedFileName) {
              resolvedFileName = path.basename(resolved);
            }
            break;
          }
        }
        if (!imageBuffer) {
          res.status(404).json({ error: 'Local image asset not found.' });
          return;
        }
      } else if (rawBase64 || /^[A-Za-z0-9+/=\s]{16,}$/.test(candidate)) {
        // 4. Raw base64 string without data URL prefix
        imageBuffer = Buffer.from(candidate.replace(/\s+/g, ''), 'base64');
      } else {
        res.status(400).json({
          error:
            'Invalid image source. Supply an http(s):// imageUrl or a base64 image string.',
        });
        return;
      }

      if (!imageBuffer || imageBuffer.length === 0) {
        res.status(400).json({ error: 'Decoded image payload is empty.' });
        return;
      }
      if (imageBuffer.length > MAX_IMAGE_BYTES) {
        res.status(413).json({ error: 'Image exceeds maximum size of 25 MB.' });
        return;
      }

      const metadata = extractImageMetadataFromBuffer(imageBuffer);
      const deep = extractDeepImageMetadata(imageBuffer, resolvedFileName);
      console.log(
        `[api] POST /api/osint/image-meta succeeded (format=${deep.format}, bytes=${imageBuffer.length}, tags=${metadata.tagCount}, deepFields=${deep.fields.length}, exif=${Object.keys(metadata.categories.EXIF).length}, xmp=${Object.keys(metadata.categories.XMP).length}, iptc=${Object.keys(metadata.categories.IPTC).length}, icc=${Object.keys(metadata.categories.ICC).length}, thumb=${Object.keys(metadata.categories.Thumbnail).length}, gps=${metadata.gps ? metadata.gps.formatted : 'none'}, social=${deep.socialOrigin ?? 'none'}, exifStripped=${deep.exifStripped})`,
      );
      res.json({
        ...metadata,
        deep,
      });
    } catch (error) {
      if (error instanceof SafeFetchError) {
        const status = error.code === 'RESPONSE_TOO_LARGE' ? 413 : error.status;
        const message =
          error.code === 'RESPONSE_TOO_LARGE'
            ? 'Image exceeds maximum size of 25 MB.'
            : error.message;
        console.error(`[api] POST /api/osint/image-meta rejected/failed: ${message}`);
        res.status(status).json({ error: message, code: error.code });
        return;
      }
      const isTimeout = error instanceof UpstreamTimeoutError;
      const message = isTimeout
        ? error.message
        : `Failed to extract image metadata (${describeErrorCause(error)}).`;
      console.error(`[api] POST /api/osint/image-meta failed: ${message}`);
      res.status(isTimeout ? 504 : 502).json({ error: message });
    }
  });

  // Server-side Reverse Image Search endpoint (Google Lens, Yandex, Bing, TinEye)
  app.post('/api/osint/reverse-image', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      imageUrl?: unknown;
      base64?: unknown;
      engines?: unknown;
    };
    const rawImageUrl =
      typeof body.imageUrl === 'string' ? body.imageUrl.trim() : '';
    const rawBase64 =
      typeof body.base64 === 'string' ? body.base64.trim() : '';

    if (!rawImageUrl && !rawBase64) {
      res.status(400).json({
        error: 'Provide an imageUrl or base64 image payload.',
      });
      return;
    }

    const rawEngines = Array.isArray(body.engines)
      ? body.engines.filter((e): e is string => typeof e === 'string')
      : ['google-lens', 'yandex', 'bing', 'tineye'];

    const engines: ReverseImageEngineId[] = [];
    for (const item of rawEngines) {
      const normalized = normalizeReverseImageEngineId(item);
      if (normalized && !engines.includes(normalized)) {
        engines.push(normalized);
      }
    }

    if (engines.length === 0) {
      res.status(400).json({
        error:
          'Select at least one valid engine (google-lens, yandex, bing, tineye).',
      });
      return;
    }

    const isPublicUrl = isPublicHttpImageUrl(rawImageUrl);
    console.log(
      `[api] POST /api/osint/reverse-image received (engines=${engines.join(',')}, isPublicUrl=${isPublicUrl})`,
    );

    const perEngineResults = await Promise.all(
      engines.map(async (engineId): Promise<ReverseImageSearchResult[]> => {
        const deepLink = buildReverseImageDeepLink(
          engineId,
          isPublicUrl ? rawImageUrl : null,
        );

        // For local/base64 uploads, external search engines cannot fetch localhost/data URLs directly
        if (!isPublicUrl) {
          return [deepLink];
        }

        // For public URLs, attempt a lightweight server-side fetch of visible links with a 5s cap;
        // if blocked by anti-bot/CAPTCHA/JS-only rendering, cleanly fall back to the constructed deep link.
        try {
          const upstreamRes = await fetchWithTimeout(
            deepLink.url,
            {
              method: 'GET',
              headers: {
                Accept:
                  'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.9',
                'User-Agent':
                  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
              },
              redirect: 'follow',
            },
            5_000,
            `Reverse Search (${deepLink.engineName})`,
          );

          if (upstreamRes.ok) {
            const html = await upstreamRes.text().catch(() => '');
            const scraped = parseScrapedReverseSearchHtml(engineId, html, 4);
            if (scraped.length > 0) {
              return [deepLink, ...scraped];
            }
          }
        } catch (err) {
          console.warn(
            `[api] reverse-image scrape skipped for ${engineId}: ${describeErrorCause(err)}`,
          );
        }

        return [deepLink];
      }),
    );

    const results = perEngineResults.flat();
    console.log(
      `[api] POST /api/osint/reverse-image succeeded (engines=${engines.length}, results=${results.length})`,
    );
    res.json({
      results,
      isPublicUrl,
    });
  });

  // Server-side Identity Resolution (Username / Email Enumeration) endpoint
  app.post('/api/osint/identity-search', identitySearchRateLimit, async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      query?: unknown;
      type?: unknown;
    };
    const rawQuery = typeof body.query === 'string' ? body.query.trim() : '';
    const queryType: IdentityQueryType =
      body.type === 'email' ? 'email' : 'username';

    const sanitized = sanitizeIdentityQuery(rawQuery, queryType);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error || 'Invalid query.',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/identity-search received (type=${queryType}, query=${sanitized.normalized})`,
    );

    try {
      const t0 = Date.now();
      const scan = await runSherlockScan(sanitized.normalized, {
        type: queryType,
      });
      const { correlation, avatarFetchFailures } =
        await runIdentityCorrelationPipeline({
          rawQuery: sanitized.normalized,
          queryType,
          results: scan.results,
        });
      const totalDurationMs = Math.max(scan.durationMs ?? 0, Date.now() - t0);

      console.log(
        `[api] POST /api/osint/identity-search succeeded (type=${queryType}, checked=${scan.summary.total}, found=${scan.summary.found}, blocked=${scan.summary.blocked}, linkage=${correlation.linkageLabel}/${correlation.linkageScore}, avatarGroups=${correlation.avatarGroups.length}, durationMs=${totalDurationMs})`,
      );
      res.json({
        query: scan.query,
        summary: scan.summary,
        durationMs: totalDurationMs,
        metadata: scan.metadata ?? {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: SHERLOCK_SOURCE_LABEL,
        },
        correlation,
        avatarFetchFailures,
        results: scan.results,
      });
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Identity enumeration failed.';
      console.error(`[api] POST /api/osint/identity-search failed: ${message}`);
      res.status(500).json({ error: message });
    }
  });

  // Server-side Network & Infrastructure Reconnaissance (DNS + Certificate Transparency) endpoint
  app.post('/api/osint/domain-recon', domainReconRateLimit, async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { domain?: unknown };
    const rawDomain = typeof body.domain === 'string' ? body.domain.trim() : '';

    const sanitized = sanitizeDomainInput(rawDomain);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error || 'Invalid domain name.',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/domain-recon received (domain=${sanitized.normalized})`,
    );

    try {
      const recon = await runDomainRecon({
        domain: sanitized.normalized,
        dnsResolver: dns.promises,
        dnsTimeoutMs: 6_000,
        crtTimeoutMs: 10_000,
      });

      const dnsCount =
        recon.dns.A.length +
        recon.dns.AAAA.length +
        recon.dns.MX.length +
        recon.dns.TXT.length +
        recon.dns.NS.length;

      console.log(
        `[api] POST /api/osint/domain-recon succeeded (domain=${recon.domain}, dnsRecords=${dnsCount}, subdomains=${recon.subdomains.length})`,
      );
      res.json(recon);
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Domain reconnaissance failed.';
      console.error(`[api] POST /api/osint/domain-recon failed: ${message}`);
      res.status(500).json({ error: message });
    }
  });

  // Server-side Breach Data & Credential Intelligence endpoint (XposedOrNot, keyless)
  app.post('/api/osint/breach-check', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown; type?: unknown };
    const rawQuery = typeof body.query === 'string' ? body.query.trim() : '';
    const queryType: BreachQueryType =
      body.type === 'username' ? 'username' : 'email';

    const sanitized = sanitizeBreachQuery(rawQuery, queryType);
    if (!sanitized.valid) {
      res.status(400).json({ error: sanitized.error || 'Invalid query.' });
      return;
    }

    if (queryType === 'username') {
      res.status(422).json({
        error: USERNAME_BREACH_UNSUPPORTED_MESSAGE,
        code: 'USERNAME_LOOKUP_UNSUPPORTED',
      });
      return;
    }

    console.log(`[api] POST /api/osint/breach-check received (type=${queryType})`);

    try {
      const breaches = await checkEmailBreaches({ email: sanitized.normalized });
      console.log(
        `[api] POST /api/osint/breach-check succeeded (type=${queryType}, breaches=${breaches.length})`,
      );
      res.json(breaches);
    } catch (error) {
      const status = error instanceof BreachLookupError ? error.status : 500;
      const code =
        error instanceof BreachLookupError ? error.code : 'BREACH_CHECK_FAILED';
      const message =
        error instanceof Error ? error.message : 'Breach check failed.';
      console.error(`[api] POST /api/osint/breach-check failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Blockchain & Cryptocurrency Intelligence endpoint (Bitcoin mempool.space + Ethereum public JSON-RPC)
  app.post('/api/osint/crypto-recon', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { address?: unknown; network?: unknown };
    const rawAddress =
      typeof body.address === 'string' ? body.address.trim() : '';
    const rawNetwork =
      typeof body.network === 'string'
        ? body.network.trim().toLowerCase()
        : '';

    if (rawNetwork !== 'bitcoin' && rawNetwork !== 'ethereum') {
      res.status(400).json({
        error: "Invalid network. Expected 'bitcoin' or 'ethereum'.",
        code: 'INVALID_NETWORK',
      });
      return;
    }

    const network: CryptoNetwork = rawNetwork;
    const validation = validateCryptoAddress(rawAddress, network);
    if (!validation.valid) {
      res.status(400).json({
        error: validation.error || 'Invalid wallet address.',
        code: 'INVALID_ADDRESS',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/crypto-recon received (network=${network}, address=${validation.normalized})`,
    );

    try {
      const recon = await runCryptoRecon({
        address: validation.normalized,
        network,
      });
      console.log(
        `[api] POST /api/osint/crypto-recon succeeded (network=${network}, balance=${recon.balance} ${recon.unit}, txCount=${recon.txCount}, recentTxs=${recon.recentTxs.length})`,
      );
      res.json(recon);
    } catch (error) {
      const status = error instanceof CryptoReconError ? error.status : 500;
      const code =
        error instanceof CryptoReconError ? error.code : 'CRYPTO_RECON_FAILED';
      const message =
        error instanceof Error ? error.message : 'Crypto reconnaissance failed.';
      console.error(`[api] POST /api/osint/crypto-recon failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Web Application & Tech Stack Reconnaissance endpoint (SSRF-hardened)
  app.post('/api/osint/web-recon', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { url?: unknown };
    const rawUrl = typeof body.url === 'string' ? body.url.trim() : '';

    const sanitized = sanitizeWebReconUrl(rawUrl);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error || 'Invalid URL.',
        code: 'INVALID_URL',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/web-recon received (url=${sanitized.normalized})`,
    );

    try {
      const recon = await runWebRecon({
        url: sanitized.normalized,
        timeoutMs: 10_000,
        dnsLookup: async (hostname) => {
          const results = await dns.promises.lookup(hostname, { all: true });
          return results.map((r) => ({ address: r.address, family: r.family }));
        },
      });
      console.log(
        `[api] POST /api/osint/web-recon succeeded (status=${recon.status}, techs=${recon.technologies.length}, headers=${Object.keys(recon.headers).length})`,
      );
      res.json(recon);
    } catch (error) {
      const status = error instanceof WebReconError ? error.status : 500;
      const code =
        error instanceof WebReconError ? error.code : 'WEB_RECON_FAILED';
      const message =
        error instanceof Error ? error.message : 'Web reconnaissance failed.';
      console.error(`[api] POST /api/osint/web-recon failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side IP Intelligence endpoint (ip-api.com geolocation/ASN + rdap.org registration)
  app.post('/api/osint/ip-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { ip?: unknown };
    const rawIp = typeof body.ip === 'string' ? body.ip.trim() : '';

    const validation = validatePublicIp(rawIp);
    if (!validation.valid) {
      res.status(400).json({
        error: validation.error || 'Invalid IP address.',
        code: validation.code ?? 'INVALID_IP',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/ip-intel received (ip=${validation.normalized}, v${validation.version})`,
    );

    try {
      const intel = await runIpIntel({
        ip: validation.normalized,
        timeoutMs: 8_000,
      });
      console.log(
        `[api] POST /api/osint/ip-intel succeeded (ip=${intel.ip}, country=${intel.geolocation.country ?? 'n/a'}, cidr=${intel.registration.cidr ?? 'n/a'})`,
      );
      res.json(intel);
    } catch (error) {
      const status = error instanceof IpIntelError ? error.status : 500;
      const code =
        error instanceof IpIntelError ? error.code : 'IP_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'IP intelligence lookup failed.';
      console.error(`[api] POST /api/osint/ip-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Telecommunications OSINT endpoint (libphonenumber-js/max)
  app.post('/api/osint/phone-intel', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      phone?: unknown;
      defaultCountry?: unknown;
    };
    const rawPhone = typeof body.phone === 'string' ? body.phone : '';
    const defaultCountry =
      typeof body.defaultCountry === 'string' ? body.defaultCountry : undefined;

    try {
      const intel = parseAndAnalyzePhoneNumber({
        phone: rawPhone,
        defaultCountry,
      });
      console.log(
        `[api] POST /api/osint/phone-intel succeeded (e164=${intel.e164}, country=${intel.countryCode ?? 'n/a'}, type=${intel.lineType})`,
      );
      res.json(intel);
    } catch (error) {
      const status = error instanceof PhoneIntelError ? error.status : 400;
      const code =
        error instanceof PhoneIntelError ? error.code : 'INVALID_PHONE';
      const message =
        error instanceof Error ? error.message : 'Invalid phone number.';
      console.error(`[api] POST /api/osint/phone-intel rejected: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Code Repository & Developer Intelligence endpoint (GitHub Search API)
  app.post('/api/osint/code-recon', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown; type?: unknown };
    const rawQuery = typeof body.query === 'string' ? body.query : '';

    const sanitized = sanitizeCodeReconQuery(rawQuery, body.type);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error || 'Invalid GitHub search query.',
        code: 'INVALID_QUERY',
      });
      return;
    }

    const { key: githubToken, source: githubKeySource } =
      resolveApiKeyFromHeaderOrEnv(
        req,
        ['x-github-token', 'x-github-key'],
        'GITHUB_TOKEN',
      );
    console.log(
      `[api] POST /api/osint/code-recon received (type=${sanitized.type}, query=${sanitized.query}, keySource=${githubKeySource})`,
    );

    try {
      const results = await runGitHubCodeRecon({
        query: sanitized.query,
        type: sanitized.type,
        token: githubToken || undefined,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/code-recon succeeded (type=${sanitized.type}, count=${results.length})`,
      );
      res.json(results);
    } catch (error) {
      const status = error instanceof CodeReconError ? error.status : 500;
      const code =
        error instanceof CodeReconError ? error.code : 'CODE_RECON_FAILED';
      const message =
        error instanceof Error ? error.message : 'GitHub search failed.';
      console.error(`[api] POST /api/osint/code-recon failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Geospatial Intelligence reverse-geocoding endpoint (OpenStreetMap Nominatim)
  app.post('/api/osint/geo-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { lat?: unknown; lon?: unknown };
    const validated = validateCoordinates(body.lat, body.lon);
    if (!validated.valid) {
      res.status(400).json({
        error: validated.error,
        code: 'INVALID_COORDINATES',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/geo-intel received (lat=${validated.lat}, lon=${validated.lon})`,
    );

    try {
      const result = await runReverseGeocode({
        lat: validated.lat,
        lon: validated.lon,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/geo-intel succeeded (lat=${result.lat}, lon=${result.lon}, country=${result.address.country ?? 'n/a'})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof GeoLocateError ? error.status : 500;
      const code =
        error instanceof GeoLocateError ? error.code : 'GEO_INTEL_FAILED';
      const message =
        error instanceof Error ? error.message : 'Reverse geocoding failed.';
      console.error(`[api] POST /api/osint/geo-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Text & Entity Extraction endpoint (50KB max, regex + libphonenumber-js)
  app.post('/api/osint/text-extract', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { text?: unknown };

    try {
      const entities = extractEntitiesFromText(body.text);
      const total =
        entities.emails.length +
        entities.ips.length +
        entities.domains.length +
        entities.urls.length +
        entities.cryptos.length +
        entities.phones.length;
      console.log(
        `[api] POST /api/osint/text-extract succeeded (total=${total}, emails=${entities.emails.length}, ips=${entities.ips.length}, domains=${entities.domains.length}, urls=${entities.urls.length}, cryptos=${entities.cryptos.length}, phones=${entities.phones.length})`,
      );
      res.json(entities);
    } catch (error) {
      const status = error instanceof TextExtractError ? error.status : 400;
      const code =
        error instanceof TextExtractError ? error.code : 'TEXT_EXTRACT_FAILED';
      const message =
        error instanceof Error ? error.message : 'Entity extraction failed.';
      console.error(`[api] POST /api/osint/text-extract rejected: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Social Media & Behavioral Intelligence endpoint (Reddit public JSON API)
  app.post('/api/osint/reddit-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { username?: unknown };
    const sanitized = sanitizeRedditUsername(body.username);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_USERNAME',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/reddit-intel received (username=${sanitized.username})`,
    );

    try {
      const intel = await runRedditIntel({
        username: sanitized.username,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/reddit-intel succeeded (username=${intel.profile.username}, subreddits=${intel.topSubreddits.length}, activity=${intel.recentActivity.length})`,
      );
      res.json(intel);
    } catch (error) {
      const status = error instanceof RedditIntelError ? error.status : 500;
      const code =
        error instanceof RedditIntelError ? error.code : 'REDDIT_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Reddit profile lookup failed.';
      console.error(`[api] POST /api/osint/reddit-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Social Intelligence endpoint (Bluesky / AT Protocol public API)
  app.post('/api/osint/bluesky-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { handle?: unknown };
    const sanitized = sanitizeBlueskyHandle(body.handle);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_HANDLE',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/bluesky-intel received (handle=${sanitized.handle})`,
    );

    try {
      const intel = await runBlueskyIntel({
        handle: sanitized.handle,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/bluesky-intel succeeded (handle=${intel.profile.handle}, followers=${intel.profile.followersCount}, posts=${intel.recentPosts.length})`,
      );
      res.json(intel);
    } catch (error) {
      const status = error instanceof BlueskyIntelError ? error.status : 500;
      const code =
        error instanceof BlueskyIntelError
          ? error.code
          : 'BLUESKY_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Bluesky profile lookup failed.';
      console.error(`[api] POST /api/osint/bluesky-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Historical & Archive Intelligence endpoint (Internet Archive Wayback CDX API)
  app.post('/api/osint/archive-recon', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { url?: unknown; domain?: unknown };
    const sanitized = sanitizeArchiveTarget(body.url, body.domain);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_TARGET',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/archive-recon received (target=${sanitized.target})`,
    );

    try {
      const result = await runWaybackArchiveRecon({
        domain: sanitized.target,
        limit: 100,
        timeoutMs: 15_000,
      });
      console.log(
        `[api] POST /api/osint/archive-recon succeeded (target=${result.target}, uniqueUrls=${result.totalUniqueUrls})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof ArchiveReconError ? error.status : 500;
      const code =
        error instanceof ArchiveReconError
          ? error.code
          : 'ARCHIVE_RECON_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Wayback Machine recon failed.';
      console.error(`[api] POST /api/osint/archive-recon failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Email Infrastructure & Header Intelligence endpoint
  app.post('/api/osint/email-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { email?: unknown; headers?: unknown };

    try {
      const intel = await runEmailIntel({
        email: body.email,
        headers: body.headers,
        timeoutMs: 8_000,
      });
      console.log(
        `[api] POST /api/osint/email-intel succeeded (mode=${intel.mode}, domain=${intel.domainIntel?.domain ?? 'n/a'}, hops=${intel.headersIntel?.hops.length ?? 0})`,
      );
      res.json(intel);
    } catch (error) {
      const status = error instanceof EmailIntelError ? error.status : 500;
      const code =
        error instanceof EmailIntelError ? error.code : 'EMAIL_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Email intelligence lookup failed.';
      console.error(`[api] POST /api/osint/email-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Web Search Intelligence endpoint (DuckDuckGo HTML scraper)
  app.post('/api/osint/search', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown };
    const sanitized = sanitizeWebSearchQuery(body.query);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/search received (query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const results = await runDuckDuckGoSearch({
        query: sanitized.query,
        limit: MAX_WEB_SEARCH_RESULTS,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/search succeeded (results=${results.length})`,
      );
      res.json(results);
    } catch (error) {
      const status = error instanceof WebSearchError ? error.status : 500;
      const code =
        error instanceof WebSearchError ? error.code : 'WEB_SEARCH_FAILED';
      const message =
        error instanceof Error ? error.message : 'Web search failed.';
      console.error(`[api] POST /api/osint/search failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Domain Registration Intelligence endpoint (RDAP via rdap.org)
  app.post('/api/osint/whois-lookup', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { domain?: unknown };
    const sanitized = sanitizeWhoisDomain(body.domain);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_DOMAIN',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/whois-lookup received (domain=${sanitized.domain})`,
    );

    try {
      const result = await runRdapDomainLookup({
        domain: sanitized.domain,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/whois-lookup succeeded (domain=${result.domain}, registrar=${result.registrar ?? 'n/a'}, privacy=${result.isPrivacyProtected})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof WhoisLookupError ? error.status : 500;
      const code =
        error instanceof WhoisLookupError ? error.code : 'WHOIS_LOOKUP_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'WHOIS / RDAP lookup failed.';
      console.error(`[api] POST /api/osint/whois-lookup failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Threat Intelligence & Reputation endpoint (AlienVault OTX)
  app.post('/api/osint/threat-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { indicator?: unknown; type?: unknown };
    const sanitized = sanitizeThreatIndicator(body.indicator, body.type);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_INDICATOR',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/threat-intel received (type=${sanitized.type}, indicator=${sanitized.indicator})`,
    );

    try {
      const result = await runOtxThreatIntel({
        indicator: sanitized.indicator,
        type: sanitized.type,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/threat-intel succeeded (indicator=${result.indicator}, pulseCount=${result.pulseCount}, topPulses=${result.pulses.length})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof ThreatIntelError ? error.status : 500;
      const code =
        error instanceof ThreatIntelError ? error.code : 'THREAT_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Threat intelligence lookup failed.';
      console.error(`[api] POST /api/osint/threat-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Document Forensics & PDF Metadata Extraction endpoint
  app.post('/api/osint/doc-meta', largeJsonParser, async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      url?: unknown;
      fileBase64?: unknown;
      fileName?: unknown;
    };

    try {
      const rawFileBase64 =
        typeof body.fileBase64 === 'string' ? body.fileBase64.trim() : '';

      if (rawFileBase64) {
        const dataUrlMatch = /^data:[^;]+;base64,(.+)$/s.exec(rawFileBase64);
        const b64Payload = (dataUrlMatch ? dataUrlMatch[1] : rawFileBase64).replace(
          /\s+/g,
          '',
        );
        const pdfBuffer = Buffer.from(b64Payload, 'base64');

        if (pdfBuffer.byteLength === 0) {
          res.status(400).json({
            error: 'Uploaded PDF payload is empty.',
            code: 'EMPTY_DOCUMENT',
          });
          return;
        }
        if (pdfBuffer.byteLength > MAX_DOC_META_BYTES) {
          res.status(413).json({
            error: `Document exceeds maximum allowed size of ${Math.round(MAX_DOC_META_BYTES / (1024 * 1024))} MB.`,
            code: 'FILE_TOO_LARGE',
          });
          return;
        }

        const safeFileName =
          typeof body.fileName === 'string' && body.fileName.trim()
            ? path.basename(body.fileName.trim())
            : 'uploaded.pdf';

        console.log(
          `[api] POST /api/osint/doc-meta received (upload fileName=${safeFileName}, bytes=${pdfBuffer.byteLength})`,
        );

        const metadata = await extractPdfMetadataFromBuffer(pdfBuffer, {
          url: `local://${encodeURIComponent(safeFileName)}`,
          fileName: safeFileName,
          maxBytes: MAX_DOC_META_BYTES,
        });
        console.log(
          `[api] POST /api/osint/doc-meta succeeded (upload bytes=${metadata.fileSizeBytes}, pages=${metadata.pageCount ?? 'n/a'}, author=${metadata.author ?? 'n/a'}, isScanned=${metadata.isScanned}, ocrChars=${metadata.ocrText.length}, xmpTags=${Object.keys(metadata.xmpMetadata ?? {}).length})`,
        );
        res.json(metadata);
        return;
      }

      const sanitized = sanitizeDocMetaUrl(body.url);
      if (!sanitized.valid) {
        res.status(400).json({
          error: sanitized.error,
          code: 'INVALID_URL',
        });
        return;
      }

      console.log(
        `[api] POST /api/osint/doc-meta received (url=${sanitized.url.slice(0, 140)})`,
      );

      const metadata = await downloadAndExtractDocMeta({
        url: sanitized.url,
        maxBytes: MAX_DOC_META_BYTES,
        timeoutMs: 15_000,
      });
      console.log(
        `[api] POST /api/osint/doc-meta succeeded (bytes=${metadata.fileSizeBytes}, pages=${metadata.pageCount ?? 'n/a'}, author=${metadata.author ?? 'n/a'}, isScanned=${metadata.isScanned}, ocrChars=${metadata.ocrText.length}, xmpTags=${Object.keys(metadata.xmpMetadata ?? {}).length})`,
      );
      res.json(metadata);
    } catch (error) {
      const status = error instanceof DocMetaError ? error.status : 500;
      const code =
        error instanceof DocMetaError ? error.code : 'DOC_META_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Document metadata extraction failed.';
      console.error(`[api] POST /api/osint/doc-meta failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Link Analysis & Redirect Tracer endpoint
  app.post('/api/osint/url-trace', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { url?: unknown };
    const sanitized = sanitizeTraceUrl(body.url);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_URL',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/url-trace received (url=${sanitized.url.slice(0, 140)})`,
    );

    try {
      const result = await traceUrlRedirects({
        url: sanitized.url,
        maxHops: URL_TRACE_MAX_HOPS,
        timeoutMs: 8_000,
        dnsLookup: async (hostname) => dns.promises.lookup(hostname, { all: true }),
      });
      console.log(
        `[api] POST /api/osint/url-trace succeeded (hops=${result.hops.length}, finalUrl=${result.finalUrl.slice(0, 120)}, trackingKeys=${Object.keys(result.trackingParams).length})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof UrlTraceError ? error.status : 500;
      const code =
        error instanceof UrlTraceError ? error.code : 'URL_TRACE_FAILED';
      const message =
        error instanceof Error ? error.message : 'URL redirect trace failed.';
      console.error(`[api] POST /api/osint/url-trace failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Paste Site & Leak Intelligence endpoint (psbdmp.ws)
  app.post('/api/osint/paste-search', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown };
    const sanitized = sanitizePasteQuery(body.query);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/paste-search received (query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const result = await runPsbdmpPasteSearch({
        query: sanitized.query,
        topLimit: MAX_TOP_PASTES,
        maxChars: MAX_PASTE_RAW_CHARS,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/paste-search succeeded (totalFound=${result.totalFound}, retrieved=${result.pastes.length})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof PasteIntelError ? error.status : 500;
      const code =
        error instanceof PasteIntelError ? error.code : 'PASTE_SEARCH_FAILED';
      const message =
        error instanceof Error ? error.message : 'Pastebin archive search failed.';
      console.error(`[api] POST /api/osint/paste-search failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Infrastructure Pivoting — Favicon Hash (Shodan mmh3 + Censys MD5)
  app.post('/api/osint/favicon-hash', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { domain?: unknown };
    const sanitized = sanitizeFaviconDomain(body.domain);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_DOMAIN',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/favicon-hash received (domain=${sanitized.domain})`,
    );

    try {
      const result = await fetchAndHashFavicon({
        domain: sanitized.domain,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/favicon-hash succeeded (domain=${result.domain}, hash=${result.hash}, md5=${result.md5}, url=${result.faviconUrl})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof FaviconHashError ? error.status : 500;
      const code =
        error instanceof FaviconHashError ? error.code : 'FAVICON_HASH_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Favicon hash calculation failed.';
      console.error(`[api] POST /api/osint/favicon-hash failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Vulnerability Discovery — Subdomain Takeover (Dangling CNAME) check
  app.post('/api/osint/subdomain-takeover', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { subdomain?: unknown };
    const sanitized = sanitizeSubdomainInput(body.subdomain);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_SUBDOMAIN',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/subdomain-takeover received (subdomain=${sanitized.subdomain})`,
    );

    try {
      const result = await runSubdomainTakeoverCheck({
        subdomain: sanitized.subdomain,
        resolveCname: (hostname) => dns.promises.resolveCname(hostname),
        timeoutMs: 6_000,
      });
      console.log(
        `[api] POST /api/osint/subdomain-takeover succeeded (subdomain=${result.subdomain}, cname=${result.cname ?? 'none'}, provider=${result.provider ?? 'none'}, vulnerable=${result.isVulnerable})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof TakeoverCheckError ? error.status : 500;
      const code =
        error instanceof TakeoverCheckError ? error.code : 'TAKEOVER_CHECK_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'Subdomain takeover check failed.';
      console.error(
        `[api] POST /api/osint/subdomain-takeover failed: ${message}`,
      );
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Vulnerability Intelligence — NIST NVD CVE Search endpoint
  app.post('/api/osint/cve-search', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown };
    const sanitized = sanitizeCveQuery(body.query);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/cve-search received (query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const results = await runNvdCveSearch({
        query: sanitized.query,
        resultsPerPage: MAX_CVE_RESULTS,
        timeoutMs: 12_000,
        apiKey: process.env.NVD_API_KEY,
      });
      console.log(
        `[api] POST /api/osint/cve-search succeeded (query=${sanitized.query.slice(0, 80)}, count=${results.length})`,
      );
      res.json(results);
    } catch (error) {
      const status = error instanceof CveSearchError ? error.status : 500;
      const code =
        error instanceof CveSearchError ? error.code : 'CVE_SEARCH_FAILED';
      const message =
        error instanceof Error ? error.message : 'NIST NVD CVE search failed.';
      console.error(`[api] POST /api/osint/cve-search failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Cloud Infrastructure Intelligence — AWS S3 Bucket Scanner endpoint
  app.post('/api/osint/s3-scan', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { target?: unknown };
    const sanitized = sanitizeS3Target(body.target);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_TARGET',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/s3-scan received (target=${sanitized.target})`,
    );

    try {
      const { buckets } = await runS3BucketScan({
        target: sanitized.target,
        timeoutMs: S3_REQUEST_TIMEOUT_MS,
      });
      console.log(
        `[api] POST /api/osint/s3-scan succeeded (target=${sanitized.target}, found=${buckets.length})`,
      );
      res.json(buckets);
    } catch (error) {
      const status = error instanceof S3ScanError ? error.status : 500;
      const code =
        error instanceof S3ScanError ? error.code : 'S3_SCAN_FAILED';
      const message =
        error instanceof Error ? error.message : 'S3 bucket scan failed.';
      console.error(`[api] POST /api/osint/s3-scan failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Social Intelligence — X / Twitter Syndication endpoint
  app.post('/api/osint/twitter-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { username?: unknown };
    const sanitized = sanitizeTwitterUsername(body.username);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_USERNAME',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/twitter-intel received (username=${sanitized.username})`,
    );

    try {
      const result = await runTwitterSyndicationIntel({
        username: sanitized.username,
        limit: MAX_TWITTER_TWEETS,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/twitter-intel succeeded (username=${result.profile.username}, tweets=${result.tweets.length})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof TwitterIntelError ? error.status : 500;
      const code =
        error instanceof TwitterIntelError ? error.code : 'TWITTER_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'X / Twitter intelligence lookup failed.';
      console.error(`[api] POST /api/osint/twitter-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Malware Distribution Intelligence — URLhaus (abuse.ch) endpoint
  app.post('/api/osint/urlhaus-intel', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown; type?: unknown };
    const sanitized = sanitizeUrlhausQuery(body.query, body.type);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/urlhaus-intel received (type=${sanitized.type}, query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const result = await runUrlhausIntel({
        query: sanitized.query,
        type: sanitized.type,
        timeoutMs: 10_000,
        authKey: process.env.URLHAUS_AUTH_KEY || process.env.ABUSECH_AUTH_KEY,
      });
      console.log(
        `[api] POST /api/osint/urlhaus-intel succeeded (type=${sanitized.type}, status=${result.queryStatus}, urlCount=${result.urlCount})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof UrlhausIntelError ? error.status : 500;
      const code =
        error instanceof UrlhausIntelError ? error.code : 'URLHAUS_INTEL_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'URLhaus intelligence lookup failed.';
      console.error(`[api] POST /api/osint/urlhaus-intel failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Passive DNS & Domain/IP Reputation — VirusTotal v3 endpoint
  app.post('/api/osint/vt-reputation', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { target?: unknown; type?: unknown };
    const sanitized = sanitizeVtTarget(body.target, body.type);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_TARGET',
      });
      return;
    }

    const { key: vtApiKey, source: vtKeySource } = resolveApiKeyFromHeaderOrEnv(
      req,
      ['x-vt-key', 'x-virustotal-key'],
      'VIRUSTOTAL_API_KEY',
    );
    if (!vtApiKey) {
      res.status(400).json({
        error:
          'VIRUSTOTAL_API_KEY is not configured. Set it in Global Settings → API Keys or add VIRUSTOTAL_API_KEY to .env.',
        code: 'MISSING_VT_API_KEY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/vt-reputation received (type=${sanitized.type}, target=${sanitized.target}, keySource=${vtKeySource})`,
    );

    try {
      const result = await runVtReputationLookup({
        target: sanitized.target,
        type: sanitized.type,
        apiKey: vtApiKey,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/vt-reputation succeeded (target=${result.target}, reputation=${result.reputation}, resolutions=${result.resolutions.length})`,
      );
      res.json(result);
    } catch (error) {
      const status = error instanceof VtReputationError ? error.status : 500;
      const code =
        error instanceof VtReputationError ? error.code : 'VT_LOOKUP_FAILED';
      const message =
        error instanceof Error
          ? error.message
          : 'VirusTotal reputation lookup failed.';
      console.error(`[api] POST /api/osint/vt-reputation failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Localized Bangladesh Classifieds OSINT — Bikroy Search endpoint
  app.post('/api/osint/bikroy-search', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown };
    const sanitized = sanitizeBikroyQuery(body.query);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/bikroy-search received (query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const listings = await runBikroySearch({
        query: sanitized.query,
        limit: MAX_BIKROY_RESULTS,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/bikroy-search succeeded (query=${sanitized.query.slice(0, 80)}, count=${listings.length})`,
      );
      res.json(listings);
    } catch (error) {
      const status = error instanceof BikroySearchError ? error.status : 500;
      const code =
        error instanceof BikroySearchError ? error.code : 'BIKROY_SEARCH_FAILED';
      const message =
        error instanceof Error ? error.message : 'Bikroy search failed.';
      console.error(`[api] POST /api/osint/bikroy-search failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Localized Bangladesh Employment OSINT — BDJobs Search endpoint
  app.post('/api/osint/bdjobs-search', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown };
    const sanitized = sanitizeBdjobsQuery(body.query);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/bdjobs-search received (query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const listings = await runBdjobsSearch({
        query: sanitized.query,
        limit: MAX_BDJOBS_RESULTS,
        timeoutMs: 10_000,
      });
      console.log(
        `[api] POST /api/osint/bdjobs-search succeeded (query=${sanitized.query.slice(0, 80)}, count=${listings.length})`,
      );
      res.json(listings);
    } catch (error) {
      const status = error instanceof BdjobsSearchError ? error.status : 500;
      const code =
        error instanceof BdjobsSearchError ? error.code : 'BDJOBS_SEARCH_FAILED';
      const message =
        error instanceof Error ? error.message : 'BDJobs search failed.';
      console.error(`[api] POST /api/osint/bdjobs-search failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Telegram Global Search endpoint via GramJS MTProto user session
  app.post('/api/osint/telegram-global', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as { query?: unknown };
    const telegramApiId =
      extractCustomHeaderKey(req, 'x-telegram-api-id') ||
      readServerEnvKey('TELEGRAM_API_ID');
    const telegramApiHash =
      extractCustomHeaderKey(req, 'x-telegram-api-hash') ||
      readServerEnvKey('TELEGRAM_API_HASH');
    const telegramSession =
      extractCustomHeaderKey(req, 'x-telegram-session') ||
      readServerEnvKey('TELEGRAM_SESSION');

    if (!telegramApiId || !telegramApiHash || !telegramSession) {
      res.status(400).json({
        error: MISSING_TELEGRAM_CREDENTIALS_MESSAGE,
        code: 'MISSING_TELEGRAM_CREDENTIALS',
      });
      return;
    }

    const sanitized = sanitizeTelegramGlobalQuery(body.query);
    if (!sanitized.valid) {
      res.status(400).json({
        error: sanitized.error,
        code: 'INVALID_QUERY',
      });
      return;
    }

    console.log(
      `[api] POST /api/osint/telegram-global received (query=${sanitized.query.slice(0, 120)})`,
    );

    try {
      const results = await runTelegramGlobalSearch({
        query: sanitized.query,
        apiId: telegramApiId,
        apiHash: telegramApiHash,
        session: telegramSession,
        limit: MAX_TELEGRAM_GLOBAL_RESULTS,
        timeoutMs: 15_000,
      });
      console.log(
        `[api] POST /api/osint/telegram-global succeeded (query=${sanitized.query.slice(0, 80)}, count=${results.length})`,
      );
      res.json(results);
    } catch (error) {
      const status =
        error instanceof TelegramGlobalSearchError ? error.status : 500;
      const code =
        error instanceof TelegramGlobalSearchError
          ? error.code
          : 'TELEGRAM_SEARCH_FAILED';
      const retryAfterSeconds =
        error instanceof TelegramGlobalSearchError
          ? error.retryAfterSeconds
          : undefined;
      const message =
        error instanceof Error
          ? error.message
          : 'Telegram global search failed.';
      console.error(`[api] POST /api/osint/telegram-global failed: ${message}`);
      res.status(status).json({
        error: message,
        code,
        ...(retryAfterSeconds !== undefined ? { retryAfterSeconds } : {}),
      });
    }
  });

  // Server-side Probabilistic Geolocation — Overpass QL spatial intersection endpoint
  app.post('/api/geo/overpass', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as {
      features?: unknown;
      bbox?: unknown;
      country_hint?: unknown;
    };

    const parsedFeatures = parseOverpassFeaturesInput(body.features ?? body);
    if (parsedFeatures.features.length === 0) {
      res.status(400).json({
        error:
          'Provide at least one physical feature (e.g., { "features": ["arched bridge", "river"] }).',
        code: 'EMPTY_FEATURES',
      });
      return;
    }

    const bboxCheck = parseBoundingBoxInput(body.bbox);
    if (!bboxCheck.valid) {
      res.status(400).json({
        error: bboxCheck.error,
        code: 'INVALID_BBOX',
      });
      return;
    }

    console.log(
      `[api] POST /api/geo/overpass received (features=${JSON.stringify(parsedFeatures.features.slice(0, 6))}, bbox=${JSON.stringify(bboxCheck.bbox)})`,
    );

    try {
      const candidates = await executeOverpassSearch({
        features: parsedFeatures.features,
        bbox: bboxCheck.bbox,
        maxResults: MAX_OVERPASS_RESULTS,
        timeoutMs: 20_000,
      });
      console.log(
        `[api] POST /api/geo/overpass succeeded (count=${candidates.length})`,
      );
      res.json(candidates);
    } catch (error) {
      const status = error instanceof OverpassGeoError ? error.status : 500;
      const code =
        error instanceof OverpassGeoError ? error.code : 'OVERPASS_QUERY_FAILED';
      const message =
        error instanceof Error ? error.message : 'Overpass spatial search failed.';
      console.error(`[api] POST /api/geo/overpass failed: ${message}`);
      res.status(status).json({ error: message, code });
    }
  });

  // Server-side Target / Suspect Composite Image Generation endpoint (Google Imagen 3 & OpenAI DALL-E 3)
  app.post('/api/image/generate', largeJsonParser, async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as ImageGenerateBody;
    const rawPrompt =
      typeof body.prompt === 'string' ? body.prompt.trim() : '';

    if (!rawPrompt) {
      res.status(400).json({ error: 'prompt is required.' });
      return;
    }

    const customBaseUrl =
      typeof body.baseUrl === 'string'
        ? body.baseUrl.trim().replace(/\/+$/, '')
        : '';
    if (customBaseUrl && !isValidHttpUrl(customBaseUrl)) {
      res.status(400).json({
        error: 'baseUrl must be a valid http:// or https:// URL.',
      });
      return;
    }
    const customProviderType: CustomProviderType | undefined = customBaseUrl
      ? body.providerType === 'anthropic'
        ? 'anthropic'
        : 'openai'
      : undefined;

    const providerId: LlmProviderId =
      body.provider && LLM_PROVIDERS.some((p) => p.id === body.provider)
        ? body.provider
        : 'google';
    const inlineImages = sanitizeInlineImages(body.images);
    const requestApiKey = extractRequestApiKey(req, body.apiKey);
    const envVarName =
      customBaseUrl || providerId === 'openai'
        ? 'OPENAI_API_KEY'
        : 'GEMINI_API_KEY';

    if (customBaseUrl && customProviderType === 'anthropic') {
      res.status(400).json({
        error:
          'Anthropic providers do not expose a native image generation endpoint. Select an OpenAI-compatible image provider in Global Settings.',
      });
      return;
    }

    if (
      customBaseUrl &&
      requiresCallerKeyForCustomBaseUrl({
        baseUrl: customBaseUrl,
        providerOrEnvVar: envVarName,
        requestApiKey,
      })
    ) {
      res.status(400).json({
        error: API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL_ERROR,
      });
      return;
    }

    const keySource = getKeySourceLabel(
      requestApiKey,
      envVarName,
      customBaseUrl || undefined,
    );

    console.log(
      `[api] POST /api/image/generate received (provider=${customBaseUrl ? `custom:${customProviderType}` : providerId}, baseUrl=${customBaseUrl || 'default'}, keySource=${keySource}, refImages=${inlineImages.length}, promptChars=${rawPrompt.length})`,
    );

    if (providerId === 'openai' || (customBaseUrl && customProviderType === 'openai')) {
      const openAiKey =
        resolveEffectiveApiKey(
          requestApiKey,
          'OPENAI_API_KEY',
          customBaseUrl || undefined,
        ) || '';
      if (!openAiKey && !(customBaseUrl && isLocalLoopbackUrl(customBaseUrl))) {
        console.error('[api] POST /api/image/generate rejected (401 MISSING_API_KEY for openai)');
        res.status(401).json({
          error: MISSING_API_KEY_MESSAGE,
          code: MISSING_API_KEY_CODE,
        });
        return;
      }

      try {
        const requestedModel =
          typeof body.model === 'string' && body.model.trim()
            ? body.model.trim()
            : DALLE_MODEL_ID;
        const dalleSpec = buildOpenAiDalleRequest({
          apiKey: openAiKey,
          prompt: rawPrompt,
          baseUrl: customBaseUrl || undefined,
          model: customBaseUrl ? requestedModel : DALLE_MODEL_ID,
        });
        const upstreamRes = await fetchWithTimeout(
          dalleSpec.url,
          {
            method: 'POST',
            headers: dalleSpec.headers,
            body: JSON.stringify(dalleSpec.body),
          },
          AI_REQUEST_TIMEOUT_MS,
          customBaseUrl ? 'Custom Image Provider' : 'OpenAI DALL-E 3',
        );
        const json = (await upstreamRes.json().catch(() => null)) as unknown;
        if (!upstreamRes.ok) {
          throw new Error(readApiErrorMessage(json, upstreamRes.status));
        }

        const imageUrl = extractOpenAiDalleImageUrl(json);
        if (!imageUrl) {
          throw new Error('Image generation API returned an empty image payload.');
        }

        console.log(
          `[api] POST /api/image/generate succeeded (provider=${customBaseUrl ? 'custom' : 'openai'}, model=${dalleSpec.body.model})`,
        );
        res.json({
          imageUrl,
          model: dalleSpec.body.model,
          provider: customBaseUrl ? 'custom' : 'openai',
        });
      } catch (error) {
        const formatted = formatServerProviderError(
          customBaseUrl ? 'Custom Image Provider' : 'OpenAI DALL-E 3',
          'OPENAI_API_KEY',
          error,
        );
        console.error(
          `[api] POST /api/image/generate failed (provider=${customBaseUrl ? 'custom' : 'openai'}, status=${formatted.status}): ${formatted.message}`,
        );
        res.status(formatted.status).json({
          error: formatted.message,
          ...(formatted.code ? { code: formatted.code } : {}),
        });
      }
      return;
    }

    if (providerId !== 'google') {
      res.status(400).json({
        error: `${getProviderMeta(providerId).name} does not expose a native image generation endpoint. Select Google (Imagen 3) or OpenAI (DALL-E 3) in Dashboard Settings.`,
      });
      return;
    }

    // Provider is Google: Call Imagen REST API directly via raw fetch() (bypasses @google/genai SDK)
    const geminiKey = resolveEffectiveApiKey(requestApiKey, 'GEMINI_API_KEY');
    if (!geminiKey) {
      console.error('[api] POST /api/image/generate rejected (401 MISSING_API_KEY for google)');
      res.status(401).json({
        error: MISSING_API_KEY_MESSAGE,
        code: MISSING_API_KEY_CODE,
      });
      return;
    }

    try {
      let finalPrompt = rawPrompt;

      // If connected ImageNodes were passed, optionally extract brief visual traits via raw Gemini REST (capped at 10s)
      if (inlineImages.length > 0) {
        try {
          const visionResult = await callGeminiRestGenerateContent({
            apiKey: geminiKey,
            model: DEFAULT_GEMINI_MODEL,
            promptText:
              'Summarize the key physical subject, attire, and facial/structural traits visible in this reference frame in 2 concise sentences for a forensic composite.',
            images: inlineImages,
            timeoutMs: 10_000,
          });
          if (visionResult.text) {
            finalPrompt = `${rawPrompt} | Visual Traits from Connected ImageNode: ${visionResult.text}`;
          }
        } catch (visionErr) {
          console.warn(
            `[api] POST /api/image/generate vision enrichment skipped: ${describeErrorCause(visionErr)}`,
          );
        }
      }

      const { base64Bytes, modelUsed } = await callGoogleImagenRest({
        apiKey: geminiKey,
        prompt: finalPrompt,
        timeoutMs: AI_REQUEST_TIMEOUT_MS,
      });

      console.log(
        `[api] POST /api/image/generate succeeded (provider=google, model=${modelUsed})`,
      );
      res.json({
        imageUrl: `data:image/jpeg;base64,${base64Bytes}`,
        model: modelUsed,
        provider: 'google',
      });
    } catch (error) {
      const formatted = formatServerProviderError(
        'Google Imagen',
        'GEMINI_API_KEY',
        error,
      );
      console.error(
        `[api] POST /api/image/generate failed (provider=google, status=${formatted.status}): ${formatted.message}`,
      );
      res.status(formatted.status).json({
        error: formatted.message,
        ...(formatted.code ? { code: formatted.code } : {}),
      });
    }
  });

  // ---------------------------------------------------------------------------
  // Local Filesystem Project Persistence (/data/<project_id>.json)
  // ---------------------------------------------------------------------------
  const serverDir = path.dirname(fileURLToPath(import.meta.url));
  const dataDir = process.env.TRACE_DATA_DIR?.trim()
    ? path.resolve(process.env.TRACE_DATA_DIR.trim())
    : path.resolve(serverDir, 'data');

  fs.mkdirSync(dataDir, { recursive: true });

  const PROJECT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

  function resolveSafeProjectFilePath(projectId: string): string | null {
    if (!PROJECT_ID_RE.test(projectId) || projectId.includes('..')) {
      return null;
    }
    const candidate = path.resolve(dataDir, `${projectId}.json`);
    if (!candidate.startsWith(dataDir + path.sep)) {
      return null;
    }
    return candidate;
  }

  // Save a project JSON payload to /data/<project_id>.json
  app.post('/api/projects/save', largeJsonParser, async (req: Request, res: Response) => {
    const rawBody = (req.body ?? {}) as Record<string, unknown>;
    const payload =
      rawBody.project && typeof rawBody.project === 'object'
        ? (rawBody.project as Record<string, unknown>)
        : rawBody;

    const projectId =
      typeof payload.id === 'string' ? payload.id.trim() : '';
    const filePath = resolveSafeProjectFilePath(projectId);
    if (!filePath) {
      res.status(400).json({
        error:
          'A valid project "id" is required (alphanumeric, ".", "_", "-", max 128 chars).',
      });
      return;
    }

    const name =
      typeof payload.name === 'string' && payload.name.trim()
        ? payload.name.trim()
        : 'Untitled Project';
    const createdAt =
      typeof payload.createdAt === 'string' && payload.createdAt.trim()
        ? payload.createdAt.trim()
        : new Date().toISOString();
    const updatedAt = new Date().toISOString();
    const nodes = Array.isArray(payload.nodes) ? payload.nodes : [];
    const edges = Array.isArray(payload.edges) ? payload.edges : [];
    const nodeCounter =
      typeof payload.nodeCounter === 'number' &&
      Number.isFinite(payload.nodeCounter) &&
      payload.nodeCounter >= 1
        ? payload.nodeCounter
        : Math.max(nodes.length + 1, 1);

    const projectRecord = {
      id: projectId,
      name,
      createdAt,
      updatedAt,
      nodes,
      edges,
      nodeCounter,
    };

    try {
      await fsp.mkdir(dataDir, { recursive: true });
      const tmpPath = `${filePath}.${crypto.randomUUID()}.tmp`;
      await fsp.writeFile(
        tmpPath,
        JSON.stringify(projectRecord, null, 2),
        'utf8',
      );
      await fsp.rename(tmpPath, filePath);

      res.json({
        ok: true,
        id: projectId,
        name,
        createdAt,
        updatedAt,
        nodeCount: nodes.length,
        edgeCount: edges.length,
      });
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to save project file on server.';
      res.status(500).json({ error: message });
    }
  });

  // List all saved project JSON files in /data (IDs, names, and metadata)
  app.get('/api/projects', async (_req: Request, res: Response) => {
    try {
      await fsp.mkdir(dataDir, { recursive: true });
      const entries = await fsp.readdir(dataDir, { withFileTypes: true });
      const jsonFiles = entries.filter(
        (entry) => entry.isFile() && entry.name.endsWith('.json'),
      );

      const summaries: Array<{
        id: string;
        name: string;
        createdAt: string;
        updatedAt: string;
        nodeCount: number;
        edgeCount: number;
      }> = [];

      for (const file of jsonFiles) {
        const filePath = path.join(dataDir, file.name);
        try {
          const raw = await fsp.readFile(filePath, 'utf8');
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          const fallbackId = file.name.slice(0, -'.json'.length);
          const id =
            typeof parsed.id === 'string' && parsed.id.trim()
              ? parsed.id.trim()
              : fallbackId;
          const name =
            typeof parsed.name === 'string' && parsed.name.trim()
              ? parsed.name.trim()
              : 'Untitled Project';
          const stat = await fsp.stat(filePath);
          const createdAt =
            typeof parsed.createdAt === 'string' && parsed.createdAt.trim()
              ? parsed.createdAt.trim()
              : stat.birthtime.toISOString();
          const updatedAt =
            typeof parsed.updatedAt === 'string' && parsed.updatedAt.trim()
              ? parsed.updatedAt.trim()
              : stat.mtime.toISOString();
          const nodeCount = Array.isArray(parsed.nodes) ? parsed.nodes.length : 0;
          const edgeCount = Array.isArray(parsed.edges) ? parsed.edges.length : 0;

          summaries.push({
            id,
            name,
            createdAt,
            updatedAt,
            nodeCount,
            edgeCount,
          });
        } catch {
          // Skip malformed or transient JSON files
        }
      }

      summaries.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
      res.json({ projects: summaries });
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to list saved projects.';
      res.status(500).json({ error: message });
    }
  });

  // Load a specific project JSON from /data/<id>.json
  app.get('/api/projects/:id', async (req: Request, res: Response) => {
    const projectId =
      typeof req.params.id === 'string' ? req.params.id.trim() : '';
    const filePath = resolveSafeProjectFilePath(projectId);
    if (!filePath) {
      res.status(400).json({ error: 'Invalid project ID.' });
      return;
    }

    try {
      const raw = await fsp.readFile(filePath, 'utf8');
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      res.json(parsed);
    } catch (error) {
      const errCode = (error as NodeJS.ErrnoException | null)?.code;
      if (errCode === 'ENOENT') {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to read project file.';
      res.status(500).json({ error: message });
    }
  });

  // Delete a saved project JSON from /data/<id>.json
  app.delete('/api/projects/:id', async (req: Request, res: Response) => {
    const projectId =
      typeof req.params.id === 'string' ? req.params.id.trim() : '';
    const filePath = resolveSafeProjectFilePath(projectId);
    if (!filePath) {
      res.status(400).json({ error: 'Invalid project ID.' });
      return;
    }

    try {
      await fsp.unlink(filePath);
      res.json({ ok: true, id: projectId });
    } catch (error) {
      const errCode = (error as NodeJS.ErrnoException | null)?.code;
      if (errCode === 'ENOENT') {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to delete project file.';
      res.status(500).json({ error: message });
    }
  });

  const httpServer = http.createServer(app);

  // Mobile companion sync relay on /sync (PIN-authenticated; coexists with Vite HMR via noServer upgrade routing)
  const wss = new WebSocketServer({ noServer: true });
  const authenticatedClients = new Set<WebSocket>();

  wss.on('connection', (ws, req) => {
    const peer = req.socket.remoteAddress;
    const initialLock = pinAttemptTracker.isLockedOut(peer);
    if (initialLock.locked) {
      const waitSec = Math.max(1, Math.ceil(initialLock.retryAfterMs / 1000));
      console.warn(
        `[ws] rejected locked-out client from ${peer} (${waitSec}s remaining)`,
      );
      ws.close(
        WS_CLOSE_UNAUTHORIZED,
        `Unauthorized: too many failed PIN attempts. Try again in ${waitSec}s`,
      );
      return;
    }

    console.log(`[ws] pending client connected from ${peer} (awaiting PIN auth)`);

    const authTimer = setTimeout(() => {
      if (!authenticatedClients.has(ws) && ws.readyState === WebSocket.OPEN) {
        console.warn(`[ws] closing unauthenticated client from ${peer} (auth timeout)`);
        ws.close(WS_CLOSE_UNAUTHORIZED, 'Unauthorized: authentication timeout');
      }
    }, WS_AUTH_TIMEOUT_MS);

    ws.on('message', (data, isBinary) => {
      if (!authenticatedClients.has(ws)) {
        clearTimeout(authTimer);
        if (isBinary) {
          console.warn(`[ws] rejected binary pre-auth payload from ${peer}`);
          ws.close(WS_CLOSE_UNAUTHORIZED, 'Unauthorized: PIN authentication required');
          return;
        }

        const lockCheck = pinAttemptTracker.isLockedOut(peer);
        if (lockCheck.locked) {
          const waitSec = Math.max(1, Math.ceil(lockCheck.retryAfterMs / 1000));
          console.warn(`[ws] rejected locked-out client from ${peer} (${waitSec}s remaining)`);
          ws.close(
            WS_CLOSE_UNAUTHORIZED,
            `Unauthorized: too many failed PIN attempts. Try again in ${waitSec}s`,
          );
          return;
        }

        let parsed: unknown;
        try {
          parsed = JSON.parse(data.toString('utf8'));
        } catch {
          parsed = null;
        }

        const record =
          parsed && typeof parsed === 'object'
            ? (parsed as Record<string, unknown>)
            : null;
        const candidatePin =
          record && record.type === 'auth' && typeof record.pin === 'string'
            ? record.pin.trim()
            : '';

        if (!candidatePin || !isValidPinMatch(candidatePin, wsPin)) {
          const outcome = pinAttemptTracker.recordFailure(peer);
          if (outcome.locked) {
            const waitSec = Math.max(1, Math.ceil(outcome.retryAfterMs / 1000));
            console.warn(
              `[ws] locked out client ${peer} for ${waitSec}s after ${outcome.failures} failed PIN attempts`,
            );
            ws.close(
              WS_CLOSE_UNAUTHORIZED,
              `Unauthorized: too many failed PIN attempts. Locked out for ${waitSec}s`,
            );
            return;
          }
          console.warn(
            `[ws] rejected unauthorized client from ${peer} (invalid or missing PIN, failure ${outcome.failures}/5)`,
          );
          ws.close(WS_CLOSE_UNAUTHORIZED, 'Unauthorized: invalid or missing PIN');
          return;
        }

        pinAttemptTracker.recordSuccess(peer);
        authenticatedClients.add(ws);
        ws.send(JSON.stringify({ type: 'auth_ok' }));
        console.log(
          `[ws] client authenticated from ${peer} (authenticated: ${authenticatedClients.size})`,
        );
        return;
      }

      let relayed = 0;
      for (const client of authenticatedClients) {
        if (client !== ws && client.readyState === WebSocket.OPEN) {
          client.send(data, { binary: isBinary });
          relayed++;
        }
      }
      const byteLen = Buffer.isBuffer(data)
        ? data.length
        : Array.isArray(data)
          ? data.reduce((sum, b) => sum + b.length, 0)
          : (data as ArrayBuffer).byteLength;
      console.log(
        `[ws] relayed ${isBinary ? 'binary' : 'text'} message (${byteLen} bytes) to ${relayed} authenticated client(s)`,
      );
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      authenticatedClients.delete(ws);
      console.log(
        `[ws] client disconnected (authenticated: ${authenticatedClients.size})`,
      );
    });
    ws.on('error', (err) => console.error('[ws] error:', err.message));
  });

  const distPath = path.resolve(serverDir, 'dist');
  const mobileDistPath = path.resolve(serverDir, 'mobile', 'dist');

  // Serve the built Mobile Companion App at /mobile
  app.use('/mobile', express.static(mobileDistPath));
  app.get(['/mobile', '/mobile/*'], (_req: Request, res: Response) => {
    res.sendFile(path.join(mobileDistPath, 'index.html'));
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true' ? { server: httpServer } : false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  httpServer.on('upgrade', (req, socket, head) => {
    const protocol = req.headers['sec-websocket-protocol'];
    // Let Vite HMR handle its own WebSocket upgrades without interference.
    if (typeof protocol === 'string' && protocol.includes('vite-hmr')) {
      return;
    }

    const pathname = new URL(req.url || '/', 'http://localhost').pathname;
    if (pathname === '/sync') {
      const originHeader = req.headers.origin;
      if (
        !isAllowedWsOrigin(originHeader, {
          configuredHost: host,
          lanIps: configuredLanIps,
          allowedOrigins,
        })
      ) {
        console.warn(
          `[ws] rejected /sync upgrade with untrusted Origin="${originHeader}" from ${req.socket.remoteAddress}`,
        );
        socket.write(
          'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nForbidden: untrusted WebSocket Origin\r\n',
        );
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit('connection', ws, req);
      });
      return;
    }

    socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
    socket.destroy();
  });

  httpServer.listen(port, host, () => {
    console.log(`Trace | OSINT Canvas listening on http://${host}:${port}`);
    console.log(`Mobile Companion App available at http://${host}:${port}/mobile`);
    console.log(`WebSocket sync endpoint: ws://${host}:${port}/sync`);
    console.log(`🔒 WebSocket PIN: ${wsPin}`);
    console.log(`Projects data directory: ${dataDir}`);
    console.log(`CORS origins: ${allowedOrigins.join(', ')}`);
    console.log(
      `OSINT pivot engine: native fetch (${OSINT_PLATFORMS.length} platforms, ${osintTimeoutMs}ms timeout)`,
    );
  });
}

void startServer();
