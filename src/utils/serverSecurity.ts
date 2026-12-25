import crypto from 'node:crypto';
import os from 'node:os';
import type { NextFunction, Request, Response } from 'express';

export const PIN_MAX_FAILURES = 5;
export const PIN_LOCKOUT_MS = 60_000;
export const DEFAULT_RATE_LIMIT_MAX = 5;
export const DEFAULT_RATE_LIMIT_WINDOW_MS = 60_000;

export const LARGE_JSON_BODY_LIMIT = '50mb';
export const DEFAULT_JSON_BODY_LIMIT = '1mb';

export const LARGE_BODY_ROUTES = new Set<string>([
  '/api/osint/doc-meta',
  '/api/osint/image-meta',
  '/api/projects/save',
  '/api/llm/generate',
  '/api/llm/complete',
  '/api/image/generate',
]);

/**
 * Normalizes a socket remote address by stripping IPv4-mapped IPv6 prefixes (`::ffff:`)
 * and surrounding brackets so IP-based rate limits and lockouts key consistently.
 */
export function normalizeClientIp(address?: string | null): string {
  if (!address) return 'unknown';
  const trimmed = address.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!trimmed) return 'unknown';
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice('::ffff:'.length);
  }
  return trimmed;
}

/**
 * Returns true if the socket remote address is a local loopback address
 * (`127.0.0.1`, `::1`, or `::ffff:127.0.0.1`).
 */
export function isLoopbackAddress(address?: string | null): boolean {
  if (!address) return false;
  const normalized = normalizeClientIp(address);
  return normalized === '127.0.0.1' || normalized === '::1';
}

/**
 * Constant-time PIN comparison to prevent timing side-channels.
 */
export function isValidPinMatch(candidate: string, expected: string): boolean {
  const a = Buffer.from(candidate, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Returns all non-internal IPv4/IPv6 addresses assigned to local network interfaces
 * (used as allowed LAN origins when HOST is 0.0.0.0 / :: or unconfigured).
 */
export function getLocalLanAddresses(): string[] {
  const addresses = new Set<string>();
  try {
    const interfaces = os.networkInterfaces();
    for (const entries of Object.values(interfaces)) {
      if (!entries) continue;
      for (const entry of entries) {
        if (!entry.internal && entry.address) {
          addresses.add(normalizeClientIp(entry.address));
        }
      }
    }
  } catch {
    // Ignore OS interface enumeration errors
  }
  return Array.from(addresses);
}

export interface WsOriginValidationOptions {
  /** Configured server HOST (e.g. '127.0.0.1', '0.0.0.0', or a specific LAN IP). */
  configuredHost?: string;
  /** Optional explicit LAN IP allowlist (e.g. from env LAN_IP or os.networkInterfaces()). */
  lanIps?: string[];
  /** Optional explicit CORS_ORIGINS allowlist. */
  allowedOrigins?: string[];
}

/**
 * Validates the `Origin` header on `/sync` WebSocket upgrade requests.
 * - Missing/empty Origin header is allowed (native mobile clients, curl, CLI).
 * - Present Origin must be http(s) and its hostname must match localhost, 127.0.0.1, ::1,
 *   the configured LAN IP (or local LAN interface IP when bound to 0.0.0.0/::), or an explicit
 *   entry in `allowedOrigins`.
 */
export function isAllowedWsOrigin(
  originHeader: string | undefined,
  options: WsOriginValidationOptions = {},
): boolean {
  if (!originHeader || !originHeader.trim()) {
    return true;
  }

  const trimmedOrigin = originHeader.trim();
  if (
    options.allowedOrigins &&
    options.allowedOrigins.some(
      (allowed) => allowed.trim().toLowerCase() === trimmedOrigin.toLowerCase(),
    )
  ) {
    return true;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmedOrigin);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return false;
  }

  const originHost = normalizeClientIp(parsed.hostname);
  if (
    originHost === 'localhost' ||
    originHost === '127.0.0.1' ||
    originHost === '::1'
  ) {
    return true;
  }

  const allowedHosts = new Set<string>();
  const configuredHost = options.configuredHost?.trim();
  if (
    configuredHost &&
    configuredHost !== '0.0.0.0' &&
    configuredHost !== '::'
  ) {
    allowedHosts.add(normalizeClientIp(configuredHost));
  }

  if (options.lanIps) {
    for (const ip of options.lanIps) {
      if (ip.trim()) {
        allowedHosts.add(normalizeClientIp(ip));
      }
    }
  }

  return allowedHosts.has(originHost);
}

interface PinFailureState {
  failures: number;
  lockedUntil: number;
}

/**
 * Tracks failed PIN authentication attempts per client IP and enforces a temporary
 * lockout after `maxFailures` consecutive failed attempts.
 */
export class PinAttemptTracker {
  private readonly maxFailures: number;
  private readonly lockoutMs: number;
  private readonly entries = new Map<string, PinFailureState>();

  constructor(
    maxFailures = PIN_MAX_FAILURES,
    lockoutMs = PIN_LOCKOUT_MS,
  ) {
    this.maxFailures = maxFailures;
    this.lockoutMs = lockoutMs;
  }

  isLockedOut(
    rawIp: string | undefined,
    now = Date.now(),
  ): { locked: boolean; retryAfterMs: number } {
    const ip = normalizeClientIp(rawIp);
    const entry = this.entries.get(ip);
    if (!entry) {
      return { locked: false, retryAfterMs: 0 };
    }
    if (entry.lockedUntil > now) {
      return { locked: true, retryAfterMs: entry.lockedUntil - now };
    }
    if (entry.lockedUntil > 0 && entry.lockedUntil <= now) {
      this.entries.delete(ip);
    }
    return { locked: false, retryAfterMs: 0 };
  }

  recordFailure(
    rawIp: string | undefined,
    now = Date.now(),
  ): { failures: number; locked: boolean; retryAfterMs: number } {
    const ip = normalizeClientIp(rawIp);
    const current = this.entries.get(ip);

    if (current && current.lockedUntil > now) {
      return {
        failures: current.failures,
        locked: true,
        retryAfterMs: current.lockedUntil - now,
      };
    }

    const nextFailures =
      current && current.lockedUntil === 0 ? current.failures + 1 : 1;

    if (nextFailures >= this.maxFailures) {
      const lockedUntil = now + this.lockoutMs;
      this.entries.set(ip, { failures: nextFailures, lockedUntil });
      return {
        failures: nextFailures,
        locked: true,
        retryAfterMs: this.lockoutMs,
      };
    }

    this.entries.set(ip, { failures: nextFailures, lockedUntil: 0 });
    return {
      failures: nextFailures,
      locked: false,
      retryAfterMs: 0,
    };
  }

  recordSuccess(rawIp: string | undefined): void {
    const ip = normalizeClientIp(rawIp);
    this.entries.delete(ip);
  }
}

/**
 * Express middleware that requires header `X-Trace-Pin` matching `wsPin` for all
 * non-loopback requests. Loopback callers (`127.0.0.1`, `::1`, `::ffff:127.0.0.1`)
 * and CORS preflight `OPTIONS` requests are exempt.
 */
export function createNonLoopbackPinMiddleware(params: {
  expectedPin: string;
  pinAttemptTracker: PinAttemptTracker;
}) {
  const { expectedPin, pinAttemptTracker } = params;

  return function requireNonLoopbackPin(
    req: Request,
    res: Response,
    next: NextFunction,
  ): void {
    if (req.method === 'OPTIONS') {
      next();
      return;
    }

    const remoteAddress = req.socket?.remoteAddress;
    if (isLoopbackAddress(remoteAddress)) {
      next();
      return;
    }

    const lockState = pinAttemptTracker.isLockedOut(remoteAddress);
    if (lockState.locked) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil(lockState.retryAfterMs / 1000),
      );
      res.setHeader('Retry-After', String(retryAfterSeconds));
      res.status(401).json({
        error: `Too many failed PIN attempts. Try again in ${retryAfterSeconds}s.`,
        code: 'PIN_LOCKED_OUT',
        retryAfterSeconds,
      });
      return;
    }

    const rawHeader = req.headers['x-trace-pin'];
    const candidatePin = (
      Array.isArray(rawHeader) ? rawHeader[0] : rawHeader ?? ''
    ).trim();

    if (!candidatePin || !isValidPinMatch(candidatePin, expectedPin)) {
      const outcome = pinAttemptTracker.recordFailure(remoteAddress);
      if (outcome.locked) {
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil(outcome.retryAfterMs / 1000),
        );
        res.setHeader('Retry-After', String(retryAfterSeconds));
        res.status(401).json({
          error: `Too many failed PIN attempts. Locked out for ${retryAfterSeconds}s.`,
          code: 'PIN_LOCKED_OUT',
          retryAfterSeconds,
        });
        return;
      }

      res.status(401).json({
        error:
          'Unauthorized: valid X-Trace-Pin header is required for non-loopback API access.',
        code: 'INVALID_TRACE_PIN',
      });
      return;
    }

    pinAttemptTracker.recordSuccess(remoteAddress);
    next();
  };
}

/**
 * Simple in-memory per-IP sliding-window rate limiter returning HTTP 429 JSON
 * when `maxRequests` within `windowMs` is exceeded.
 */
export class IpRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly hits = new Map<string, number[]>();

  constructor(
    maxRequests = DEFAULT_RATE_LIMIT_MAX,
    windowMs = DEFAULT_RATE_LIMIT_WINDOW_MS,
  ) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  check(
    rawIp: string | undefined,
    now = Date.now(),
  ): { allowed: boolean; remaining: number; retryAfterMs: number } {
    const ip = normalizeClientIp(rawIp);
    const cutoff = now - this.windowMs;
    const timestamps = (this.hits.get(ip) ?? []).filter((ts) => ts > cutoff);

    if (timestamps.length >= this.maxRequests) {
      const oldest = timestamps[0] ?? now;
      const retryAfterMs = Math.max(1, oldest + this.windowMs - now);
      this.hits.set(ip, timestamps);
      return { allowed: false, remaining: 0, retryAfterMs };
    }

    timestamps.push(now);
    this.hits.set(ip, timestamps);

    // Opportunistic pruning when map grows large
    if (this.hits.size > 500) {
      for (const [key, list] of this.hits.entries()) {
        const active = list.filter((ts) => ts > cutoff);
        if (active.length === 0) {
          this.hits.delete(key);
        } else {
          this.hits.set(key, active);
        }
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - timestamps.length),
      retryAfterMs: 0,
    };
  }
}

export function createIpRateLimitMiddleware(options?: {
  maxRequests?: number;
  windowMs?: number;
  label?: string;
}) {
  const maxRequests = options?.maxRequests ?? DEFAULT_RATE_LIMIT_MAX;
  const windowMs = options?.windowMs ?? DEFAULT_RATE_LIMIT_WINDOW_MS;
  const label = options?.label ?? 'this endpoint';
  const limiter = new IpRateLimiter(maxRequests, windowMs);

  return function ipRateLimitMiddleware(
    req: Request,
    res: Response,
    next: NextFunction,
  ): void {
    const result = limiter.check(req.socket?.remoteAddress);
    if (!result.allowed) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil(result.retryAfterMs / 1000),
      );
      res.setHeader('Retry-After', String(retryAfterSeconds));
      res.status(429).json({
        error: `Rate limit exceeded for ${label}. Maximum ${maxRequests} requests per minute per IP.`,
        code: 'RATE_LIMIT_EXCEEDED',
        retryAfterSeconds,
      });
      return;
    }
    next();
  };
}

/**
 * Sets baseline defensive HTTP security headers on every response.
 */
export function securityHeadersMiddleware(
  _req: Request,
  res: Response,
  next: NextFunction,
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
}

export const API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL_ERROR =
  'API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL';

/**
 * Returns true when a baseUrl points to a loopback address (localhost, 127.0.0.1, ::1, 0.0.0.0).
 * Server-side env keys MUST NEVER be attached to loopback baseUrls (e.g. local Ollama).
 */
export function isLoopbackBaseUrl(rawUrl?: string | null): boolean {
  if (!rawUrl || !rawUrl.trim()) return false;
  try {
    const parsed = new URL(rawUrl.trim());
    const host = normalizeClientIp(parsed.hostname);
    return (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '0.0.0.0'
    );
  } catch {
    return false;
  }
}

/**
 * Checks whether a supplied `baseUrl` matches the known official default host for a provider
 * (or the specific provider corresponding to an env var).
 * - OpenAI: `api.openai.com`
 * - Anthropic: `api.anthropic.com`
 * - Gemini: `generativelanguage.googleapis.com`
 * - OpenRouter: `openrouter.ai`
 * - Modal: `*.modal.run`
 */
export function isKnownDefaultProviderBaseUrl(
  rawUrl?: string | null,
  envVarOrProvider?: string,
): boolean {
  if (!rawUrl || !rawUrl.trim()) return false;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return false;
  }
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const key = (envVarOrProvider ?? '').trim().toUpperCase();

  if (key === 'OPENAI_API_KEY' || key === 'OPENAI') {
    return host === 'api.openai.com';
  }
  if (key === 'ANTHROPIC_API_KEY' || key === 'ANTHROPIC') {
    return host === 'api.anthropic.com';
  }
  if (key === 'GEMINI_API_KEY' || key === 'GOOGLE' || key === 'GEMINI') {
    return host === 'generativelanguage.googleapis.com';
  }
  if (key === 'OPENROUTER_API_KEY' || key === 'OPENROUTER') {
    return host === 'openrouter.ai';
  }
  if (key === 'MODAL_API_KEY' || key === 'MODAL') {
    return host.endsWith('.modal.run') && host.length > '.modal.run'.length;
  }

  return (
    host === 'api.openai.com' ||
    host === 'api.anthropic.com' ||
    host === 'generativelanguage.googleapis.com' ||
    host === 'openrouter.ai' ||
    (host.endsWith('.modal.run') && host.length > '.modal.run'.length)
  );
}

/**
 * Determines whether server-side `.env` API key fallback is permitted for the given `baseUrl`
 * and target env var. Only allowed when `baseUrl` is absent or matches the official default host
 * for that env var, and NEVER for loopback or arbitrary custom URLs.
 */
export function canFallbackToServerEnvKey(
  envVarName: string,
  baseUrl?: string | null,
): boolean {
  const cleanBaseUrl = typeof baseUrl === 'string' ? baseUrl.trim() : '';
  if (!cleanBaseUrl) {
    return true;
  }
  if (isLoopbackBaseUrl(cleanBaseUrl)) {
    return false;
  }
  return isKnownDefaultProviderBaseUrl(cleanBaseUrl, envVarName);
}

/**
 * Returns true if the request supplied a custom non-default, non-loopback `baseUrl`
 * without a caller-provided API key (which must be rejected with HTTP 400
 * `API_KEY_REQUIRED_FOR_CUSTOM_BASE_URL`).
 */
export function requiresCallerKeyForCustomBaseUrl(params: {
  baseUrl?: string | null;
  providerOrEnvVar?: string;
  requestApiKey?: string;
}): boolean {
  const cleanBaseUrl =
    typeof params.baseUrl === 'string' ? params.baseUrl.trim() : '';
  if (!cleanBaseUrl) return false;
  if (isLoopbackBaseUrl(cleanBaseUrl)) return false;
  if (isKnownDefaultProviderBaseUrl(cleanBaseUrl, params.providerOrEnvVar)) {
    return false;
  }
  return !params.requestApiKey || !params.requestApiKey.trim();
}

