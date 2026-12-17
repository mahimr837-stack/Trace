import { createHash } from 'node:crypto';
import rawSherlockData from './sherlockData.json';
import {
  sanitizeIdentityQuery,
  type IdentityAvatarFetchFailure,
  type IdentityQueryType,
  type IdentityScanResponse,
  type IdentityScanSummary,
  type IdentitySearchResultItem,
  type SherlockResultStatus,
} from './identitySearch';
import {
  extractProfilesForFoundSites,
  FACEBOOK_EXTERNAL_HIT_UA,
  type ExtractedSiteProfile,
} from './sherlockExtractors';
import { hashAvatarsForProfiles } from './avatarHash';
import {
  computeIdentityCorrelation,
  type IdentityCorrelationResult,
} from './identityCorrelation';
import type { IntelConfidence, IntelMetadata } from '../types/osint';

export interface SherlockSiteConfig {
  url: string;
  urlMain?: string;
  urlProbe?: string;
  errorType?: 'status_code' | 'message' | 'response_url' | string;
  errorMsg?: string | string[];
  errorUrl?: string;
  errorCode?: number | number[];
  regexCheck?: string;
  request_method?: string;
  request_payload?: Record<string, unknown>;
  headers?: Record<string, string>;
  username_claimed?: string;
  username_unclaimed?: string;
  isNSFW?: boolean;
}

export interface SherlockSiteCheckResult {
  status: SherlockResultStatus;
  httpStatus?: number;
  finalUrl?: string;
  reason: string;
}

export interface CheckSiteOptions {
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  userAgent?: string;
}

export interface RunSherlockScanOptions {
  type?: IdentityQueryType;
  concurrency?: number;
  perSiteTimeoutMs?: number;
  overallTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  sites?: Record<string, SherlockSiteConfig>;
}

const SHERLOCK_BROWSER_HEADERS: Record<string, string> = {
  'User-Agent':
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
  Accept:
    'text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7',
  'Accept-Language': 'en-US,en;q=0.9',
};

export const SHERLOCK_SOURCE_LABEL = 'Sherlock (400+ sites)';

export const BLOCKED_RETRY_HOSTNAMES = [
  'facebook.com',
  'instagram.com',
  'reddit.com',
  'threads.net',
] as const;

export function isBlockedRetryEligibleUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return BLOCKED_RETRY_HOSTNAMES.some(
      (domain) => host === domain || host.endsWith(`.${domain}`),
    );
  } catch {
    return false;
  }
}

function extractBundledSherlockSites(
  raw: unknown,
): Record<string, SherlockSiteConfig> {
  if (!raw || typeof raw !== 'object') {
    return {};
  }
  const root = raw as Record<string, unknown>;
  const candidateMap =
    (root.sites && typeof root.sites === 'object' && !Array.isArray(root.sites)
      ? (root.sites as Record<string, unknown>)
      : null) ??
    (root.data && typeof root.data === 'object' && !Array.isArray(root.data)
      ? (root.data as Record<string, unknown>)
      : null) ??
    root;

  const sites: Record<string, SherlockSiteConfig> = {};
  for (const [key, value] of Object.entries(candidateMap)) {
    if (key.startsWith('$')) continue;
    if (
      value &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      typeof (value as { url?: unknown }).url === 'string'
    ) {
      sites[key] = value as SherlockSiteConfig;
    }
  }
  return sites;
}

export const SHERLOCK_SITES: Readonly<Record<string, SherlockSiteConfig>> =
  Object.freeze(extractBundledSherlockSites(rawSherlockData));

function substituteUsernameInTemplate(template: string, username: string): string {
  const encoded = encodeURIComponent(username);
  return template.replace(/\{\}/g, encoded);
}

function substitutePayloadUsername(
  payload: Record<string, unknown>,
  username: string,
): string {
  const escaped = JSON.stringify(username).slice(1, -1);
  return JSON.stringify(payload).replace(/\{\}/g, escaped);
}

function normalizeComparableUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const path = parsed.pathname.replace(/\/+$/, '') || '/';
    return `${host}${path}${parsed.search}`;
  } catch {
    return rawUrl.trim().toLowerCase().replace(/\/+$/, '');
  }
}

export function urlsDifferMeaningfully(
  requestedUrl: string,
  finalUrl: string,
): boolean {
  if (!finalUrl) return false;
  return normalizeComparableUrl(requestedUrl) !== normalizeComparableUrl(finalUrl);
}

function matchesErrorCode(
  httpStatus: number,
  errorCode: number | number[] | undefined,
): boolean {
  if (errorCode === undefined) return false;
  if (Array.isArray(errorCode)) {
    return errorCode.includes(httpStatus);
  }
  return httpStatus === errorCode;
}

function evaluateByStatusCode(
  httpStatus: number,
  errorCode?: number | number[],
): { status: SherlockResultStatus; reason: string } {
  if (matchesErrorCode(httpStatus, errorCode)) {
    return { status: 'NOT_FOUND', reason: 'error_code_matched' };
  }
  if (httpStatus === 200) {
    return { status: 'FOUND', reason: 'http_200' };
  }
  if (httpStatus === 404) {
    return { status: 'NOT_FOUND', reason: 'http_404' };
  }
  if (httpStatus === 403 || httpStatus === 429) {
    return {
      status: 'BLOCKED',
      reason: httpStatus === 429 ? 'http_429_rate_limited' : 'http_403_blocked',
    };
  }
  return { status: 'UNKNOWN', reason: `http_${httpStatus}` };
}

function discardBody(response: Response): void {
  try {
    void response.body?.cancel?.().catch(() => {});
  } catch {
    // Ignore stream cancellation errors
  }
}

/**
 * Checks a single site configuration against a target username using Sherlock's
 * detection rules (`regexCheck`, `status_code`, `message`, `response_url`).
 */
export async function checkUsernameOnSite(
  username: string,
  _siteName: string,
  siteConfig: SherlockSiteConfig,
  options: CheckSiteOptions = {},
): Promise<SherlockSiteCheckResult> {
  if (siteConfig.regexCheck) {
    let regexValid = true;
    let matches = true;
    try {
      const re = new RegExp(siteConfig.regexCheck);
      matches = re.test(username);
    } catch {
      regexValid = false;
    }
    if (regexValid && !matches) {
      return {
        status: 'NOT_FOUND',
        reason: 'regex_rejected',
      };
    }
  }

  const targetUrl = substituteUsernameInTemplate(siteConfig.url, username);
  const probeUrl = siteConfig.urlProbe
    ? substituteUsernameInTemplate(siteConfig.urlProbe, username)
    : targetUrl;

  let parsedProbe: URL;
  try {
    parsedProbe = new URL(probeUrl);
  } catch {
    return {
      status: 'UNKNOWN',
      finalUrl: targetUrl,
      reason: 'invalid_url',
    };
  }

  if (parsedProbe.protocol !== 'http:' && parsedProbe.protocol !== 'https:') {
    return {
      status: 'UNKNOWN',
      finalUrl: targetUrl,
      reason: 'unsupported_protocol',
    };
  }

  const timeoutMs = options.timeoutMs ?? 5_000;
  const fetchImpl = options.fetchImpl ?? fetch;

  if (options.signal?.aborted) {
    return {
      status: 'UNKNOWN',
      finalUrl: targetUrl,
      reason: 'overall_timeout',
    };
  }

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const onParentAbort = () => controller.abort();
  options.signal?.addEventListener('abort', onParentAbort, { once: true });

  try {
    const method = (siteConfig.request_method || 'GET').toUpperCase();
    const headers: Record<string, string> = {
      ...SHERLOCK_BROWSER_HEADERS,
      ...(siteConfig.headers ?? {}),
      ...(options.userAgent ? { 'User-Agent': options.userAgent } : {}),
    };

    let bodyPayload: string | undefined;
    if (siteConfig.request_payload && method !== 'GET' && method !== 'HEAD') {
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
      bodyPayload = substitutePayloadUsername(
        siteConfig.request_payload,
        username,
      );
    }

    const response = await fetchImpl(probeUrl, {
      method,
      headers,
      body: bodyPayload,
      redirect: 'follow',
      signal: controller.signal,
    });

    const httpStatus = response.status;
    let finalUrl = response.url || probeUrl;

    // Support mock responses that return 3xx + Location without automatic redirect following
    if (httpStatus >= 300 && httpStatus < 400) {
      const locationHeader = response.headers.get('location');
      if (locationHeader) {
        try {
          finalUrl = new URL(locationHeader, probeUrl).toString();
        } catch {
          finalUrl = locationHeader;
        }
      }
    }

    if (response.headers.get('cf-mitigated') === 'challenge') {
      discardBody(response);
      return {
        status: 'BLOCKED',
        httpStatus,
        finalUrl,
        reason: 'cloudflare_challenge',
      };
    }

    const errorType = siteConfig.errorType || 'status_code';

    if (errorType === 'message') {
      const bodyText = await response.text();
      const markers = Array.isArray(siteConfig.errorMsg)
        ? siteConfig.errorMsg
        : typeof siteConfig.errorMsg === 'string' && siteConfig.errorMsg.length > 0
          ? [siteConfig.errorMsg]
          : [];

      if (markers.some((msg) => msg.length > 0 && bodyText.includes(msg))) {
        return {
          status: 'NOT_FOUND',
          httpStatus,
          finalUrl,
          reason: 'error_message_matched',
        };
      }

      if (httpStatus === 403 || httpStatus === 429) {
        return {
          status: 'BLOCKED',
          httpStatus,
          finalUrl,
          reason:
            httpStatus === 429 ? 'http_429_rate_limited' : 'http_403_blocked',
        };
      }

      if (matchesErrorCode(httpStatus, siteConfig.errorCode) || httpStatus === 404) {
        return {
          status: 'NOT_FOUND',
          httpStatus,
          finalUrl,
          reason: 'http_404',
        };
      }

      if (httpStatus === 200) {
        return {
          status: 'FOUND',
          httpStatus,
          finalUrl,
          reason: 'message_absent_http_200',
        };
      }

      return {
        status: 'UNKNOWN',
        httpStatus,
        finalUrl,
        reason: `http_${httpStatus}`,
      };
    }

    if (errorType === 'response_url') {
      discardBody(response);

      if (httpStatus === 403 || httpStatus === 429) {
        return {
          status: 'BLOCKED',
          httpStatus,
          finalUrl,
          reason:
            httpStatus === 429 ? 'http_429_rate_limited' : 'http_403_blocked',
        };
      }

      if (matchesErrorCode(httpStatus, siteConfig.errorCode) || httpStatus === 404) {
        return {
          status: 'NOT_FOUND',
          httpStatus,
          finalUrl,
          reason: 'http_404',
        };
      }

      if (siteConfig.errorUrl) {
        const expectedErrorUrl = substituteUsernameInTemplate(
          siteConfig.errorUrl,
          username,
        );
        if (
          normalizeComparableUrl(finalUrl) ===
          normalizeComparableUrl(expectedErrorUrl)
        ) {
          return {
            status: 'NOT_FOUND',
            httpStatus,
            finalUrl,
            reason: 'redirected_to_error_url',
          };
        }
      }

      if (urlsDifferMeaningfully(probeUrl, finalUrl)) {
        return {
          status: 'NOT_FOUND',
          httpStatus,
          finalUrl,
          reason: 'redirected',
        };
      }

      if (httpStatus >= 200 && httpStatus < 300) {
        return {
          status: 'FOUND',
          httpStatus,
          finalUrl,
          reason: 'response_url_matched',
        };
      }

      return {
        status: 'UNKNOWN',
        httpStatus,
        finalUrl,
        reason: `http_${httpStatus}`,
      };
    }

    // 'status_code', 'unknown', or missing errorType falls back to status_code logic
    discardBody(response);
    const evaluated = evaluateByStatusCode(httpStatus, siteConfig.errorCode);
    return {
      status: evaluated.status,
      httpStatus,
      finalUrl,
      reason: evaluated.reason,
    };
  } catch (error) {
    const isAbort =
      timedOut ||
      options.signal?.aborted ||
      (error instanceof Error && error.name === 'AbortError');
    return {
      status: 'UNKNOWN',
      finalUrl: targetUrl,
      reason: options.signal?.aborted
        ? 'overall_timeout'
        : isAbort
          ? 'timeout'
          : 'network_error',
    };
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener('abort', onParentAbort);
  }
}

const STATUS_SORT_WEIGHT: Record<SherlockResultStatus, number> = {
  FOUND: 0,
  BLOCKED: 1,
  UNKNOWN: 2,
  NOT_FOUND: 3,
};

function buildGravatarUrlSync(email: string): string {
  const hash = createHash('sha256')
    .update(email.trim().toLowerCase())
    .digest('hex');
  return `https://gravatar.com/${hash}`;
}

function confidenceForStatus(_status: SherlockResultStatus): IntelConfidence {
  // Username enumeration alone is low-confidence identity attribution.
  return 'LOW';
}

/**
 * Runs a Sherlock username enumeration scan across all 400+ bundled sites with:
 * - max concurrency (default 10 in-flight requests)
 * - per-site timeout (default 5,000 ms)
 * - overall scan timeout (default 90,000 ms)
 */
export async function runSherlockScan(
  rawQuery: string,
  options: RunSherlockScanOptions = {},
): Promise<IdentityScanResponse> {
  const queryType: IdentityQueryType = options.type ?? 'username';
  const concurrency = Math.max(1, Math.floor(options.concurrency ?? 10));
  const perSiteTimeoutMs = options.perSiteTimeoutMs ?? 5_000;
  const overallTimeoutMs = options.overallTimeoutMs ?? 90_000;
  const fetchImpl = options.fetchImpl ?? fetch;
  const sitesMap = options.sites ?? SHERLOCK_SITES;

  const sanitized = sanitizeIdentityQuery(rawQuery, queryType);
  if (!sanitized.valid) {
    throw new Error(sanitized.error || 'Invalid identity query.');
  }

  const startedAt = Date.now();
  const overallController = new AbortController();
  const overallTimer = setTimeout(
    () => overallController.abort(),
    overallTimeoutMs,
  );

  interface ScanTask {
    siteName: string;
    lookupHandle: string;
    config: SherlockSiteConfig;
  }

  const tasks: ScanTask[] = [];

  if (queryType === 'email') {
    const gravatarUrl = buildGravatarUrlSync(sanitized.normalized);
    tasks.push({
      siteName: 'Gravatar',
      lookupHandle: sanitized.normalized,
      config: {
        url: gravatarUrl,
        errorType: 'status_code',
      },
    });
  }

  if (sanitized.derivedHandle) {
    for (const [siteName, config] of Object.entries(sitesMap)) {
      tasks.push({
        siteName,
        lookupHandle: sanitized.derivedHandle,
        config,
      });
    }
  }

  const collected: IdentitySearchResultItem[] = new Array(tasks.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIndex++;
      if (idx >= tasks.length) break;

      const task = tasks[idx];
      const profileUrl = substituteUsernameInTemplate(
        task.config.url,
        task.lookupHandle,
      );

      if (overallController.signal.aborted) {
        collected[idx] = {
          site: task.siteName,
          platform: task.siteName,
          url: profileUrl,
          status: 'UNKNOWN',
          confidence: 'LOW',
          reason: 'overall_timeout',
        };
        continue;
      }

      const check = await checkUsernameOnSite(
        task.lookupHandle,
        task.siteName,
        task.config,
        {
          timeoutMs: perSiteTimeoutMs,
          fetchImpl,
          signal: overallController.signal,
        },
      );

      collected[idx] = {
        site: task.siteName,
        platform: task.siteName,
        url: profileUrl,
        status: check.status,
        confidence: confidenceForStatus(check.status),
        ...(check.httpStatus !== undefined ? { httpStatus: check.httpStatus } : {}),
        reason: check.reason,
      };
    }
  }

  try {
    const workerCount = Math.min(concurrency, Math.max(1, tasks.length));
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    // STEP 4: Blocked retry pass — retry ONLY facebook.com, instagram.com,
    // reddit.com, and threads.net once with facebookexternalhit/1.1 UA.
    const retryIndices: number[] = [];
    for (let i = 0; i < collected.length; i += 1) {
      const item = collected[i];
      if (
        item &&
        item.status === 'BLOCKED' &&
        !overallController.signal.aborted &&
        isBlockedRetryEligibleUrl(item.url)
      ) {
        retryIndices.push(i);
      }
    }

    if (retryIndices.length > 0 && !overallController.signal.aborted) {
      let nextRetryPtr = 0;
      const retryWorker = async (): Promise<void> => {
        while (true) {
          const ptr = nextRetryPtr++;
          if (ptr >= retryIndices.length) break;
          if (overallController.signal.aborted) break;

          const idx = retryIndices[ptr];
          const task = tasks[idx];
          // If urlProbe pointed to a third-party proxy (e.g. imginn.com for Instagram),
          // probe the canonical domain directly with facebookexternalhit/1.1.
          const probeSameEligibleDomain = task.config.urlProbe
            ? isBlockedRetryEligibleUrl(
                substituteUsernameInTemplate(
                  task.config.urlProbe,
                  task.lookupHandle,
                ),
              )
            : true;
          const retryConfig: SherlockSiteConfig = probeSameEligibleDomain
            ? task.config
            : { ...task.config, urlProbe: undefined };

          const retryCheck = await checkUsernameOnSite(
            task.lookupHandle,
            task.siteName,
            retryConfig,
            {
              timeoutMs: perSiteTimeoutMs,
              fetchImpl,
              signal: overallController.signal,
              userAgent: FACEBOOK_EXTERNAL_HIT_UA,
            },
          );

          if (retryCheck.status === 'FOUND') {
            collected[idx] = {
              ...collected[idx],
              status: 'FOUND',
              confidence: confidenceForStatus('FOUND'),
              ...(retryCheck.httpStatus !== undefined
                ? { httpStatus: retryCheck.httpStatus }
                : {}),
              reason: 'blocked_retry_found',
            };
          }
        }
      };

      const retryWorkerCount = Math.min(concurrency, retryIndices.length);
      await Promise.all(
        Array.from({ length: retryWorkerCount }, () => retryWorker()),
      );
    }
  } finally {
    clearTimeout(overallTimer);
  }

  const durationMs = Math.max(0, Date.now() - startedAt);

  const summary: IdentityScanSummary = {
    found: 0,
    blocked: 0,
    notFound: 0,
    unknown: 0,
    total: collected.length,
  };

  for (const item of collected) {
    if (item.status === 'FOUND') summary.found += 1;
    else if (item.status === 'BLOCKED') summary.blocked += 1;
    else if (item.status === 'NOT_FOUND') summary.notFound += 1;
    else summary.unknown += 1;
  }

  collected.sort((a, b) => {
    const weightA = STATUS_SORT_WEIGHT[a.status as SherlockResultStatus] ?? 3;
    const weightB = STATUS_SORT_WEIGHT[b.status as SherlockResultStatus] ?? 3;
    if (weightA !== weightB) return weightA - weightB;
    return a.site.localeCompare(b.site);
  });

  const metadata: IntelMetadata = {
    collectionTime: new Date().toISOString(),
    observation: 'RETRIEVED',
    confidence: 'LOW',
    source: SHERLOCK_SOURCE_LABEL,
  };

  return {
    query: sanitized.normalized,
    summary,
    durationMs,
    metadata,
    results: collected,
  };
}

export async function runIdentityCorrelationPipeline(params: {
  rawQuery: string;
  queryType: IdentityQueryType;
  results: readonly IdentitySearchResultItem[];
  timeoutMs?: number;
  concurrency?: number;
  fetchImpl?: typeof fetch;
}): Promise<{
  correlation: IdentityCorrelationResult;
  profiles: ExtractedSiteProfile[];
  avatarFetchFailures: IdentityAvatarFetchFailure[];
}> {
  const sanitized = sanitizeIdentityQuery(params.rawQuery, params.queryType);
  const username = sanitized.derivedHandle;
  const email = params.queryType === 'email' ? sanitized.normalized : undefined;

  const profiles = await extractProfilesForFoundSites(params.results, {
    username,
    email,
    queryType: params.queryType,
    timeoutMs: params.timeoutMs ?? 5_000,
    concurrency: params.concurrency ?? 10,
    fetchImpl: params.fetchImpl,
  });

  const { avatarGroups, avatarFetchFailures } = await hashAvatarsForProfiles(
    profiles,
    {
      timeoutMs: params.timeoutMs ?? 5_000,
      concurrency: params.concurrency ?? 10,
      fetchImpl: params.fetchImpl,
    },
  );

  const correlation = computeIdentityCorrelation({
    results: params.results,
    avatarGroups,
    extractedProfileCount: profiles.length,
  });

  return {
    correlation,
    profiles,
    avatarFetchFailures,
  };
}
