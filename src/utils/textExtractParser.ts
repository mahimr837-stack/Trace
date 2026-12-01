import { isIP } from 'node:net';
import { findPhoneNumbersInText } from 'libphonenumber-js/max';
import {
  MAX_TEXT_EXTRACT_BYTES,
  TextExtractError,
  type ExtractedEntities,
} from './textExtract';

const URL_REGEX = /https?:\/\/[^\s<>"'`\]]+/gi;
const EMAIL_REGEX =
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b/g;
const IPV4_REGEX =
  /(?<![\d.A-Za-z])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.A-Za-z])/g;
const IPV6_REGEX =
  /(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])/g;
const DOMAIN_REGEX =
  /(?<![A-Za-z0-9@._/-])\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,24}\b(?![A-Za-z0-9._-])/g;
const BTC_LEGACY_P2SH_REGEX =
  /(?<![A-Za-z0-9])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?![A-Za-z0-9])/g;
const BTC_BECH32_REGEX =
  /(?<![A-Za-z0-9])bc1[ac-hj-np-z02-9]{11,71}(?![A-Za-z0-9])/gi;
const ETH_ADDRESS_REGEX =
  /(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])/g;

// Common file extensions that should not be falsely flagged as standalone domains
const NON_DOMAIN_FILE_EXTENSIONS = new Set([
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'webp',
  'ico',
  'bmp',
  'pdf',
  'txt',
  'csv',
  'tsv',
  'json',
  'xml',
  'yaml',
  'yml',
  'toml',
  'ini',
  'cfg',
  'conf',
  'env',
  'log',
  'md',
  'html',
  'htm',
  'css',
  'scss',
  'less',
  'js',
  'jsx',
  'ts',
  'tsx',
  'mjs',
  'cjs',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'ppt',
  'pptx',
  'mp3',
  'mp4',
  'wav',
  'avi',
  'mkv',
  'mov',
  'zip',
  'tar',
  'gz',
  'rar',
  '7z',
  'exe',
  'dll',
  'so',
  'dylib',
  'apk',
  'dmg',
  'iso',
  'bin',
  'bak',
  'tmp',
  'sql',
  'db',
  'sqlite',
  'php',
  'rb',
  'java',
  'class',
  'go',
  'rs',
  'cpp',
  'hpp',
]);

function dedupePush(list: string[], seen: Set<string>, value: string, key = value): void {
  if (!value || seen.has(key)) return;
  seen.add(key);
  list.push(value);
}

function cleanTrailingUrlPunctuation(raw: string): string {
  let cleaned = raw;
  while (cleaned.length > 0) {
    const last = cleaned[cleaned.length - 1];
    if (last === ')' && cleaned.split('(').length >= cleaned.split(')').length) {
      break;
    }
    if ('.,;:!?)]}'.includes(last)) {
      cleaned = cleaned.slice(0, -1);
    } else {
      break;
    }
  }
  return cleaned;
}

function isValidStandaloneDomain(candidate: string): boolean {
  const lower = candidate.toLowerCase();
  if (lower.length > 253) return false;
  if (isIP(lower) !== 0) return false;
  const parts = lower.split('.');
  if (parts.length < 2) return false;
  const tld = parts[parts.length - 1];
  if (!/^[a-z]{2,24}$/.test(tld)) return false;
  if (NON_DOMAIN_FILE_EXTENSIONS.has(tld)) return false;
  // Require at least one letter in the SLD so purely numeric versions don't leak through
  const sld = parts[parts.length - 2];
  if (!/[a-z]/.test(sld) && parts.length === 2) return false;
  return true;
}

/**
 * Extracts and deduplicates OSINT entities from raw text (capped at 50KB).
 */
export function extractEntitiesFromText(rawText: unknown): ExtractedEntities {
  if (typeof rawText !== 'string') {
    throw new TextExtractError(
      'Request body must contain a string `text` field.',
      400,
      'INVALID_TEXT',
    );
  }

  const byteLength = Buffer.byteLength(rawText, 'utf8');
  if (byteLength > MAX_TEXT_EXTRACT_BYTES) {
    throw new TextExtractError(
      `Input text exceeds the 50KB limit (${Math.ceil(byteLength / 1024)}KB provided).`,
      413,
      'TEXT_TOO_LARGE',
    );
  }

  if (!rawText.trim()) {
    throw new TextExtractError(
      'Enter text to extract entities from.',
      400,
      'EMPTY_TEXT',
    );
  }

  const urls: string[] = [];
  const urlSeen = new Set<string>();
  const emails: string[] = [];
  const emailSeen = new Set<string>();
  const ips: string[] = [];
  const ipSeen = new Set<string>();
  const domains: string[] = [];
  const domainSeen = new Set<string>();
  const cryptos: string[] = [];
  const cryptoSeen = new Set<string>();
  const phones: string[] = [];
  const phoneSeen = new Set<string>();

  // 1. Extract URLs (http/https)
  for (const match of rawText.matchAll(URL_REGEX)) {
    const cleaned = cleanTrailingUrlPunctuation(match[0]);
    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
      if (!parsed.hostname) continue;
      dedupePush(urls, urlSeen, cleaned);

      const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (isIP(host) !== 0) {
        dedupePush(ips, ipSeen, host);
      } else if (host.includes('.')) {
        dedupePush(domains, domainSeen, host);
      }
    } catch {
      // Ignore malformed URL matches
    }
  }

  // 2. Extract Emails
  for (const match of rawText.matchAll(EMAIL_REGEX)) {
    const email = match[0].toLowerCase();
    dedupePush(emails, emailSeen, email);
    const atIdx = email.lastIndexOf('@');
    if (atIdx !== -1) {
      const emailDomain = email.slice(atIdx + 1);
      if (isValidStandaloneDomain(emailDomain)) {
        dedupePush(domains, domainSeen, emailDomain);
      }
    }
  }

  // 3. Extract IPv4 and IPv6 addresses
  for (const match of rawText.matchAll(IPV4_REGEX)) {
    const candidate = match[0];
    if (isIP(candidate) === 4) {
      dedupePush(ips, ipSeen, candidate);
    }
  }

  for (const match of rawText.matchAll(IPV6_REGEX)) {
    let candidate = match[0];
    if (candidate.endsWith(':') && !candidate.endsWith('::')) {
      candidate = candidate.slice(0, -1);
    }
    const lower = candidate.toLowerCase();
    if (lower !== '::' && isIP(lower) === 6) {
      dedupePush(ips, ipSeen, lower);
    }
  }

  // 4. Extract Standalone Domain Names
  // Mask URLs and emails so path segments / local parts aren't misread as standalone domains
  const textWithoutUrlsAndEmails = rawText
    .replace(URL_REGEX, ' ')
    .replace(EMAIL_REGEX, ' ');

  for (const match of textWithoutUrlsAndEmails.matchAll(DOMAIN_REGEX)) {
    const domain = match[0].toLowerCase();
    if (isValidStandaloneDomain(domain)) {
      dedupePush(domains, domainSeen, domain);
    }
  }

  // 5. Extract Crypto Addresses (Ethereum + Bitcoin Legacy/P2SH + Bech32)
  for (const match of rawText.matchAll(ETH_ADDRESS_REGEX)) {
    const eth = match[0];
    dedupePush(cryptos, cryptoSeen, eth, eth.toLowerCase());
  }

  for (const match of rawText.matchAll(BTC_LEGACY_P2SH_REGEX)) {
    const btc = match[0];
    // Reject purely numeric strings that happen to start with 1 or 3
    if (/^\d+$/.test(btc)) continue;
    dedupePush(cryptos, cryptoSeen, btc);
  }

  for (const match of rawText.matchAll(BTC_BECH32_REGEX)) {
    const bech32 = match[0].toLowerCase();
    dedupePush(cryptos, cryptoSeen, bech32);
  }

  // 6. Extract Phone Numbers via libphonenumber-js
  // Mask URLs, IPs, and crypto addresses first so embedded digit runs never false-match
  const textForPhones = rawText
    .replace(URL_REGEX, ' ')
    .replace(ETH_ADDRESS_REGEX, ' ')
    .replace(BTC_LEGACY_P2SH_REGEX, ' ')
    .replace(BTC_BECH32_REGEX, ' ')
    .replace(IPV4_REGEX, ' ')
    .replace(IPV6_REGEX, ' ');

  const foundPhones = findPhoneNumbersInText(textForPhones, 'US');
  for (const entry of foundPhones) {
    if (!entry.number.isValid()) continue;
    const e164 = entry.number.format('E.164');
    dedupePush(phones, phoneSeen, e164);
  }

  return {
    emails,
    ips,
    domains,
    urls,
    cryptos,
    phones,
  };
}
