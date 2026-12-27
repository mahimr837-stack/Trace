import type { Edge, Node } from 'reactflow';
import type { OsintNode, OsintNodeData } from '../types/osint';
import {
  getIdentityResultSiteName,
  isIdentityResultFound,
} from './identitySearch';

export type EntityCategory =
  | 'Target'
  | 'Email'
  | 'Domain'
  | 'IP'
  | 'Hash'
  | 'Username'
  | 'URL'
  | 'Wallet'
  | 'Phone'
  | 'Org'
  | 'Location'
  | 'Indicator'
  | 'Asset';

interface ExtractedEntityRef {
  category: EntityCategory;
  value: string;
  labelPrefix?: string;
}

interface ExtractedNodeEntities {
  primary: ExtractedEntityRef;
  relations: Array<{
    edgeLabel: string;
    target: ExtractedEntityRef;
  }>;
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

/**
 * Sanitizes text for safe inclusion inside a Mermaid quoted node label `["..."]`.
 */
export function sanitizeMermaidLabel(raw: string, maxLength = 48): string {
  const collapsed = raw
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/["`<>[\]{}|;]/g, "'")
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (!collapsed) return 'Unknown';
  if (collapsed.length <= maxLength) return collapsed;
  return `${collapsed.slice(0, maxLength - 3)}...`;
}

function sanitizeMermaidEdgeLabel(raw: string): string {
  return raw
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[|"`<>[\]{};]/g, '')
    .trim() || 'related to';
}

function extractHostname(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const candidate = /^https?:\/\//i.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const host = new URL(candidate).hostname.toLowerCase();
    return host || null;
  } catch {
    return null;
  }
}

function looksLikeHash(value: string): boolean {
  const v = value.trim();
  return (
    /^[a-f0-9]{32}$/i.test(v) ||
    /^[a-f0-9]{40}$/i.test(v) ||
    /^[a-f0-9]{64}$/i.test(v) ||
    /^-?\d{6,}$/.test(v)
  );
}

function classifyGenericIndicator(value: string): EntityCategory {
  const trimmed = value.trim();
  if (!trimmed) return 'Target';
  if (IPV4_RE.test(trimmed)) return 'IP';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) return 'Email';
  if (
    /^(?:\+?\d[\d\s()-]{6,14}\d)$/.test(trimmed) &&
    (trimmed.startsWith('+') || trimmed.startsWith('0'))
  ) {
    return 'Phone';
  }
  if (/^https?:\/\//i.test(trimmed)) return 'URL';
  if (looksLikeHash(trimmed)) return 'Hash';
  if (/^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/i.test(trimmed)) return 'Domain';
  return 'Target';
}

/**
 * Traverses all upstream nodes connected into `mapperNodeId` via BFS,
 * safely tracking visited IDs to prevent infinite loops on cyclic graphs.
 */
export function collectUpstreamNodesForMapper(
  mapperNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): OsintNode[] {
  const nodeById = new Map<string, OsintNode>();
  for (const node of nodes) {
    nodeById.set(node.id, node);
  }

  const incomingByTarget = new Map<string, string[]>();
  for (const edge of edges) {
    if (!edge.source || !edge.target) continue;
    const list = incomingByTarget.get(edge.target) ?? [];
    list.push(edge.source);
    incomingByTarget.set(edge.target, list);
  }

  const visited = new Set<string>([mapperNodeId]);
  const queue: string[] = [];

  for (const srcId of incomingByTarget.get(mapperNodeId) ?? []) {
    if (!visited.has(srcId)) {
      visited.add(srcId);
      queue.push(srcId);
    }
  }

  const collected: OsintNode[] = [];
  while (queue.length > 0) {
    const currentId = queue.shift()!;
    const node = nodeById.get(currentId);
    if (node && node.data.kind !== 'mapper') {
      collected.push(node);
    }
    for (const parentId of incomingByTarget.get(currentId) ?? []) {
      if (!visited.has(parentId)) {
        visited.add(parentId);
        queue.push(parentId);
      }
    }
  }

  // Reverse so earliest root upstream sources appear before downstream nodes
  return collected.reverse();
}

function extractNodeEntities(node: Node): ExtractedNodeEntities | null {
  const data = node.data as Partial<OsintNodeData> | undefined;
  if (!data || typeof data !== 'object') {
    return {
      primary: { category: 'Asset', value: node.id },
      relations: [],
    };
  }

  const relations: ExtractedNodeEntities['relations'] = [];
  const title =
    typeof (data as { title?: unknown }).title === 'string' &&
    (data as { title: string }).title.trim()
      ? (data as { title: string }).title.trim()
      : node.id;

  switch (data.kind) {
    case 'mapper':
      return null;

    case 'text': {
      const preview = data.rawText?.trim()
        ? sanitizeMermaidLabel(data.rawText.trim(), 28)
        : 'Text Input';
      const primary: ExtractedEntityRef = {
        category: 'Target',
        value: preview,
      };
      const ext = data.extracted;
      if (ext) {
        for (const email of ext.emails.slice(0, 5)) {
          relations.push({
            edgeLabel: 'extracted',
            target: { category: 'Email', value: email },
          });
        }
        for (const domain of ext.domains.slice(0, 5)) {
          relations.push({
            edgeLabel: 'extracted',
            target: { category: 'Domain', value: domain },
          });
        }
        for (const ip of ext.ips.slice(0, 5)) {
          relations.push({
            edgeLabel: 'extracted',
            target: { category: 'IP', value: ip },
          });
        }
        for (const url of ext.urls.slice(0, 3)) {
          relations.push({
            edgeLabel: 'extracted',
            target: { category: 'URL', value: url },
          });
        }
        for (const crypto of ext.cryptos.slice(0, 3)) {
          relations.push({
            edgeLabel: 'extracted',
            target: { category: 'Wallet', value: crypto },
          });
        }
        for (const phone of ext.phones.slice(0, 3)) {
          relations.push({
            edgeLabel: 'extracted',
            target: { category: 'Phone', value: phone },
          });
        }
      }
      return { primary, relations };
    }

    case 'domain': {
      const domain = (data.lastCheckedDomain || data.domainInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Domain',
        value: domain || title,
      };
      if (data.dns) {
        for (const ip of (data.dns.A ?? []).slice(0, 5)) {
          relations.push({
            edgeLabel: 'resolves to',
            target: { category: 'IP', value: ip },
          });
        }
        for (const ip6 of (data.dns.AAAA ?? []).slice(0, 2)) {
          relations.push({
            edgeLabel: 'resolves to',
            target: { category: 'IP', value: ip6 },
          });
        }
        for (const mx of (data.dns.MX ?? []).slice(0, 2)) {
          relations.push({
            edgeLabel: 'MX record',
            target: { category: 'Domain', value: mx },
          });
        }
      }
      for (const sub of (data.subdomains ?? []).slice(0, 4)) {
        if (sub.toLowerCase() !== primary.value.toLowerCase()) {
          relations.push({
            edgeLabel: 'subdomain',
            target: { category: 'Domain', value: sub },
          });
        }
      }
      return { primary, relations };
    }

    case 'ipIntel': {
      const ip = (data.lastResult?.ip || data.ipInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'IP',
        value: ip || title,
      };
      const legacy = data.lastResult as
        | (typeof data.lastResult & {
            org?: string | null;
            isp?: string | null;
            city?: string | null;
            country?: string | null;
          })
        | undefined;
      const orgOrIsp =
        data.lastResult?.network?.org ||
        data.lastResult?.network?.isp ||
        legacy?.org ||
        legacy?.isp;
      if (orgOrIsp) {
        relations.push({
          edgeLabel: 'hosted by',
          target: {
            category: 'Org',
            value: orgOrIsp,
          },
        });
      }
      const city = data.lastResult?.geolocation?.city || legacy?.city;
      const country = data.lastResult?.geolocation?.country || legacy?.country;
      if (city || country) {
        const loc = [city, country].filter(Boolean).join(', ');
        if (loc) {
          relations.push({
            edgeLabel: 'located in',
            target: { category: 'Location', value: loc },
          });
        }
      }
      return { primary, relations };
    }

    case 'whois': {
      const domain = (data.lastResult?.domain || data.domainInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Domain',
        value: domain || title,
      };
      if (data.lastResult?.registrar) {
        relations.push({
          edgeLabel: 'registrar',
          target: { category: 'Org', value: data.lastResult.registrar },
        });
      }
      if (
        data.lastResult?.registrantOrg &&
        !data.lastResult.isPrivacyProtected
      ) {
        relations.push({
          edgeLabel: 'registrant',
          target: { category: 'Org', value: data.lastResult.registrantOrg },
        });
      }
      return { primary, relations };
    }

    case 'email': {
      const email = (data.lastResult?.email || data.emailInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Email',
        value: email || title,
      };
      if (email.includes('@')) {
        const domain = email.split('@')[1]?.trim();
        if (domain) {
          relations.push({
            edgeLabel: 'mail domain',
            target: { category: 'Domain', value: domain },
          });
        }
      }
      const origIp = data.lastResult?.headersIntel?.xOriginatingIp;
      if (origIp) {
        relations.push({
          edgeLabel: 'originated from',
          target: { category: 'IP', value: origIp },
        });
      }
      return { primary, relations };
    }

    case 'breach': {
      const query = (data.lastCheckedQuery || data.query || '').trim();
      const category: EntityCategory =
        data.queryType === 'email' ? 'Email' : 'Username';
      const primary: ExtractedEntityRef = {
        category,
        value: query || title,
      };
      for (const b of (data.breaches ?? []).slice(0, 4)) {
        relations.push({
          edgeLabel: 'exposed in',
          target: { category: 'Indicator', value: b.breach_id },
        });
      }
      return { primary, relations };
    }

    case 'identity': {
      const query = (data.lastCheckedQuery || data.query || '').trim();
      const category: EntityCategory =
        data.queryType === 'email' ? 'Email' : 'Username';
      const primary: ExtractedEntityRef = {
        category,
        value: query || title,
      };
      for (const item of (data.results ?? [])
        .filter((r) => isIdentityResultFound(r))
        .slice(0, 4)) {
        relations.push({
          edgeLabel: 'found on',
          target: {
            category: 'Asset',
            value: getIdentityResultSiteName(item),
          },
        });
      }
      return { primary, relations };
    }

    case 'pivot': {
      const user = (data.lastCheckedUsername || data.usernameInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Username',
        value: user || title,
      };
      for (const item of (data.results ?? [])
        .filter((r) => r.status === 'found')
        .slice(0, 4)) {
        relations.push({
          edgeLabel: 'found on',
          target: { category: 'Asset', value: item.platform },
        });
      }
      return { primary, relations };
    }

    case 'social': {
      const user = (
        data.lastResult?.profile.username ||
        data.usernameInput ||
        ''
      ).trim();
      const primary: ExtractedEntityRef = {
        category: 'Username',
        value: user || title,
      };
      if (data.lastResult) {
        relations.push({
          edgeLabel: 'active on',
          target: { category: 'Asset', value: 'Reddit' },
        });
      }
      return { primary, relations };
    }

    case 'bluesky': {
      const handle = (
        data.lastResult?.profile.handle ||
        data.handleInput ||
        ''
      ).trim();
      const primary: ExtractedEntityRef = {
        category: 'Username',
        value: handle || title,
      };
      if (data.lastResult) {
        relations.push({
          edgeLabel: 'active on',
          target: { category: 'Asset', value: 'Bluesky' },
        });
      }
      return { primary, relations };
    }

    case 'twitter': {
      const user = (
        data.lastResult?.profile.username ||
        data.usernameInput ||
        ''
      ).trim();
      const primary: ExtractedEntityRef = {
        category: 'Username',
        value: user ? `@${user.replace(/^@/, '')}` : title,
      };
      if (data.lastResult) {
        relations.push({
          edgeLabel: 'active on',
          target: { category: 'Asset', value: 'X / Twitter' },
        });
      }
      return { primary, relations };
    }

    case 'favicon': {
      const domain = (data.lastResult?.domain || data.domainInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Domain',
        value: domain || title,
      };
      if (data.lastResult) {
        relations.push({
          edgeLabel: 'favicon mmh3',
          target: { category: 'Hash', value: String(data.lastResult.hash) },
        });
        if (data.lastResult.md5) {
          relations.push({
            edgeLabel: 'favicon md5',
            target: { category: 'Hash', value: data.lastResult.md5 },
          });
        }
      }
      return { primary, relations };
    }

    case 'threatIntel': {
      const indicator = (
        data.lastResult?.indicator ||
        data.indicatorInput ||
        ''
      ).trim();
      const category: EntityCategory =
        (data.lastResult?.type || data.indicatorType) === 'ip'
          ? 'IP'
          : 'Domain';
      const primary: ExtractedEntityRef = {
        category,
        value: indicator || title,
      };
      for (const pulse of (data.lastResult?.pulses ?? []).slice(0, 3)) {
        relations.push({
          edgeLabel: 'OTX pulse',
          target: { category: 'Indicator', value: pulse.name },
        });
      }
      return { primary, relations };
    }

    case 'urlhaus': {
      const query = (data.lastResult?.query || data.queryInput || '').trim();
      const qType = data.lastResult?.type || data.queryType;
      const category: EntityCategory =
        qType === 'url'
          ? 'URL'
          : IPV4_RE.test(query)
            ? 'IP'
            : 'Domain';
      const primary: ExtractedEntityRef = {
        category,
        value: query || title,
      };
      if (data.lastResult?.queryStatus === 'ok') {
        for (const tag of data.lastResult.tags.slice(0, 4)) {
          relations.push({
            edgeLabel: 'distributes',
            target: { category: 'Indicator', value: tag },
          });
        }
      }
      return { primary, relations };
    }

    case 'vtRep': {
      const target = (data.lastResult?.target || data.targetInput || '').trim();
      const tType = data.lastResult?.type || data.targetType;
      const primary: ExtractedEntityRef = {
        category: tType === 'ip' ? 'IP' : 'Domain',
        value: target || title,
      };
      if (data.lastResult?.asOwner) {
        relations.push({
          edgeLabel: 'hosted by',
          target: { category: 'Org', value: data.lastResult.asOwner },
        });
      }
      for (const res of (data.lastResult?.resolutions ?? []).slice(0, 5)) {
        if (tType === 'domain' && res.ipAddress) {
          relations.push({
            edgeLabel: 'pDNS resolved',
            target: { category: 'IP', value: res.ipAddress },
          });
        } else if (tType === 'ip' && res.hostName) {
          relations.push({
            edgeLabel: 'pDNS host',
            target: { category: 'Domain', value: res.hostName },
          });
        }
      }
      return { primary, relations };
    }

    case 'urlTrace': {
      const orig = (
        data.lastResult?.originalUrl ||
        data.urlInput ||
        ''
      ).trim();
      const primary: ExtractedEntityRef = {
        category: 'URL',
        value: orig || title,
      };
      const finalUrl = data.lastResult?.finalUrl;
      if (finalUrl && finalUrl !== orig) {
        relations.push({
          edgeLabel: 'redirects to',
          target: { category: 'URL', value: finalUrl },
        });
      }
      return { primary, relations };
    }

    case 'web': {
      const url = (data.lastResult?.url || data.urlInput || '').trim();
      const host = url ? extractHostname(url) : null;
      const primary: ExtractedEntityRef = host
        ? { category: 'Domain', value: host }
        : { category: 'URL', value: url || title };
      for (const tech of (data.lastResult?.technologies ?? []).slice(0, 3)) {
        const techName =
          typeof tech === 'string' ? tech : tech?.name ?? '';
        if (techName) {
          relations.push({
            edgeLabel: 'runs',
            target: { category: 'Asset', value: techName },
          });
        }
      }
      return { primary, relations };
    }

    case 'docMeta': {
      const docLabel = (
        data.lastResult?.fileName ||
        data.lastResult?.url ||
        data.urlInput ||
        ''
      ).trim();
      const primary: ExtractedEntityRef = {
        category: 'Asset',
        labelPrefix: 'DocMeta',
        value: docLabel || title,
      };
      if (data.lastResult?.author) {
        relations.push({
          edgeLabel: 'authored by',
          target: { category: 'Username', value: data.lastResult.author },
        });
      }
      const creatorTool =
        data.lastResult?.creator ||
        data.lastResult?.xmpMetadata?.CreatorTool ||
        null;
      if (creatorTool) {
        relations.push({
          edgeLabel: 'created with',
          target: { category: 'Asset', value: creatorTool },
        });
      }
      const rawOcr = data.lastResult?.ocrText?.trim() ?? '';
      if (rawOcr) {
        const firstLine =
          rawOcr
            .split(/\r?\n/)
            .map((l) => l.trim())
            .find((l) => l.length > 0) ?? rawOcr;
        relations.push({
          edgeLabel: 'OCR Text',
          target: {
            category: 'Target',
            value: sanitizeMermaidLabel(firstLine, 36),
          },
        });
      }
      return { primary, relations };
    }

    case 'paste': {
      const query = (data.lastResult?.query || data.queryInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: classifyGenericIndicator(query),
        value: query || title,
      };
      for (const p of (data.lastResult?.pastes ?? []).slice(0, 3)) {
        relations.push({
          edgeLabel: 'leaked in',
          target: { category: 'Indicator', value: `pastebin:${p.id}` },
        });
      }
      return { primary, relations };
    }

    case 'takeover': {
      const sub = (
        data.lastResult?.subdomain ||
        data.subdomainInput ||
        ''
      ).trim();
      const primary: ExtractedEntityRef = {
        category: 'Domain',
        value: sub || title,
      };
      if (data.lastResult?.cname) {
        relations.push({
          edgeLabel: 'CNAME to',
          target: { category: 'Domain', value: data.lastResult.cname },
        });
      }
      return { primary, relations };
    }

    case 'cve': {
      const query = (data.lastCheckedQuery || data.queryInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Asset',
        value: query || title,
      };
      for (const cve of (data.results ?? []).slice(0, 4)) {
        relations.push({
          edgeLabel: 'vulnerable to',
          target: { category: 'Indicator', value: cve.id },
        });
      }
      return { primary, relations };
    }

    case 's3': {
      const target = (data.sanitizedTarget || data.targetInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Org',
        value: target || title,
      };
      for (const b of (data.results ?? []).slice(0, 5)) {
        relations.push({
          edgeLabel: b.status === 'PUBLIC' ? 'public S3' : 'private S3',
          target: { category: 'Asset', value: b.bucketName },
        });
      }
      return { primary, relations };
    }

    case 'crypto': {
      const addr = (data.lastResult?.address || data.address || '').trim();
      return {
        primary: { category: 'Wallet', value: addr || title },
        relations,
      };
    }

    case 'phone': {
      const phone = (data.lastResult?.e164 || data.phoneInput || '').trim();
      return {
        primary: { category: 'Phone', value: phone || title },
        relations,
      };
    }

    case 'search': {
      const q = (data.lastCheckedQuery || data.query || '').trim();
      const primary: ExtractedEntityRef = {
        category: 'Target',
        value: q || title,
      };
      const seenDomains = new Set<string>();
      for (const r of (data.results ?? []).slice(0, 5)) {
        const host = extractHostname(r.url);
        if (host && !seenDomains.has(host) && seenDomains.size < 3) {
          seenDomains.add(host);
          relations.push({
            edgeLabel: 'search hit',
            target: { category: 'Domain', value: host },
          });
        }
      }
      return { primary, relations };
    }

    case 'shodan': {
      const q = (data.lastQuery || data.queryInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: IPV4_RE.test(q) ? 'IP' : 'Target',
        value: q || title,
      };
      for (const h of (data.results ?? []).slice(0, 4)) {
        if (h.ip && h.ip !== q) {
          relations.push({
            edgeLabel: 'exposed host',
            target: { category: 'IP', value: h.ip },
          });
        }
      }
      return { primary, relations };
    }

    case 'archive': {
      const target = (
        data.reconResult?.target ||
        data.lastCheckedUrl ||
        data.urlInput ||
        ''
      ).trim();
      return {
        primary: { category: classifyGenericIndicator(target), value: target || title },
        relations,
      };
    }

    case 'code': {
      const q = (data.lastCheckedQuery || data.query || '').trim();
      return {
        primary: {
          category: data.searchType === 'user' ? 'Username' : 'Asset',
          value: q || title,
        },
        relations,
      };
    }

    case 'geo': {
      const label =
        data.lastResult?.display_name ||
        (data.latInput && data.lonInput
          ? `${data.latInput}, ${data.lonInput}`
          : title);
      return {
        primary: { category: 'Location', value: label },
        relations,
      };
    }

    case 'bikroy': {
      const query = (data.lastCheckedQuery || data.queryInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: classifyGenericIndicator(query),
        labelPrefix: 'Bikroy',
        value: query || title,
      };
      const seenLocations = new Set<string>();
      for (const item of (data.results ?? []).slice(0, 5)) {
        if (item.title) {
          relations.push({
            edgeLabel: 'Listed on Bikroy',
            target: {
              category: 'Asset',
              labelPrefix: 'Listing',
              value: item.title,
            },
          });
        }
        if (item.seller) {
          relations.push({
            edgeLabel: 'Seller',
            target: { category: 'Username', value: item.seller },
          });
        }
        if (
          item.location &&
          !seenLocations.has(item.location.toLowerCase()) &&
          seenLocations.size < 3
        ) {
          seenLocations.add(item.location.toLowerCase());
          relations.push({
            edgeLabel: 'Located in',
            target: { category: 'Location', value: item.location },
          });
        }
      }
      return { primary, relations };
    }

    case 'bdjobs': {
      const query = (data.lastCheckedQuery || data.queryInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: classifyGenericIndicator(query),
        labelPrefix: 'BDJobs',
        value: query || title,
      };
      const seenCompanies = new Set<string>();
      for (const item of (data.results ?? []).slice(0, 5)) {
        if (item.company && !seenCompanies.has(item.company.toLowerCase())) {
          seenCompanies.add(item.company.toLowerCase());
          relations.push({
            edgeLabel: 'Employer',
            target: { category: 'Org', value: item.company },
          });
        }
        if (item.jobTitle) {
          relations.push({
            edgeLabel: 'Job Posting',
            target: {
              category: 'Asset',
              labelPrefix: 'Role',
              value: item.jobTitle,
            },
          });
        }
        if (item.location) {
          relations.push({
            edgeLabel: 'Located in',
            target: { category: 'Location', value: item.location },
          });
        }
      }
      return { primary, relations };
    }

    case 'telegramGlobal': {
      const query = (data.lastCheckedQuery || data.queryInput || '').trim();
      const primary: ExtractedEntityRef = {
        category: classifyGenericIndicator(query),
        labelPrefix: 'TelegramGlobal',
        value: query || title,
      };
      const seenChannels = new Set<string>();
      for (const msg of (data.results ?? []).slice(0, 5)) {
        const ch = (msg.channelName || '').trim();
        if (ch && !seenChannels.has(ch.toLowerCase())) {
          seenChannels.add(ch.toLowerCase());
          relations.push({
            edgeLabel: 'Leaked in',
            target: {
              category: 'Asset',
              labelPrefix: 'Channel',
              value: ch,
            },
          });
        }
      }
      return { primary, relations };
    }

    case 'geoIntel': {
      const hint = (data.countryHint || '').trim();
      const primary: ExtractedEntityRef = {
        category: hint ? 'Location' : 'Asset',
        labelPrefix: 'GeoIntel',
        value: hint || data.sourceTitle || title,
      };
      for (const feat of (data.features ?? []).slice(0, 5)) {
        relations.push({
          edgeLabel: 'OSM feature',
          target: { category: 'Indicator', value: feat },
        });
      }
      return { primary, relations };
    }

    case 'overpass': {
      const bboxLabel = (data.bboxInput || '').trim() || title;
      const primary: ExtractedEntityRef = {
        category: 'Location',
        labelPrefix: 'Overpass',
        value: bboxLabel,
      };
      for (const pin of (data.results ?? []).slice(0, 5)) {
        const pinLabel =
          pin.tags['name:en'] ||
          pin.tags.name ||
          `${pin.lat.toFixed(4)}, ${pin.lon.toFixed(4)}`;
        relations.push({
          edgeLabel: 'Candidate pin',
          target: { category: 'Location', value: pinLabel },
        });
      }
      return { primary, relations };
    }

    default:
      return {
        primary: { category: 'Asset', value: title },
        relations,
      };
  }
}

/**
 * Generates a Mermaid.js `graph TD` entity relationship diagram from an array
 * of OSINT canvas nodes (and optional React Flow edges for explicit flow links).
 * Deduplicates entities and edges and prevents self-loops / infinite loops.
 */
export function generateMermaidGraph(
  nodes: Node[],
  edges: Edge[] = [],
): string {
  const uniqueNodes: Node[] = [];
  const seenCanvasNodeIds = new Set<string>();
  for (const node of nodes) {
    if (!node || !node.id || seenCanvasNodeIds.has(node.id)) continue;
    seenCanvasNodeIds.add(node.id);
    uniqueNodes.push(node);
  }

  // Deduplicated Mermaid entity registry keyed by `category::lowercasedValue`
  const entityKeyToMermaidId = new Map<string, string>();
  const mermaidIdToDecl = new Map<string, string>();
  const canvasNodeToPrimaryMermaidId = new Map<string, string>();
  const edgeLines: string[] = [];
  const seenEdges = new Set<string>();

  let entityCounter = 0;

  function registerEntity(ref: ExtractedEntityRef): string {
    const cleanVal = sanitizeMermaidLabel(ref.value);
    const key = `${ref.category}::${cleanVal.toLowerCase()}`;
    const existing = entityKeyToMermaidId.get(key);
    if (existing) return existing;

    entityCounter += 1;
    const mermaidId = `${ref.category}_${entityCounter}`;
    const prefix = ref.labelPrefix ?? ref.category;
    const displayText =
      ref.category === 'Target' && cleanVal === 'Text Input' && !ref.labelPrefix
        ? 'Text Input'
        : `${prefix}: ${cleanVal}`;
    entityKeyToMermaidId.set(key, mermaidId);
    mermaidIdToDecl.set(mermaidId, `${mermaidId}["${displayText}"]`);
    return mermaidId;
  }

  function addEdgeLink(fromId: string, toId: string, label: string): void {
    if (!fromId || !toId || fromId === toId) return;
    const cleanLabel = sanitizeMermaidEdgeLabel(label);
    const edgeKey = `${fromId}->${toId}::${cleanLabel.toLowerCase()}`;
    if (seenEdges.has(edgeKey)) return;
    seenEdges.add(edgeKey);
    edgeLines.push(`  ${fromId} -->|${cleanLabel}| ${toId}`);
  }

  for (const node of uniqueNodes) {
    const extracted = extractNodeEntities(node);
    if (!extracted) continue;
    const primaryId = registerEntity(extracted.primary);
    canvasNodeToPrimaryMermaidId.set(node.id, primaryId);

    for (const rel of extracted.relations) {
      const targetId = registerEntity(rel.target);
      addEdgeLink(primaryId, targetId, rel.edgeLabel);
    }
  }

  // Add explicit canvas edge links between distinct primary entities
  for (const edge of edges) {
    if (!edge.source || !edge.target || edge.source === edge.target) continue;
    const fromId = canvasNodeToPrimaryMermaidId.get(edge.source);
    const toId = canvasNodeToPrimaryMermaidId.get(edge.target);
    if (!fromId || !toId || fromId === toId) continue;

    // Avoid redundant generic edge if a richer semantic link already connects these two nodes
    const alreadyConnected = Array.from(seenEdges).some((k) =>
      k.startsWith(`${fromId}->${toId}::`),
    );
    if (!alreadyConnected) {
      addEdgeLink(fromId, toId, 'linked to');
    }
  }

  if (mermaidIdToDecl.size === 0) {
    return 'graph TD\n  Empty["No upstream entities connected"]';
  }

  const lines: string[] = ['graph TD'];
  for (const decl of mermaidIdToDecl.values()) {
    lines.push(`  ${decl}`);
  }
  for (const link of edgeLines) {
    lines.push(link);
  }
  return lines.join('\n');
}
