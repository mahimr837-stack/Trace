import type { Edge } from 'reactflow';
import type {
  CaseClassification,
  IntelMetadata,
  OsintNode,
} from '../types/osint';
import {
  getIdentityResultSiteName,
  isIdentityResultFound,
} from './identitySearch';

export interface CompiledCaseMetadata {
  caseId: string;
  analystName: string;
  targetDescription: string;
  classification: CaseClassification;
  date: string;
}

export interface CompiledNodeSection {
  nodeId: string;
  nodeType: string;
  kind: string;
  vector: string;
  title: string;
  hopDistance: number;
  metadata: IntelMetadata | null;
  inputs: Record<string, unknown>;
  results: Record<string, unknown>;
  aiAnalysis: string | null;
}

export interface CompiledDossierJson {
  title: string;
  generatedAt: string;
  nodeCount: number;
  vectors: string[];
  caseMetadata?: CompiledCaseMetadata | null;
  executiveSummary: string | null;
  aiModelUsed: string | null;
  sources: CompiledNodeSection[];
}

export const REPORT_PROVENANCE_INSTRUCTION =
  'Treat this data as a collection of observations. Distinguish between HIGH confidence findings (technical infrastructure) and LOW/MEDIUM confidence findings (social media matches). Never state an unverified inference as a fact.';

export const REPORT_EXECUTIVE_SUMMARY_PROMPT =
  `You are an intelligence analyst. Review the following OSINT data collected across multiple vectors (network, identity, geolocation, etc.). Write a concise Executive Summary highlighting the key findings, potential vulnerabilities, and the likely nature of the target. Then, outline the next logical investigative steps. ${REPORT_PROVENANCE_INSTRUCTION}`;

/**
 * Traverses all upstream nodes connected into `reportNodeId` via BFS
 * (direct connections have hopDistance = 1, upstream ancestors have hopDistance >= 2).
 */
export function collectUpstreamNodesForReport(
  reportNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): Array<{ node: OsintNode; hopDistance: number }> {
  const nodeById = new Map<string, OsintNode>();
  for (const n of nodes) {
    nodeById.set(n.id, n);
  }

  const incomingByTarget = new Map<string, string[]>();
  for (const edge of edges) {
    if (!edge.source || !edge.target) continue;
    const list = incomingByTarget.get(edge.target) ?? [];
    list.push(edge.source);
    incomingByTarget.set(edge.target, list);
  }

  const visited = new Set<string>([reportNodeId]);
  const queue: Array<{ id: string; hop: number }> = [];

  for (const srcId of incomingByTarget.get(reportNodeId) ?? []) {
    if (!visited.has(srcId)) {
      visited.add(srcId);
      queue.push({ id: srcId, hop: 1 });
    }
  }

  const collected: Array<{ node: OsintNode; hopDistance: number }> = [];
  while (queue.length > 0) {
    const current = queue.shift()!;
    const node = nodeById.get(current.id);
    if (node && node.data.kind !== 'report') {
      collected.push({ node, hopDistance: current.hop });
    }
    for (const parentId of incomingByTarget.get(current.id) ?? []) {
      if (!visited.has(parentId)) {
        visited.add(parentId);
        queue.push({ id: parentId, hop: current.hop + 1 });
      }
    }
  }

  return collected;
}

function summarizeNodeForDossier(
  node: OsintNode,
  hopDistance: number,
): CompiledNodeSection {
  const rawMetadata =
    'metadata' in node.data &&
    node.data.metadata &&
    typeof node.data.metadata === 'object'
      ? (node.data.metadata as IntelMetadata)
      : null;

  const base = {
    nodeId: node.id,
    nodeType: node.type ?? 'unknown',
    kind: node.data.kind,
    title: node.data.title || node.id,
    hopDistance,
    metadata: rawMetadata,
  };

  switch (node.data.kind) {
    case 'domain':
      return {
        ...base,
        vector: 'Network / Domain',
        inputs: { domain: node.data.lastCheckedDomain || node.data.domainInput },
        results: {
          dns: node.data.dns,
          subdomains: node.data.subdomains.slice(0, 50),
          subdomainCount: node.data.subdomains.length,
          warnings: node.data.warnings ?? [],
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'ipIntel': {
      const r = node.data.lastResult;
      const legacy = r as
        | (typeof r & {
            country?: string | null;
            region?: string | null;
            city?: string | null;
            isp?: string | null;
            org?: string | null;
            asn?: string | null;
            mobile?: boolean;
            proxy?: boolean;
            hosting?: boolean;
            rdap?: unknown;
          })
        | null
        | undefined;
      return {
        ...base,
        vector: 'Network / IP',
        inputs: { ip: r?.ip || node.data.ipInput },
        results: r
          ? {
              country: r.geolocation?.country ?? legacy?.country ?? null,
              region: r.geolocation?.region ?? legacy?.region ?? null,
              city: r.geolocation?.city ?? legacy?.city ?? null,
              isp: r.network?.isp ?? legacy?.isp ?? null,
              org: r.network?.org ?? legacy?.org ?? null,
              asn: r.network?.asn ?? legacy?.asn ?? null,
              flags: {
                mobile: r.network?.mobile ?? legacy?.mobile,
                proxy: r.network?.proxy ?? legacy?.proxy,
                hosting: r.network?.hosting ?? legacy?.hosting,
              },
              rdap: r.registration ?? legacy?.rdap,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    }
    case 'identity':
      return {
        ...base,
        vector: 'Identity',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.query,
          type: node.data.queryType,
        },
        results: {
          foundProfiles: node.data.results
            .filter((r) => isIdentityResultFound(r))
            .map((r) => ({
              platform: getIdentityResultSiteName(r),
              url: r.url,
            })),
          totalChecked: node.data.results.length,
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'breach':
      return {
        ...base,
        vector: 'Breach / Credentials',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.query,
          type: node.data.queryType,
        },
        results: {
          breachCount: node.data.breaches.length,
          breaches: node.data.breaches.slice(0, 25).map((b) => ({
            breach_id: b.breach_id,
            breach_date: b.breach_date,
            data_classes: b.data_classes,
          })),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'crypto':
      return {
        ...base,
        vector: 'Blockchain / Crypto',
        inputs: {
          address: node.data.lastResult?.address || node.data.address,
          network: node.data.lastResult?.network || node.data.network,
        },
        results: node.data.lastResult
          ? {
              balance: node.data.lastResult.balance,
              totalReceived: node.data.lastResult.totalReceived,
              totalSent: node.data.lastResult.totalSent,
              txCount: node.data.lastResult.txCount,
              recentTxs: node.data.lastResult.recentTxs.slice(0, 5),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'web': {
      const r = node.data.lastResult;
      const legacy = r as
        | (typeof r & {
            title?: string | null;
            description?: string | null;
          })
        | null
        | undefined;
      return {
        ...base,
        vector: 'Web Stack',
        inputs: { url: r?.url || node.data.urlInput },
        results: r
          ? {
              status: r.status,
              title: r.meta?.title ?? legacy?.title ?? null,
              description: r.meta?.description ?? legacy?.description ?? null,
              technologies: r.technologies,
              headers: r.headers,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    }
    case 'phone':
      return {
        ...base,
        vector: 'Telecom / Phone',
        inputs: {
          phone: node.data.lastResult?.e164 || node.data.phoneInput,
          defaultCountry: node.data.defaultCountry,
        },
        results: node.data.lastResult
          ? {
              e164: node.data.lastResult.e164,
              international: node.data.lastResult.international,
              country: node.data.lastResult.country,
              region: node.data.lastResult.region,
              lineType: node.data.lastResult.lineType,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'code':
      return {
        ...base,
        vector: 'Code / Developer',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.query,
          searchType: node.data.lastSearchType || node.data.searchType,
        },
        results: {
          count: node.data.results.length,
          items: node.data.results.slice(0, 10),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'geo':
      return {
        ...base,
        vector: 'Geospatial',
        inputs: {
          lat: node.data.lastResult?.lat ?? node.data.latInput,
          lon: node.data.lastResult?.lon ?? node.data.lonInput,
        },
        results: node.data.lastResult
          ? {
              display_name: node.data.lastResult.display_name,
              address: node.data.lastResult.address,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'text':
      return {
        ...base,
        vector: 'Text Extraction',
        inputs: {
          textLength: node.data.rawText.length,
          preview: node.data.rawText.trim().slice(0, 200),
        },
        results: node.data.extracted ? { ...node.data.extracted } : {},
        aiAnalysis: null,
      };
    case 'image':
      return {
        ...base,
        vector: 'Visual / Image',
        inputs: {
          sourceLabel: node.data.sourceLabel ?? null,
          dimensions: node.data.dimensions ?? null,
        },
        results: {
          metadata: node.data.metadata ?? null,
          reverseSearchCount: node.data.reverseSearchResults?.length ?? 0,
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'exif':
      return {
        ...base,
        vector: 'EXIF Metadata',
        inputs: { sourceTitle: node.data.sourceTitle ?? null },
        results: node.data.summary ? { ...node.data.summary } : {},
        aiAnalysis: null,
      };
    case 'ocr':
      return {
        ...base,
        vector: 'OCR Text',
        inputs: { sourceTitle: node.data.sourceTitle ?? null },
        results: {
          extractedText: node.data.extractedText ?? '',
          confidence: node.data.confidence ?? null,
        },
        aiAnalysis: null,
      };
    case 'chat':
      return {
        ...base,
        vector: 'Analyst Thread',
        inputs: { messageCount: node.data.messages.length },
        results: {
          recentMessages: node.data.messages.slice(-6).map((m) => ({
            role: m.role,
            content: m.content.slice(0, 600),
          })),
        },
        aiAnalysis: null,
      };
    case 'result':
      return {
        ...base,
        vector: 'Forensic Output',
        inputs: { sourceSummary: node.data.sourceSummary },
        results: {
          analysisText: node.data.analysisText,
          updatedAt: node.data.updatedAt,
        },
        aiAnalysis: null,
      };
    case 'geoSpy':
      return {
        ...base,
        vector: 'Geospatial',
        inputs: { sourceTitle: node.data.sourceTitle ?? null },
        results: node.data.prediction ? { ...node.data.prediction } : {},
        aiAnalysis: null,
      };
    case 'geoIntel':
      return {
        ...base,
        vector: 'Geospatial',
        inputs: { sourceTitle: node.data.sourceTitle ?? null },
        results: { clues: node.data.clues },
        aiAnalysis: null,
      };
    case 'pivot':
      return {
        ...base,
        vector: 'Identity',
        inputs: {
          username: node.data.lastCheckedUsername || node.data.usernameInput,
        },
        results: {
          found: node.data.results.filter((r) => r.status === 'found'),
        },
        aiAnalysis: null,
      };
    case 'shodan':
      return {
        ...base,
        vector: 'Network / Shodan',
        inputs: {
          query: node.data.lastQuery || node.data.queryInput,
          mode: node.data.mode ?? null,
        },
        results: {
          total: node.data.total ?? node.data.results.length,
          hosts: node.data.results.slice(0, 10),
        },
        aiAnalysis: null,
      };
    case 'archive':
      return {
        ...base,
        vector: 'Web Archive',
        inputs: {
          url:
            node.data.reconResult?.target ||
            node.data.lastCheckedUrl ||
            node.data.urlInput,
        },
        results: node.data.reconResult
          ? {
              totalUniqueUrls: node.data.reconResult.totalUniqueUrls,
              firstCaptureDate: node.data.reconResult.firstCaptureDate,
              latestCaptureDate: node.data.reconResult.latestCaptureDate,
              urls: node.data.reconResult.urls.slice(0, 15),
            }
          : {
              snapshotCount: node.data.snapshots.length,
              snapshots: node.data.snapshots.slice(0, 10),
            },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'dork':
      return {
        ...base,
        vector: 'Search / Dorks',
        inputs: {
          targetType: node.data.targetType,
          sourceSummary: node.data.lastSourceSummary ?? null,
        },
        results: { dorks: node.data.dorks },
        aiAnalysis: null,
      };
    case 'forensics':
      return {
        ...base,
        vector: 'Visual Forensics',
        inputs: { sourceTitle: node.data.sourceTitle ?? null },
        results: {
          dimensions: node.data.dimensions ?? null,
          maxChannelDiff: node.data.maxChannelDiff ?? null,
          meanChannelDiff: node.data.meanChannelDiff ?? null,
        },
        aiAnalysis: null,
      };
    case 'social':
      return {
        ...base,
        vector: 'Social / Reddit',
        inputs: {
          username: node.data.lastResult?.profile.username || node.data.usernameInput,
        },
        results: node.data.lastResult
          ? {
              profile: node.data.lastResult.profile,
              topSubreddits: node.data.lastResult.topSubreddits,
              recentActivity: node.data.lastResult.recentActivity.slice(0, 5),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'bluesky':
      return {
        ...base,
        vector: 'Social / Bluesky',
        inputs: {
          handle: node.data.lastResult?.profile.handle || node.data.handleInput,
        },
        results: node.data.lastResult
          ? {
              profile: node.data.lastResult.profile,
              recentPosts: node.data.lastResult.recentPosts.slice(0, 5),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'email':
      return {
        ...base,
        vector: 'Email Infrastructure',
        inputs: {
          mode: node.data.mode,
          email: node.data.lastResult?.email || node.data.emailInput || null,
        },
        results: node.data.lastResult
          ? {
              domainIntel: node.data.lastResult.domainIntel,
              headersIntel: node.data.lastResult.headersIntel
                ? {
                    from: node.data.lastResult.headersIntel.from,
                    to: node.data.lastResult.headersIntel.to,
                    returnPath: node.data.lastResult.headersIntel.returnPath,
                    xOriginatingIp:
                      node.data.lastResult.headersIntel.xOriginatingIp,
                    hops: node.data.lastResult.headersIntel.hops.map((h) => ({
                      hop: h.hopNumber,
                      ip: h.ip,
                      fromHost: h.fromHost,
                      byHost: h.byHost,
                      timestamp: h.timestampIso ?? h.timestamp,
                    })),
                  }
                : null,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'search':
      return {
        ...base,
        vector: 'Web Search Intelligence',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.query || null,
        },
        results: {
          resultCount: node.data.results.length,
          results: node.data.results.slice(0, 10).map((item) => ({
            title: item.title,
            url: item.url,
            snippet: item.snippet,
          })),
        },
        aiAnalysis: null,
      };
    case 'whois':
      return {
        ...base,
        vector: 'Domain Registration (RDAP)',
        inputs: {
          domain: node.data.lastResult?.domain || node.data.domainInput || null,
        },
        results: node.data.lastResult
          ? {
              domain: node.data.lastResult.domain,
              registrar: node.data.lastResult.registrar,
              creationDate: node.data.lastResult.creationDate,
              expirationDate: node.data.lastResult.expirationDate,
              lastChangedDate: node.data.lastResult.lastChangedDate,
              registrantOrg: node.data.lastResult.isPrivacyProtected
                ? 'REDACTED'
                : node.data.lastResult.registrantOrg,
              isPrivacyProtected: node.data.lastResult.isPrivacyProtected,
              statuses: node.data.lastResult.statuses,
              nameservers: node.data.lastResult.nameservers,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'threatIntel':
      return {
        ...base,
        vector: 'Threat Intelligence (AlienVault OTX)',
        inputs: {
          indicator:
            node.data.lastResult?.indicator || node.data.indicatorInput || null,
          type: node.data.lastResult?.type || node.data.indicatorType,
        },
        results: node.data.lastResult
          ? {
              status:
                node.data.lastResult.pulseCount > 0
                  ? 'MALICIOUS / FLAGGED'
                  : 'CLEAN',
              pulseCount: node.data.lastResult.pulseCount,
              pulses: node.data.lastResult.pulses,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'docMeta':
      return {
        ...base,
        vector: 'Document Forensics (PDF Metadata & OCR)',
        inputs: {
          url: node.data.lastResult?.url || node.data.urlInput || null,
        },
        results: node.data.lastResult
          ? {
              fileName: node.data.lastResult.fileName,
              fileSizeBytes: node.data.lastResult.fileSizeBytes,
              pageCount: node.data.lastResult.pageCount,
              author: node.data.lastResult.author ?? 'Not present',
              creator: node.data.lastResult.creator ?? 'Not present',
              producer: node.data.lastResult.producer ?? 'Not present',
              creationDate: node.data.lastResult.creationDate,
              modDate: node.data.lastResult.modDate,
              title: node.data.lastResult.title,
              isScanned: node.data.lastResult.isScanned,
              ocrText: node.data.lastResult.ocrText
                ? node.data.lastResult.ocrText.slice(0, 800)
                : '',
              xmpTags: node.data.lastResult.xmpMetadata ?? {},
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'urlTrace':
      return {
        ...base,
        vector: 'Link Analysis (Redirect Tracer)',
        inputs: {
          url: node.data.lastResult?.originalUrl || node.data.urlInput || null,
        },
        results: node.data.lastResult
          ? {
              originalUrl: node.data.lastResult.originalUrl,
              finalUrl: node.data.lastResult.finalUrl,
              hopCount: node.data.lastResult.hops.length,
              hops: node.data.lastResult.hops,
              trackingParams: node.data.lastResult.trackingParams,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'paste':
      return {
        ...base,
        vector: 'Paste Site & Leak Intelligence (psbdmp)',
        inputs: {
          query: node.data.lastResult?.query || node.data.queryInput || null,
        },
        results: node.data.lastResult
          ? {
              totalFound: node.data.lastResult.totalFound,
              pastes: node.data.lastResult.pastes.map((p) => ({
                id: p.id,
                time: p.time,
                tags: p.tags,
                preview: p.rawText.slice(0, 400),
              })),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'favicon':
      return {
        ...base,
        vector: 'Infrastructure Pivoting (Favicon Hash)',
        inputs: {
          domain: node.data.lastResult?.domain || node.data.domainInput || null,
        },
        results: node.data.lastResult
          ? {
              faviconUrl: node.data.lastResult.faviconUrl,
              mmh3Hash: node.data.lastResult.hash,
              md5Hash: node.data.lastResult.md5,
            }
          : {},
        aiAnalysis: null,
      };
    case 'takeover':
      return {
        ...base,
        vector: 'Vulnerability Discovery (Subdomain Takeover)',
        inputs: {
          subdomain:
            node.data.lastResult?.subdomain || node.data.subdomainInput || null,
        },
        results: node.data.lastResult
          ? {
              cname: node.data.lastResult.cname,
              provider: node.data.lastResult.provider,
              isVulnerable: node.data.lastResult.isVulnerable,
              statusMessage: node.data.lastResult.statusMessage,
              evidence: node.data.lastResult.evidence,
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'cve':
      return {
        ...base,
        vector: 'Vulnerability Intelligence (NIST NVD)',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.queryInput || null,
        },
        results: {
          cveCount: node.data.results.length,
          cves: node.data.results.slice(0, 5).map((c) => ({
            id: c.id,
            baseScore: c.baseScore,
            baseSeverity: c.baseSeverity,
            description: c.description.slice(0, 300),
          })),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 's3':
      return {
        ...base,
        vector: 'Cloud Infrastructure (AWS S3)',
        inputs: {
          target: node.data.sanitizedTarget || node.data.targetInput || null,
        },
        results: {
          bucketCount: node.data.results.length,
          buckets: node.data.results.map((b) => ({
            bucketName: b.bucketName,
            url: b.url,
            status: b.status,
          })),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'twitter':
      return {
        ...base,
        vector: 'Social / X (Twitter)',
        inputs: {
          username:
            node.data.lastResult?.profile.username ||
            node.data.usernameInput ||
            null,
        },
        results: node.data.lastResult
          ? {
              profile: node.data.lastResult.profile,
              recentTweets: node.data.lastResult.tweets.slice(0, 5),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'urlhaus':
      return {
        ...base,
        vector: 'Malware Distribution (URLhaus)',
        inputs: {
          query: node.data.lastResult?.query || node.data.queryInput || null,
          type: node.data.lastResult?.type || node.data.queryType,
        },
        results: node.data.lastResult
          ? {
              queryStatus: node.data.lastResult.queryStatus,
              status: node.data.lastResult.status,
              urlCount: node.data.lastResult.urlCount,
              threat: node.data.lastResult.threat,
              tags: node.data.lastResult.tags,
              dateAdded: node.data.lastResult.dateAdded,
              entries: node.data.lastResult.entries.slice(0, 5),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'vtRep':
      return {
        ...base,
        vector: 'Passive DNS & Reputation (VirusTotal)',
        inputs: {
          target: node.data.lastResult?.target || node.data.targetInput || null,
          type: node.data.lastResult?.type || node.data.targetType,
        },
        results: node.data.lastResult
          ? {
              reputation: node.data.lastResult.reputation,
              lastAnalysisStats: node.data.lastResult.lastAnalysisStats,
              asOwner: node.data.lastResult.asOwner,
              asn: node.data.lastResult.asn,
              resolutions: node.data.lastResult.resolutions.slice(0, 10),
            }
          : {},
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'mapper':
      return {
        ...base,
        vector: 'Entity Relationship Map (Mermaid)',
        inputs: {
          nodeCount: node.data.nodeCount ?? 0,
        },
        results: {
          mermaidCode: node.data.mermaidCode,
          generatedAt: node.data.generatedAt ?? null,
        },
        aiAnalysis: null,
      };
    case 'bikroy':
      return {
        ...base,
        vector: 'Classifieds / Bikroy BD',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.queryInput || null,
        },
        results: {
          totalFound: node.data.results.length,
          topResults: node.data.results.slice(0, 5).map((item) => ({
            title: item.title,
            seller: item.seller ?? 'Unspecified',
            location: item.location ?? 'Unspecified',
            price: item.price ?? null,
            url: item.url,
          })),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'bdjobs':
      return {
        ...base,
        vector: 'Employment / BDJobs',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.queryInput || null,
        },
        results: {
          totalFound: node.data.results.length,
          topResults: node.data.results.slice(0, 5).map((item) => ({
            title: item.jobTitle,
            company: item.company ?? 'Unspecified',
            location: item.location ?? 'Unspecified',
            deadline: item.deadline ?? null,
            url: item.url,
          })),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'telegramGlobal':
      return {
        ...base,
        vector: 'Telegram Global Channel Search (MTProto)',
        inputs: {
          query: node.data.lastCheckedQuery || node.data.queryInput || null,
        },
        results: {
          totalFound: node.data.results.length,
          topMessages: node.data.results.slice(0, 5).map((m) => ({
            channelName: m.channelName,
            date: m.date,
            senderId: m.senderId,
            snippet: m.messageText.slice(0, 400),
          })),
        },
        aiAnalysis: node.data.aiAnalysis ?? null,
      };
    case 'geoIntel':
      return {
        ...base,
        vector: 'Probabilistic GEOINT Feature Extraction',
        inputs: {
          sourceTitle: node.data.sourceTitle ?? null,
        },
        results: {
          features: node.data.features ?? [],
          country_hint: node.data.countryHint ?? null,
          clueCount: node.data.clues.length,
        },
        aiAnalysis: null,
      };
    case 'overpass':
      return {
        ...base,
        vector: 'Overpass QL Spatial Geolocation',
        inputs: {
          features: node.data.featuresInput || null,
          bbox: node.data.bboxInput || null,
          countryHint: node.data.countryHint ?? null,
        },
        results: {
          candidateCount: node.data.results.length,
          topCandidates: node.data.results.slice(0, 5).map((c) => ({
            lat: c.lat,
            lon: c.lon,
            tags: c.tags,
            streetViewUrl: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${c.lat},${c.lon}`,
          })),
        },
        aiAnalysis: null,
      };
    default:
      return {
        ...base,
        vector: 'OSINT Source',
        inputs: {},
        results: {},
        aiAnalysis: null,
      };
  }
}

/**
 * Compiles structured JSON dossier data from all upstream nodes connected to `reportNodeId`.
 */
export function compileReportDossier(params: {
  reportNodeId: string;
  reportTitle: string;
  nodes: OsintNode[];
  edges: Edge[];
  generatedAt?: string;
}): CompiledDossierJson {
  const upstream = collectUpstreamNodesForReport(
    params.reportNodeId,
    params.nodes,
    params.edges,
  );
  const generatedAt = params.generatedAt ?? new Date().toISOString();

  const caseMetaEntry = upstream.find(({ node }) => node.data.kind === 'caseMeta');
  const caseMetadata: CompiledCaseMetadata | null =
    caseMetaEntry && caseMetaEntry.node.data.kind === 'caseMeta'
      ? {
          caseId:
            caseMetaEntry.node.data.caseId.trim() ||
            caseMetaEntry.node.data.title.trim() ||
            'Unspecified Case',
          analystName:
            caseMetaEntry.node.data.analystName.trim() || 'Unassigned',
          targetDescription:
            caseMetaEntry.node.data.targetDescription.trim() || 'N/A',
          classification: caseMetaEntry.node.data.classification,
          date: generatedAt.slice(0, 10),
        }
      : null;

  const sources = upstream
    .filter(({ node }) => node.data.kind !== 'caseMeta')
    .map(({ node, hopDistance }) => summarizeNodeForDossier(node, hopDistance));
  const vectors = Array.from(new Set(sources.map((s) => s.vector)));

  return {
    title: params.reportTitle.trim() || 'Intelligence Dossier',
    generatedAt,
    nodeCount: sources.length,
    vectors,
    caseMetadata,
    executiveSummary: null,
    aiModelUsed: null,
    sources,
  };
}

/**
 * Builds the LLM prompt for Executive Summary synthesis from a compiled dossier.
 */
export function buildReportExecutiveSummaryPrompt(
  dossier: CompiledDossierJson,
): string {
  const payload = JSON.stringify(
    {
      title: dossier.title,
      generatedAt: dossier.generatedAt,
      ...(dossier.caseMetadata ? { caseMetadata: dossier.caseMetadata } : {}),
      vectors: dossier.vectors,
      sources: dossier.sources,
    },
    null,
    2,
  );
  const maxChars = 24_000;
  const trimmedPayload =
    payload.length > maxChars
      ? `${payload.slice(0, maxChars)}\n... [truncated]`
      : payload;

  return `${REPORT_EXECUTIVE_SUMMARY_PROMPT}\n\nCollected OSINT Data (JSON):\n\`\`\`json\n${trimmedPayload}\n\`\`\``;
}

function formatPrimitiveValue(value: unknown): string {
  if (value === null || value === undefined) return 'N/A';
  if (typeof value === 'string') return value.trim() || 'N/A';
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return 'None';
    const simple = value.every(
      (item) =>
        typeof item === 'string' ||
        typeof item === 'number' ||
        typeof item === 'boolean',
    );
    if (simple) {
      return value.slice(0, 12).join(', ') + (value.length > 12 ? ` (+${value.length - 12} more)` : '');
    }
    return `${value.length} item(s)`;
  }
  return JSON.stringify(value);
}

/**
 * Renders a formatted Markdown intelligence dossier, prepending the AI Executive Summary.
 */
export function renderDossierMarkdown(dossier: CompiledDossierJson): string {
  const lines: string[] = [];

  if (dossier.caseMetadata) {
    lines.push(
      '## CASE METADATA',
      '',
      `- **Case ID / Name:** ${dossier.caseMetadata.caseId}`,
      `- **Analyst:** ${dossier.caseMetadata.analystName}`,
      `- **Date:** ${dossier.caseMetadata.date}`,
      `- **Classification:** **${dossier.caseMetadata.classification}**`,
      `- **Target Description:** ${dossier.caseMetadata.targetDescription}`,
      '',
      '---',
      '',
    );
  }

  lines.push(
    `# ${dossier.title}`,
    '',
    `- **Generated:** ${dossier.generatedAt}`,
    `- **Connected Sources:** ${dossier.nodeCount}`,
    `- **Vectors:** ${dossier.vectors.length > 0 ? dossier.vectors.join(', ') : 'None'}`,
  );

  if (dossier.aiModelUsed) {
    lines.push(`- **Synthesis Model:** \`${dossier.aiModelUsed}\``);
  }

  lines.push('', '## Executive Summary', '');
  if (dossier.executiveSummary?.trim()) {
    lines.push(dossier.executiveSummary.trim());
  } else {
    lines.push(
      '_Executive summary unavailable (configure an active LLM provider to synthesize multi-vector findings)._',
    );
  }

  lines.push('', '---', '', '## Collected Intelligence', '');

  for (const src of dossier.sources) {
    lines.push(`### ${src.title} (${src.vector})`);
    if (src.metadata) {
      const sourceTimePart = src.metadata.sourceTime
        ? ` | **Source Time:** ${src.metadata.sourceTime}`
        : '';
      lines.push(
        `**Observation:** [${src.metadata.observation}] | **Confidence:** [${src.metadata.confidence}] | **Source:** ${src.metadata.source} | **Collected:** ${src.metadata.collectionTime}${sourceTimePart}`,
      );
    }
    lines.push('');

    const inputEntries = Object.entries(src.inputs).filter(
      ([, v]) => v !== null && v !== undefined && v !== '',
    );
    if (inputEntries.length > 0) {
      lines.push('**Inputs:**');
      for (const [k, v] of inputEntries) {
        lines.push(`- **${k}:** \`${formatPrimitiveValue(v)}\``);
      }
      lines.push('');
    }

    const resultEntries = Object.entries(src.results).filter(
      ([, v]) => v !== null && v !== undefined,
    );
    if (resultEntries.length > 0) {
      lines.push('**Findings:**');
      if (src.kind === 'docMeta') {
        const res = src.results as Record<string, unknown>;
        if (res.fileName) lines.push(`- **Document:** \`${String(res.fileName)}\``);
        lines.push(`- **Author:** ${formatPrimitiveValue(res.author)}`);
        lines.push(`- **Creator:** ${formatPrimitiveValue(res.creator)}`);
        if (res.producer) {
          lines.push(`- **Producer:** ${formatPrimitiveValue(res.producer)}`);
        }
        if (res.creationDate) {
          lines.push(`- **Created:** ${formatPrimitiveValue(res.creationDate)}`);
        }
        if (res.modDate) {
          lines.push(`- **Modified:** ${formatPrimitiveValue(res.modDate)}`);
        }
        lines.push(
          `- **Scanned Document (OCR):** ${res.isScanned ? 'Yes' : 'No'}`,
        );
        const xmpObj =
          res.xmpTags && typeof res.xmpTags === 'object' && !Array.isArray(res.xmpTags)
            ? (res.xmpTags as Record<string, unknown>)
            : {};
        const xmpPairs = Object.entries(xmpObj).filter(
          ([, xv]) => xv !== null && xv !== undefined && String(xv).trim() !== '',
        );
        if (xmpPairs.length > 0) {
          lines.push('- **XMP Metadata Tags:**');
          for (const [xk, xv] of xmpPairs) {
            lines.push(`  - \`${xk}\`: ${formatPrimitiveValue(xv)}`);
          }
        }
        const ocrSnippet =
          typeof res.ocrText === 'string' ? res.ocrText.trim() : '';
        if (ocrSnippet) {
          lines.push(
            '- **Extracted OCR Text (Truncated):**',
            '',
            '```text',
            ocrSnippet,
            '```',
          );
        }
      } else if (src.kind === 'bikroy') {
        const res = src.results as {
          totalFound?: number;
          topResults?: Array<{
            title: string;
            seller: string;
            location: string;
            price?: string | null;
            url?: string;
          }>;
        };
        const items = Array.isArray(res.topResults) ? res.topResults : [];
        lines.push(`- **Total Listings Found:** ${res.totalFound ?? items.length}`);
        if (items.length > 0) {
          lines.push(`- **Top ${items.length} Bikroy Listings:**`);
          items.forEach((item, idx) => {
            const pricePart = item.price ? ` | Price: ${item.price}` : '';
            lines.push(
              `  ${idx + 1}. **${item.title}** — Seller: ${item.seller} | Location: ${item.location}${pricePart}`,
            );
          });
        }
      } else if (src.kind === 'bdjobs') {
        const res = src.results as {
          totalFound?: number;
          topResults?: Array<{
            title: string;
            company: string;
            location: string;
            deadline?: string | null;
            url?: string;
          }>;
        };
        const items = Array.isArray(res.topResults) ? res.topResults : [];
        lines.push(`- **Total Postings Found:** ${res.totalFound ?? items.length}`);
        if (items.length > 0) {
          lines.push(`- **Top ${items.length} BDJobs Postings:**`);
          items.forEach((item, idx) => {
            const deadlinePart = item.deadline
              ? ` | Deadline: ${item.deadline}`
              : '';
            lines.push(
              `  ${idx + 1}. **${item.title}** — Company: ${item.company} | Location: ${item.location}${deadlinePart}`,
            );
          });
        }
      } else if (src.kind === 'telegramGlobal') {
        const res = src.results as {
          totalFound?: number;
          topMessages?: Array<{
            channelName: string;
            date?: string;
            senderId?: string | null;
            snippet: string;
          }>;
        };
        const msgs = Array.isArray(res.topMessages) ? res.topMessages : [];
        lines.push(`- **Total Channel Matches:** ${res.totalFound ?? msgs.length}`);
        if (msgs.length > 0) {
          lines.push(`- **Top ${msgs.length} Telegram Message Snippets:**`);
          msgs.forEach((msg, idx) => {
            const cleanSnippet = msg.snippet.replace(/\r?\n+/g, ' ').trim();
            const datePart = msg.date ? ` (${msg.date.slice(0, 16)})` : '';
            lines.push(
              `  ${idx + 1}. **[${msg.channelName}]**${datePart}: \`${cleanSnippet}\``,
            );
          });
        }
      } else {
        for (const [k, v] of resultEntries) {
          if (Array.isArray(v) && v.length > 0 && typeof v[0] === 'object') {
            lines.push(`- **${k}:** ${v.length} record(s)`);
            for (const item of v.slice(0, 8)) {
              lines.push(`  - \`${JSON.stringify(item)}\``);
            }
          } else if (typeof v === 'object' && !Array.isArray(v)) {
            const subEntries = Object.entries(v as Record<string, unknown>).filter(
              ([, sv]) => sv !== null && sv !== undefined && sv !== '',
            );
            if (subEntries.length > 0) {
              lines.push(`- **${k}:**`);
              for (const [sk, sv] of subEntries) {
                lines.push(`  - ${sk}: ${formatPrimitiveValue(sv)}`);
              }
            }
          } else {
            lines.push(`- **${k}:** ${formatPrimitiveValue(v)}`);
          }
        }
      }
      lines.push('');
    }

    if (src.aiAnalysis?.trim()) {
      lines.push('**Node Analyst Notes:**', '', src.aiAnalysis.trim(), '');
    }
  }

  return lines.join('\n').trim() + '\n';
}

export function buildExportFilename(
  title: string,
  ext: 'md' | 'json' | 'svg' | 'pdf',
  date = new Date(),
): string {
  const slug = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  const stamp = date.toISOString().slice(0, 10);
  return `${slug || 'trace-dossier'}-${stamp}.${ext}`;
}

export function triggerBrowserDownload(
  content: string,
  filename: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
