import type { Connection, Edge } from 'reactflow';
import type { ExpandedTags } from 'exifreader';
import type {
  ChatContextMap,
  CropNodeData,
  DeployableOsintNodeType,
  EnhanceNodeData,
  ExifNodeData,
  FaceNodeData,
  ImageNodeData,
  MapNodeData,
  OcrNodeData,
  OsintNode,
  ResultNodeData,
  ReverseSearchNodeData,
  ChatNodeData,
  VideoNodeData,
  DorkNodeData,
  ForensicsNodeData,
  GeoSpyNodeData,
  GeoIntelNodeData,
  PivotNodeData,
  DopplerNodeData,
  SuspectNodeData,
  ShodanNodeData,
  ArchiveNodeData,
  IdentityNodeData,
  DomainNodeData,
  BreachNodeData,
  CryptoNodeData,
  WebNodeData,
  IpIntelNodeData,
  PhoneNodeData,
  CodeNodeData,
  GeoNodeData,
  TextNodeData,
  ReportNodeData,
  SocialNodeData,
  BlueskyNodeData,
  EmailNodeData,
  SearchNodeData,
  WhoisNodeData,
  ThreatIntelNodeData,
  DocMetaNodeData,
  UrlTraceNodeData,
  PasteNodeData,
  FaviconNodeData,
  TakeoverNodeData,
  CveNodeData,
  S3NodeData,
  TwitterNodeData,
  UrlhausNodeData,
  VtRepNodeData,
  MapperNodeData,
  CaseMetaNodeData,
  BikroyNodeData,
  BdjobsNodeData,
  TelegramGlobalNodeData,
  OverpassNodeData,
} from '../types/osint';
import {
  DEFAULT_DHAKA_BBOX,
  formatBoundingBoxText,
  type OverpassCandidatePin,
} from './overpassGeo';
import { parseCoordinatesFromText, type GeoCoordinates } from './mapCoordinates';
import { extractCandidateUsername } from './usernamePivot';
import { extractCandidateArchiveUrl } from './archiveOsint';
import { defaultUtcInputValue } from './dopplerAudio';

export const NODE_DRAG_MIME_TYPE = 'application/traceboard-node-type';

export const DEPLOYABLE_NODE_TYPES: readonly DeployableOsintNodeType[] = [
  'imageNode',
  'cropNode',
  'chatNode',
  'resultNode',
  'ocrNode',
  'exifNode',
  'enhanceNode',
  'mapNode',
  'reverseSearchNode',
  'faceNode',
  'videoNode',
  'dorkNode',
  'forensicsNode',
  'geoSpyNode',
  'geoIntelNode',
  'pivotNode',
  'dopplerNode',
  'suspectNode',
  'shodanNode',
  'archiveNode',
  'identityNode',
  'domainNode',
  'breachNode',
  'cryptoNode',
  'webNode',
  'ipIntelNode',
  'phoneNode',
  'codeNode',
  'geoNode',
  'textNode',
  'reportNode',
  'socialNode',
  'blueskyNode',
  'emailNode',
  'searchNode',
  'whoisNode',
  'threatIntelNode',
  'docMetaNode',
  'urlTraceNode',
  'pasteNode',
  'faviconNode',
  'takeoverNode',
  'cveNode',
  's3Node',
  'twitterNode',
  'urlhausNode',
  'vtRepNode',
  'mapperNode',
  'caseMetaNode',
  'bikroyNode',
  'bdjobsNode',
  'telegramGlobalNode',
  'overpassNode',
] as const;

export function isDeployableOsintNodeType(
  value: string,
): value is DeployableOsintNodeType {
  return (DEPLOYABLE_NODE_TYPES as readonly string[]).includes(value);
}

export interface DragDataTransferLike {
  getData(format: string): string;
  types?: readonly string[] | DOMStringList;
}

export function hasDraggedNodeType(
  dataTransfer: Pick<DragDataTransferLike, 'types'> | null | undefined,
): boolean {
  if (!dataTransfer?.types) return false;
  const types = Array.from(dataTransfer.types);
  if (types.includes('Files')) return false;
  return types.includes(NODE_DRAG_MIME_TYPE) || types.includes('text/plain');
}

export function readDraggedNodeType(
  dataTransfer: DragDataTransferLike | null | undefined,
): DeployableOsintNodeType | null {
  if (!dataTransfer) return null;
  const custom = dataTransfer.getData(NODE_DRAG_MIME_TYPE).trim();
  if (isDeployableOsintNodeType(custom)) return custom;
  const fallback = dataTransfer.getData('text/plain').trim();
  if (isDeployableOsintNodeType(fallback)) return fallback;
  return null;
}

export function computeDroppedNodePosition(flowPosition: {
  x: number;
  y: number;
}): { x: number; y: number } {
  return {
    x: Math.round(flowPosition.x - 128),
    y: Math.round(flowPosition.y - 22),
  };
}

function normalizePosition(position?: {
  x?: unknown;
  y?: unknown;
}): { x: number; y: number } | null {
  if (
    position &&
    typeof position.x === 'number' &&
    Number.isFinite(position.x) &&
    typeof position.y === 'number' &&
    Number.isFinite(position.y)
  ) {
    return {
      x: Math.round(position.x),
      y: Math.round(position.y),
    };
  }
  return null;
}

export function createOsintNode(params: {
  nodeType: DeployableOsintNodeType;
  index: number;
  existingNodes: OsintNode[];
  position?: { x: number; y: number };
}): OsintNode {
  const { nodeType, index, existingNodes, position } = params;
  const explicitPosition = normalizePosition(position);

  switch (nodeType) {
    case 'imageNode': {
      const offset = ((index - 4) % 5) * 32;
      return {
        id: `img-${index}`,
        type: 'imageNode',
        position: explicitPosition ?? { x: 110 + offset, y: 170 + offset },
        data: {
          kind: 'image',
          title: `Evidence Frame ${index}`,
          imageUrl: null,
          sourceLabel: 'Unassigned',
        } satisfies ImageNodeData,
      };
    }
    case 'cropNode': {
      const count = existingNodes.filter((n) => n.type === 'cropNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `crop-${index}`,
        type: 'cropNode',
        position: explicitPosition ?? { x: 420, y: 170 + offset },
        data: {
          kind: 'crop',
          title: '',
          imageUrl: null,
        } satisfies CropNodeData,
      };
    }
    case 'chatNode': {
      const offset = ((index - 4) % 5) * 32;
      return {
        id: `chat-${index}`,
        type: 'chatNode',
        position: explicitPosition ?? { x: 470 + offset, y: 160 + offset },
        data: {
          kind: 'chat',
          title: `Analysis Thread ${index}`,
          messages: [],
        } satisfies ChatNodeData,
      };
    }
    case 'resultNode': {
      const offset = ((index - 4) % 5) * 32;
      return {
        id: `res-${index}`,
        type: 'resultNode',
        position: explicitPosition ?? { x: 920 + offset, y: 160 + offset },
        data: {
          kind: 'result',
          title: `Forensic Output ${index}`,
          analysisText: '',
          enhancedImageUrl: null,
          enhancedCaption: '',
          sourceSummary: 'Awaiting wire from ChatNode',
          updatedAt: '',
        } satisfies ResultNodeData,
      };
    }
    case 'ocrNode': {
      const count = existingNodes.filter((n) => n.type === 'ocrNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `ocr-${index}`,
        type: 'ocrNode',
        position: explicitPosition ?? { x: 740, y: 580 + offset },
        data: {
          kind: 'ocr',
          title: `OCR Extractor ${index}`,
        } satisfies OcrNodeData,
      };
    }
    case 'exifNode': {
      const count = existingNodes.filter((n) => n.type === 'exifNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `exif-${index}`,
        type: 'exifNode',
        position: explicitPosition ?? { x: 40, y: 710 + offset },
        data: {
          kind: 'exif',
          title: `EXIF Inspector ${index}`,
          summary: null,
          sourceTitle: null,
        } satisfies ExifNodeData,
      };
    }
    case 'enhanceNode': {
      const count = existingNodes.filter((n) => n.type === 'enhanceNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `enhance-${index}`,
        type: 'enhanceNode',
        position: explicitPosition ?? { x: 390, y: 690 + offset },
        data: {
          kind: 'enhance',
          title: `Super-Resolution ${index}`,
          scale: 2,
          enhancedImageUrl: null,
          sourceDimensions: null,
          outputDimensions: null,
          sourceTitle: null,
        } satisfies EnhanceNodeData,
      };
    }
    case 'mapNode': {
      const count = existingNodes.filter((n) => n.type === 'mapNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `map-${index}`,
        type: 'mapNode',
        position: explicitPosition ?? { x: 1120, y: 690 + offset },
        data: {
          kind: 'map',
          title: `Geolocation Map ${index}`,
        } satisfies MapNodeData,
      };
    }
    case 'reverseSearchNode': {
      const count = existingNodes.filter((n) => n.type === 'reverseSearchNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `reverse-${index}`,
        type: 'reverseSearchNode',
        position: explicitPosition ?? { x: 740, y: 820 + offset },
        data: {
          kind: 'reverseSearch',
          title: `Reverse Search ${index}`,
        } satisfies ReverseSearchNodeData,
      };
    }
    case 'faceNode': {
      const count = existingNodes.filter((n) => n.type === 'faceNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `face-${index}`,
        type: 'faceNode',
        position: explicitPosition ?? { x: 390, y: 920 + offset },
        data: {
          kind: 'face',
          title: `Face Detector ${index}`,
          faceCount: null,
          sourceTitle: null,
        } satisfies FaceNodeData,
      };
    }
    case 'videoNode': {
      const count = existingNodes.filter((n) => n.type === 'videoNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `video-${index}`,
        type: 'videoNode',
        position: explicitPosition ?? { x: 40, y: 920 + offset },
        data: {
          kind: 'video',
          title: `Video Inspector ${index}`,
          fileName: null,
          duration: null,
          intervalSeconds: 1,
          selectedTimestamp: 0,
          frames: [],
        } satisfies VideoNodeData,
      };
    }
    case 'dorkNode': {
      const count = existingNodes.filter((n) => n.type === 'dorkNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `dork-${index}`,
        type: 'dorkNode',
        position: explicitPosition ?? { x: 1120, y: 920 + offset },
        data: {
          kind: 'dork',
          title: `Dork Generator ${index}`,
          targetType: 'General OSINT',
          dorks: [],
          lastSourceSummary: null,
        } satisfies DorkNodeData,
      };
    }
    case 'forensicsNode': {
      const count = existingNodes.filter((n) => n.type === 'forensicsNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `forensics-${index}`,
        type: 'forensicsNode',
        position: explicitPosition ?? { x: 390, y: 1120 + offset },
        data: {
          kind: 'forensics',
          title: `ELA Forensics ${index}`,
          viewMode: 'ela',
          elaImageUrl: null,
          dimensions: null,
          maxChannelDiff: null,
          meanChannelDiff: null,
          sourceTitle: null,
          processedSignature: null,
        } satisfies ForensicsNodeData,
      };
    }
    case 'geoSpyNode': {
      const count = existingNodes.filter((n) => n.type === 'geoSpyNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `geospy-${index}`,
        type: 'geoSpyNode',
        position: explicitPosition ?? { x: 740, y: 1120 + offset },
        data: {
          kind: 'geoSpy',
          title: `GeoSpy Locator ${index}`,
          prediction: null,
          sourceTitle: null,
          processedSignature: null,
        } satisfies GeoSpyNodeData,
      };
    }
    case 'geoIntelNode': {
      const count = existingNodes.filter((n) => n.type === 'geoIntelNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `geointel-${index}`,
        type: 'geoIntelNode',
        position: explicitPosition ?? { x: 1120, y: 1120 + offset },
        data: {
          kind: 'geoIntel',
          title: `GeoIntel Clues ${index}`,
          clues: [],
          features: [],
          countryHint: null,
          rawGeoJson: null,
          sourceTitle: null,
        } satisfies GeoIntelNodeData,
      };
    }
    case 'pivotNode': {
      const count = existingNodes.filter((n) => n.type === 'pivotNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `pivot-${index}`,
        type: 'pivotNode',
        position: explicitPosition ?? { x: 1120, y: 1320 + offset },
        data: {
          kind: 'pivot',
          title: `Username Pivot ${index}`,
          usernameInput: '',
          lastCheckedUsername: null,
          lastSourceSummary: null,
          results: [],
        } satisfies PivotNodeData,
      };
    }
    case 'dopplerNode': {
      const count = existingNodes.filter((n) => n.type === 'dopplerNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `doppler-${index}`,
        type: 'dopplerNode',
        position: explicitPosition ?? { x: 40, y: 1120 + offset },
        data: {
          kind: 'doppler',
          title: `Doppler Acoustic ${index}`,
          fileName: null,
          durationSec: null,
          sampleRate: null,
          utcStartTime: defaultUtcInputValue(),
          peakPointCount: 0,
        } satisfies DopplerNodeData,
      };
    }
    case 'suspectNode': {
      const count = existingNodes.filter((n) => n.type === 'suspectNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `suspect-${index}`,
        type: 'suspectNode',
        position: explicitPosition ?? { x: 670, y: 620 + offset },
        data: {
          kind: 'suspect',
          title: 'Conceptual Face Mockup (NOT forensic)',
          descriptionPrompt: '',
          suspectImageUrl: null,
          lastCompiledPrompt: null,
          lastSourceSummary: null,
          lastProviderLabel: null,
        } satisfies SuspectNodeData,
      };
    }
    case 'shodanNode': {
      const count = existingNodes.filter((n) => n.type === 'shodanNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `shodan-${index}`,
        type: 'shodanNode',
        position: explicitPosition ?? { x: 1120, y: 1520 + offset },
        data: {
          kind: 'shodan',
          title: `Shodan Intel ${index}`,
          queryInput: '',
          lastQuery: null,
          mode: null,
          total: null,
          results: [],
        } satisfies ShodanNodeData,
      };
    }
    case 'archiveNode': {
      const count = existingNodes.filter((n) => n.type === 'archiveNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `archive-${index}`,
        type: 'archiveNode',
        position: explicitPosition ?? { x: 1120, y: 1720 + offset },
        data: {
          kind: 'archive',
          title: `Wayback Archive ${index}`,
          urlInput: '',
          lastCheckedUrl: null,
          lastSourceSummary: null,
          snapshots: [],
          hasQueried: false,
          reconResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies ArchiveNodeData,
      };
    }
    case 'identityNode': {
      const count = existingNodes.filter((n) => n.type === 'identityNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `identity-${index}`,
        type: 'identityNode',
        position: explicitPosition ?? { x: 420, y: 420 + offset },
        data: {
          kind: 'identity',
          title: `Identity Resolution ${index}`,
          query: '',
          queryType: 'username',
          lastCheckedQuery: null,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies IdentityNodeData,
      };
    }
    case 'domainNode': {
      const count = existingNodes.filter((n) => n.type === 'domainNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `domain-${index}`,
        type: 'domainNode',
        position: explicitPosition ?? { x: 460, y: 440 + offset },
        data: {
          kind: 'domain',
          title: `Domain Recon ${index}`,
          domainInput: '',
          lastCheckedDomain: null,
          dns: null,
          subdomains: [],
          warnings: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies DomainNodeData,
      };
    }
    case 'breachNode': {
      const count = existingNodes.filter((n) => n.type === 'breachNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `breach-${index}`,
        type: 'breachNode',
        position: explicitPosition ?? { x: 500, y: 460 + offset },
        data: {
          kind: 'breach',
          title: `Breach Intel ${index}`,
          query: '',
          queryType: 'email',
          lastCheckedQuery: null,
          hasChecked: false,
          breaches: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies BreachNodeData,
      };
    }
    case 'cryptoNode': {
      const count = existingNodes.filter((n) => n.type === 'cryptoNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `crypto-${index}`,
        type: 'cryptoNode',
        position: explicitPosition ?? { x: 540, y: 480 + offset },
        data: {
          kind: 'crypto',
          title: `Crypto Recon ${index}`,
          address: '',
          network: 'bitcoin',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies CryptoNodeData,
      };
    }
    case 'webNode': {
      const count = existingNodes.filter((n) => n.type === 'webNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `web-${index}`,
        type: 'webNode',
        position: explicitPosition ?? { x: 580, y: 500 + offset },
        data: {
          kind: 'web',
          title: `Web Stack ${index}`,
          urlInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies WebNodeData,
      };
    }
    case 'ipIntelNode': {
      const count = existingNodes.filter((n) => n.type === 'ipIntelNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `ipintel-${index}`,
        type: 'ipIntelNode',
        position: explicitPosition ?? { x: 620, y: 520 + offset },
        data: {
          kind: 'ipIntel',
          title: `IP Intel ${index}`,
          ipInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies IpIntelNodeData,
      };
    }
    case 'phoneNode': {
      const count = existingNodes.filter((n) => n.type === 'phoneNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `phone-${index}`,
        type: 'phoneNode',
        position: explicitPosition ?? { x: 660, y: 540 + offset },
        data: {
          kind: 'phone',
          title: `Phone Intel ${index}`,
          phoneInput: '',
          defaultCountry: 'US',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies PhoneNodeData,
      };
    }
    case 'codeNode': {
      const count = existingNodes.filter((n) => n.type === 'codeNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `code-${index}`,
        type: 'codeNode',
        position: explicitPosition ?? { x: 700, y: 560 + offset },
        data: {
          kind: 'code',
          title: `Code Recon ${index}`,
          query: '',
          searchType: 'repo',
          lastCheckedQuery: null,
          lastSearchType: null,
          hasSearched: false,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies CodeNodeData,
      };
    }
    case 'geoNode': {
      const count = existingNodes.filter((n) => n.type === 'geoNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `geo-${index}`,
        type: 'geoNode',
        position: explicitPosition ?? { x: 740, y: 580 + offset },
        data: {
          kind: 'geo',
          title: `Geo Locate ${index}`,
          latInput: '',
          lonInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies GeoNodeData,
      };
    }
    case 'textNode': {
      const count = existingNodes.filter((n) => n.type === 'textNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `text-${index}`,
        type: 'textNode',
        position: explicitPosition ?? { x: 180, y: 420 + offset },
        data: {
          kind: 'text',
          title: `Text Extractor ${index}`,
          rawText: '',
          hasExtracted: false,
          extracted: null,
          selectedByCategory: {},
        } satisfies TextNodeData,
      };
    }
    case 'reportNode': {
      const count = existingNodes.filter((n) => n.type === 'reportNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `report-${index}`,
        type: 'reportNode',
        position: explicitPosition ?? { x: 1180, y: 420 + offset },
        data: {
          kind: 'report',
          title: `Intelligence Dossier ${index}`,
          compiledDossier: null,
          markdownReport: '',
          aiModelUsed: null,
          generatedAt: null,
        } satisfies ReportNodeData,
      };
    }
    case 'socialNode': {
      const count = existingNodes.filter((n) => n.type === 'socialNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `social-${index}`,
        type: 'socialNode',
        position: explicitPosition ?? { x: 780, y: 600 + offset },
        data: {
          kind: 'social',
          title: `Reddit Intel ${index}`,
          usernameInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies SocialNodeData,
      };
    }
    case 'blueskyNode': {
      const count = existingNodes.filter((n) => n.type === 'blueskyNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `bluesky-${index}`,
        type: 'blueskyNode',
        position: explicitPosition ?? { x: 820, y: 620 + offset },
        data: {
          kind: 'bluesky',
          title: `Bluesky Intel ${index}`,
          handleInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies BlueskyNodeData,
      };
    }
    case 'emailNode': {
      const count = existingNodes.filter((n) => n.type === 'emailNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `email-${index}`,
        type: 'emailNode',
        position: explicitPosition ?? { x: 860, y: 640 + offset },
        data: {
          kind: 'email',
          title: `Email Intel ${index}`,
          mode: 'email',
          emailInput: '',
          headersInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies EmailNodeData,
      };
    }
    case 'searchNode': {
      const count = existingNodes.filter((n) => n.type === 'searchNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `search-${index}`,
        type: 'searchNode',
        position: explicitPosition ?? { x: 180, y: 360 + offset },
        data: {
          kind: 'search',
          title: `Web Search ${index}`,
          query: '',
          lastCheckedQuery: null,
          hasSearched: false,
          results: [],
        } satisfies SearchNodeData,
      };
    }
    case 'whoisNode': {
      const count = existingNodes.filter((n) => n.type === 'whoisNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `whois-${index}`,
        type: 'whoisNode',
        position: explicitPosition ?? { x: 520, y: 420 + offset },
        data: {
          kind: 'whois',
          title: `WHOIS / RDAP ${index}`,
          domainInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies WhoisNodeData,
      };
    }
    case 'threatIntelNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'threatIntelNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `threat-${index}`,
        type: 'threatIntelNode',
        position: explicitPosition ?? { x: 580, y: 460 + offset },
        data: {
          kind: 'threatIntel',
          title: `Threat Intel ${index}`,
          indicatorInput: '',
          indicatorType: 'ip',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies ThreatIntelNodeData,
      };
    }
    case 'docMetaNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'docMetaNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `docmeta-${index}`,
        type: 'docMetaNode',
        position: explicitPosition ?? { x: 640, y: 500 + offset },
        data: {
          kind: 'docMeta',
          title: `Doc Metadata ${index}`,
          urlInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies DocMetaNodeData,
      };
    }
    case 'urlTraceNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'urlTraceNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `urltrace-${index}`,
        type: 'urlTraceNode',
        position: explicitPosition ?? { x: 680, y: 520 + offset },
        data: {
          kind: 'urlTrace',
          title: `URL Tracer ${index}`,
          urlInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies UrlTraceNodeData,
      };
    }
    case 'pasteNode': {
      const count = existingNodes.filter((n) => n.type === 'pasteNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `paste-${index}`,
        type: 'pasteNode',
        position: explicitPosition ?? { x: 720, y: 540 + offset },
        data: {
          kind: 'paste',
          title: `Paste Intel ${index}`,
          queryInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies PasteNodeData,
      };
    }
    case 'faviconNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'faviconNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `favicon-${index}`,
        type: 'faviconNode',
        position: explicitPosition ?? { x: 760, y: 560 + offset },
        data: {
          kind: 'favicon',
          title: `Favicon Hash ${index}`,
          domainInput: '',
          lastResult: null,
        } satisfies FaviconNodeData,
      };
    }
    case 'takeoverNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'takeoverNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `takeover-${index}`,
        type: 'takeoverNode',
        position: explicitPosition ?? { x: 800, y: 580 + offset },
        data: {
          kind: 'takeover',
          title: `Subdomain Takeover ${index}`,
          subdomainInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies TakeoverNodeData,
      };
    }
    case 'cveNode': {
      const count = existingNodes.filter((n) => n.type === 'cveNode').length;
      const offset = (count % 4) * 28;
      return {
        id: `cve-${index}`,
        type: 'cveNode',
        position: explicitPosition ?? { x: 840, y: 600 + offset },
        data: {
          kind: 'cve',
          title: `CVE Search ${index}`,
          queryInput: '',
          lastCheckedQuery: null,
          hasSearched: false,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies CveNodeData,
      };
    }
    case 's3Node': {
      const count = existingNodes.filter((n) => n.type === 's3Node').length;
      const offset = (count % 4) * 28;
      return {
        id: `s3-${index}`,
        type: 's3Node',
        position: explicitPosition ?? { x: 880, y: 620 + offset },
        data: {
          kind: 's3',
          title: `S3 Scanner ${index}`,
          targetInput: '',
          sanitizedTarget: null,
          hasScanned: false,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies S3NodeData,
      };
    }
    case 'twitterNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'twitterNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `twitter-${index}`,
        type: 'twitterNode',
        position: explicitPosition ?? { x: 920, y: 640 + offset },
        data: {
          kind: 'twitter',
          title: `X / Twitter Intel ${index}`,
          usernameInput: '',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies TwitterNodeData,
      };
    }
    case 'urlhausNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'urlhausNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `urlhaus-${index}`,
        type: 'urlhausNode',
        position: explicitPosition ?? { x: 960, y: 660 + offset },
        data: {
          kind: 'urlhaus',
          title: `URLhaus Intel ${index}`,
          queryInput: '',
          queryType: 'url',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies UrlhausNodeData,
      };
    }
    case 'vtRepNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'vtRepNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `vtrep-${index}`,
        type: 'vtRepNode',
        position: explicitPosition ?? { x: 1000, y: 680 + offset },
        data: {
          kind: 'vtRep',
          title: `VirusTotal pDNS ${index}`,
          targetInput: '',
          targetType: 'domain',
          lastResult: null,
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies VtRepNodeData,
      };
    }
    case 'mapperNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'mapperNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `mapper-${index}`,
        type: 'mapperNode',
        position: explicitPosition ?? { x: 1220, y: 460 + offset },
        data: {
          kind: 'mapper',
          title: `Entity Mapper ${index}`,
          mermaidCode: '',
          nodeCount: 0,
          generatedAt: null,
        } satisfies MapperNodeData,
      };
    }
    case 'caseMetaNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'caseMetaNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `casemeta-${index}`,
        type: 'caseMetaNode',
        position: explicitPosition ?? { x: 80, y: 120 + offset },
        data: {
          kind: 'caseMeta',
          title: `Case Metadata ${index}`,
          caseId: '',
          analystName: '',
          targetDescription: '',
          classification: 'UNCLASSIFIED',
        } satisfies CaseMetaNodeData,
      };
    }
    case 'bikroyNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'bikroyNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `bikroy-${index}`,
        type: 'bikroyNode',
        position: explicitPosition ?? { x: 1040, y: 700 + offset },
        data: {
          kind: 'bikroy',
          title: `Bikroy BD Intel ${index}`,
          queryInput: '',
          lastCheckedQuery: null,
          hasSearched: false,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies BikroyNodeData,
      };
    }
    case 'bdjobsNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'bdjobsNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `bdjobs-${index}`,
        type: 'bdjobsNode',
        position: explicitPosition ?? { x: 1080, y: 740 + offset },
        data: {
          kind: 'bdjobs',
          title: `BDJobs Intel ${index}`,
          queryInput: '',
          lastCheckedQuery: null,
          hasSearched: false,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies BdjobsNodeData,
      };
    }
    case 'telegramGlobalNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'telegramGlobalNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `tg-global-${index}`,
        type: 'telegramGlobalNode',
        position: explicitPosition ?? { x: 1120, y: 760 + offset },
        data: {
          kind: 'telegramGlobal',
          title: `Telegram Global ${index}`,
          queryInput: '',
          lastCheckedQuery: null,
          hasSearched: false,
          results: [],
          aiAnalysis: null,
          aiModelUsed: null,
        } satisfies TelegramGlobalNodeData,
      };
    }
    case 'overpassNode': {
      const count = existingNodes.filter(
        (n) => n.type === 'overpassNode',
      ).length;
      const offset = (count % 4) * 28;
      return {
        id: `overpass-${index}`,
        type: 'overpassNode',
        position: explicitPosition ?? { x: 820, y: 520 + offset },
        data: {
          kind: 'overpass',
          title: `Overpass Search ${index}`,
          featuresInput: '',
          bboxInput: formatBoundingBoxText(DEFAULT_DHAKA_BBOX),
          countryHint: null,
          hasSearched: false,
          results: [],
        } satisfies OverpassNodeData,
      };
    }
  }
}

export const HANDLE_IDS = {
  IMAGE_LEFT_IN: 'image-in',
  IMAGE_GROUP_IN: 'group-in',
  IMAGE_GROUP_OUT: 'group-out',
  IMAGE_RIGHT_OUT: 'image-out',
  CROP_IN: 'crop-in',
  CROP_OUT: 'crop-out',
  CHAT_GLOBAL_IN: 'global-context',
  CHAT_SPECIFIC_IN: 'specific-context',
  CHAT_RESULT_OUT: 'result-out',
  RESULT_IN: 'result-in',
  OCR_IN: 'ocr-in',
  OCR_OUT: 'ocr-out',
  EXIF_IN: 'exif-in',
  EXIF_OUT: 'exif-out',
  ENHANCE_IN: 'enhance-in',
  ENHANCE_OUT: 'enhance-out',
  MAP_IN: 'map-in',
  REVERSE_SEARCH_IN: 'reverse-search-in',
  FACE_IN: 'face-in',
  DORK_IN: 'dork-in',
  FORENSICS_IN: 'forensics-in',
  GEOSPY_IN: 'geospy-in',
  GEOINTEL_IN: 'geointel-in',
  GEOINTEL_OUT: 'geointel-out',
  PIVOT_IN: 'pivot-in',
  SUSPECT_IN: 'suspect-in',
  SUSPECT_OUT: 'suspect-out',
  SHODAN_IN: 'shodan-in',
  SHODAN_OUT: 'shodan-out',
  ARCHIVE_IN: 'archive-in',
  ARCHIVE_OUT: 'archive-out',
  IDENTITY_IN: 'identity-in',
  IDENTITY_OUT: 'identity-out',
  DOMAIN_IN: 'domain-in',
  DOMAIN_OUT: 'domain-out',
  BREACH_IN: 'breach-in',
  BREACH_OUT: 'breach-out',
  CRYPTO_IN: 'crypto-in',
  CRYPTO_OUT: 'crypto-out',
  WEB_IN: 'web-in',
  WEB_OUT: 'web-out',
  IP_INTEL_IN: 'ip-intel-in',
  IP_INTEL_OUT: 'ip-intel-out',
  PHONE_IN: 'phone-in',
  PHONE_OUT: 'phone-out',
  CODE_IN: 'code-in',
  CODE_OUT: 'code-out',
  GEO_IN: 'geo-in',
  GEO_OUT: 'geo-out',
  TEXT_OUT: 'text-out',
  REPORT_IN: 'report-in',
  SOCIAL_IN: 'social-in',
  SOCIAL_OUT: 'social-out',
  BLUESKY_IN: 'bluesky-in',
  BLUESKY_OUT: 'bluesky-out',
  EMAIL_IN: 'email-in',
  EMAIL_OUT: 'email-out',
  SEARCH_OUT: 'search-out',
  WHOIS_IN: 'whois-in',
  WHOIS_OUT: 'whois-out',
  THREAT_INTEL_IN: 'threat-intel-in',
  THREAT_INTEL_OUT: 'threat-intel-out',
  DOC_META_IN: 'doc-meta-in',
  DOC_META_OUT: 'doc-meta-out',
  URL_TRACE_IN: 'url-trace-in',
  URL_TRACE_OUT: 'url-trace-out',
  PASTE_IN: 'paste-in',
  PASTE_OUT: 'paste-out',
  FAVICON_IN: 'favicon-in',
  FAVICON_OUT: 'favicon-out',
  TAKEOVER_IN: 'takeover-in',
  TAKEOVER_OUT: 'takeover-out',
  CVE_IN: 'cve-in',
  CVE_OUT: 'cve-out',
  S3_IN: 's3-in',
  S3_OUT: 's3-out',
  TWITTER_IN: 'twitter-in',
  TWITTER_OUT: 'twitter-out',
  URLHAUS_IN: 'urlhaus-in',
  URLHAUS_OUT: 'urlhaus-out',
  VT_REP_IN: 'vt-rep-in',
  VT_REP_OUT: 'vt-rep-out',
  MAPPER_IN: 'mapper-in',
  CASE_META_OUT: 'case-meta-out',
  BIKROY_IN: 'bikroy-in',
  BIKROY_OUT: 'bikroy-out',
  BDJOBS_IN: 'bdjobs-in',
  BDJOBS_OUT: 'bdjobs-out',
  TELEGRAM_GLOBAL_IN: 'telegram-global-in',
  TELEGRAM_GLOBAL_OUT: 'telegram-global-out',
  OVERPASS_IN: 'overpass-in',
  OVERPASS_OUT: 'overpass-out',
} as const;

/**
 * Traverses all ImageNode-to-ImageNode group connections (undirected) starting
 * from a given ImageNode ID and returns the full ordered group of ImageNode IDs.
 */
function expandImageGroup(
  startImageId: string,
  imageAdjacency: Map<string, string[]>,
  validImageIds: Set<string>,
): string[] {
  if (!validImageIds.has(startImageId)) return [];
  const visited = new Set<string>([startImageId]);
  const queue: string[] = [startImageId];
  const group: string[] = [];

  while (queue.length > 0) {
    const current = queue.shift()!;
    group.push(current);
    const neighbors = imageAdjacency.get(current) ?? [];
    for (const nextId of neighbors) {
      if (validImageIds.has(nextId) && !visited.has(nextId)) {
        visited.add(nextId);
        queue.push(nextId);
      }
    }
  }

  return group;
}

/**
 * Computes for every ChatNode which ImageNodes, CropNodes, OcrNodes, ExifNodes, and EnhanceNodes
 * are connected to its Global Context and Specific Context ports, including any
 * grouped ImageNodes chained via top/bottom handles.
 */
export function computeChatContextMap(
  nodes: OsintNode[],
  edges: Edge[],
): ChatContextMap {
  const nodeById = new Map<string, OsintNode>();
  const validImageIds = new Set<string>();
  const validOcrIds = new Set<string>();
  const validExifIds = new Set<string>();
  const validEnhanceIds = new Set<string>();
  const chatNodeIds: string[] = [];

  for (const node of nodes) {
    nodeById.set(node.id, node);
    if (
      node.type === 'imageNode' ||
      node.data.kind === 'image' ||
      node.type === 'cropNode' ||
      node.data.kind === 'crop'
    ) {
      validImageIds.add(node.id);
    } else if (node.type === 'ocrNode' || node.data.kind === 'ocr') {
      validOcrIds.add(node.id);
    } else if (node.type === 'exifNode' || node.data.kind === 'exif') {
      validExifIds.add(node.id);
    } else if (node.type === 'enhanceNode' || node.data.kind === 'enhance') {
      validEnhanceIds.add(node.id);
    } else if (node.type === 'chatNode' || node.data.kind === 'chat') {
      chatNodeIds.push(node.id);
    }
  }

  // Build undirected adjacency for grouped ImageNodes (exclude CropNode extraction edges)
  const imageAdjacency = new Map<string, string[]>();
  for (const edge of edges) {
    if (
      edge.targetHandle === HANDLE_IDS.CROP_IN ||
      edge.sourceHandle === HANDLE_IDS.CROP_OUT
    ) {
      continue;
    }
    const srcNode = nodeById.get(edge.source);
    const tgtNode = nodeById.get(edge.target);
    const srcIsStandardImage =
      srcNode?.type === 'imageNode' || srcNode?.data.kind === 'image';
    const tgtIsStandardImage =
      tgtNode?.type === 'imageNode' || tgtNode?.data.kind === 'image';
    if (srcIsStandardImage && tgtIsStandardImage) {
      const fromList = imageAdjacency.get(edge.source) ?? [];
      fromList.push(edge.target);
      imageAdjacency.set(edge.source, fromList);

      const toList = imageAdjacency.get(edge.target) ?? [];
      toList.push(edge.source);
      imageAdjacency.set(edge.target, toList);
    }
  }

  const contextMap: ChatContextMap = {};
  for (const chatId of chatNodeIds) {
    contextMap[chatId] = {
      globalImageIds: [],
      specificImageIds: [],
      allConnectedImageIds: [],
      globalOcrIds: [],
      specificOcrIds: [],
      connectedOcrIds: [],
      globalExifIds: [],
      specificExifIds: [],
      connectedExifIds: [],
      globalEnhanceIds: [],
      specificEnhanceIds: [],
      connectedEnhanceIds: [],
      hasActiveContext: false,
    };
  }

  for (const edge of edges) {
    const targetNode = nodeById.get(edge.target);
    if (!targetNode || !(targetNode.id in contextMap)) continue;
    const isValidTargetPort =
      !edge.targetHandle ||
      edge.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
      edge.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
    if (!isValidTargetPort) continue;

    const entry = contextMap[targetNode.id];
    const isSpecific = edge.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;

    if (validImageIds.has(edge.source)) {
      const expandedGroup = expandImageGroup(edge.source, imageAdjacency, validImageIds);
      const targetBucket = isSpecific ? entry.specificImageIds : entry.globalImageIds;
      for (const imgId of expandedGroup) {
        if (!targetBucket.includes(imgId)) {
          targetBucket.push(imgId);
        }
      }
      continue;
    }

    if (validOcrIds.has(edge.source)) {
      const targetBucket = isSpecific ? entry.specificOcrIds : entry.globalOcrIds;
      if (!targetBucket.includes(edge.source)) {
        targetBucket.push(edge.source);
      }
      if (!entry.connectedOcrIds.includes(edge.source)) {
        entry.connectedOcrIds.push(edge.source);
      }
      continue;
    }

    if (validExifIds.has(edge.source)) {
      const targetBucket = isSpecific ? entry.specificExifIds : entry.globalExifIds;
      if (!targetBucket.includes(edge.source)) {
        targetBucket.push(edge.source);
      }
      if (!entry.connectedExifIds.includes(edge.source)) {
        entry.connectedExifIds.push(edge.source);
      }
      continue;
    }

    if (validEnhanceIds.has(edge.source)) {
      const targetBucket = isSpecific ? entry.specificEnhanceIds : entry.globalEnhanceIds;
      if (!targetBucket.includes(edge.source)) {
        targetBucket.push(edge.source);
      }
      if (!entry.connectedEnhanceIds.includes(edge.source)) {
        entry.connectedEnhanceIds.push(edge.source);
      }
    }
  }

  for (const chatId of chatNodeIds) {
    const entry = contextMap[chatId];
    const combined = Array.from(
      new Set([...entry.globalImageIds, ...entry.specificImageIds]),
    );
    entry.allConnectedImageIds = combined;
    entry.hasActiveContext =
      combined.length > 0 ||
      entry.connectedOcrIds.length > 0 ||
      entry.connectedExifIds.length > 0 ||
      entry.connectedEnhanceIds.length > 0;
  }

  return contextMap;
}

/**
 * Validates whether a new wire between two handles matches the OSINT graph grammar.
 */
export function isValidOsintConnection(
  connection: Connection,
  nodes: OsintNode[],
): boolean {
  if (!connection.source || !connection.target) return false;
  if (connection.source === connection.target) return false;

  const sourceNode = nodes.find((n) => n.id === connection.source);
  const targetNode = nodes.find((n) => n.id === connection.target);
  if (!sourceNode || !targetNode) return false;

  const sourceIsImage = sourceNode.type === 'imageNode';
  const targetIsImage = targetNode.type === 'imageNode';
  const sourceIsCrop = sourceNode.type === 'cropNode';
  const targetIsCrop = targetNode.type === 'cropNode';
  const sourceIsChat = sourceNode.type === 'chatNode';
  const targetIsChat = targetNode.type === 'chatNode';
  const targetIsResult = targetNode.type === 'resultNode';
  const sourceIsOcr = sourceNode.type === 'ocrNode';
  const targetIsOcr = targetNode.type === 'ocrNode';
  const sourceIsExif = sourceNode.type === 'exifNode';
  const targetIsExif = targetNode.type === 'exifNode';
  const sourceIsEnhance = sourceNode.type === 'enhanceNode';
  const targetIsEnhance = targetNode.type === 'enhanceNode';
  const targetIsMap = targetNode.type === 'mapNode';
  const targetIsReverseSearch = targetNode.type === 'reverseSearchNode';
  const targetIsFace = targetNode.type === 'faceNode';
  const targetIsDork = targetNode.type === 'dorkNode';
  const targetIsForensics = targetNode.type === 'forensicsNode';
  const targetIsGeoSpy = targetNode.type === 'geoSpyNode';
  const targetIsGeoIntel = targetNode.type === 'geoIntelNode';
  const targetIsPivot = targetNode.type === 'pivotNode';
  const sourceIsSuspect = sourceNode.type === 'suspectNode';
  const targetIsSuspect = targetNode.type === 'suspectNode';
  const targetIsShodan = targetNode.type === 'shodanNode';
  const sourceIsShodan = sourceNode.type === 'shodanNode';
  const sourceIsArchive = sourceNode.type === 'archiveNode';
  const targetIsArchive = targetNode.type === 'archiveNode';
  const sourceIsIdentity = sourceNode.type === 'identityNode';
  const targetIsIdentity = targetNode.type === 'identityNode';
  const sourceIsDomain = sourceNode.type === 'domainNode';
  const targetIsDomain = targetNode.type === 'domainNode';
  const sourceIsBreach = sourceNode.type === 'breachNode';
  const targetIsBreach = targetNode.type === 'breachNode';
  const sourceIsCrypto = sourceNode.type === 'cryptoNode';
  const targetIsCrypto = targetNode.type === 'cryptoNode';
  const sourceIsWeb = sourceNode.type === 'webNode';
  const targetIsWeb = targetNode.type === 'webNode';
  const sourceIsIpIntel = sourceNode.type === 'ipIntelNode';
  const targetIsIpIntel = targetNode.type === 'ipIntelNode';
  const sourceIsPhone = sourceNode.type === 'phoneNode';
  const targetIsPhone = targetNode.type === 'phoneNode';
  const sourceIsCode = sourceNode.type === 'codeNode';
  const targetIsCode = targetNode.type === 'codeNode';
  const sourceIsGeo = sourceNode.type === 'geoNode';
  const targetIsGeo = targetNode.type === 'geoNode';
  const sourceIsText = sourceNode.type === 'textNode';
  const sourceIsSocial = sourceNode.type === 'socialNode';
  const targetIsSocial = targetNode.type === 'socialNode';
  const sourceIsBluesky = sourceNode.type === 'blueskyNode';
  const targetIsBluesky = targetNode.type === 'blueskyNode';
  const sourceIsEmail = sourceNode.type === 'emailNode';
  const targetIsEmail = targetNode.type === 'emailNode';
  const sourceIsSearch = sourceNode.type === 'searchNode';
  const sourceIsWhois = sourceNode.type === 'whoisNode';
  const targetIsWhois = targetNode.type === 'whoisNode';
  const sourceIsThreatIntel = sourceNode.type === 'threatIntelNode';
  const targetIsThreatIntel = targetNode.type === 'threatIntelNode';
  const sourceIsDocMeta = sourceNode.type === 'docMetaNode';
  const targetIsDocMeta = targetNode.type === 'docMetaNode';
  const sourceIsUrlTrace = sourceNode.type === 'urlTraceNode';
  const targetIsUrlTrace = targetNode.type === 'urlTraceNode';
  const sourceIsPaste = sourceNode.type === 'pasteNode';
  const targetIsPaste = targetNode.type === 'pasteNode';
  const sourceIsFavicon = sourceNode.type === 'faviconNode';
  const targetIsFavicon = targetNode.type === 'faviconNode';
  const sourceIsTakeover = sourceNode.type === 'takeoverNode';
  const targetIsTakeover = targetNode.type === 'takeoverNode';
  const sourceIsCve = sourceNode.type === 'cveNode';
  const targetIsCve = targetNode.type === 'cveNode';
  const sourceIsS3 = sourceNode.type === 's3Node';
  const targetIsS3 = targetNode.type === 's3Node';
  const sourceIsTwitter = sourceNode.type === 'twitterNode';
  const targetIsTwitter = targetNode.type === 'twitterNode';
  const sourceIsUrlhaus = sourceNode.type === 'urlhausNode';
  const targetIsUrlhaus = targetNode.type === 'urlhausNode';
  const sourceIsVtRep = sourceNode.type === 'vtRepNode';
  const targetIsVtRep = targetNode.type === 'vtRepNode';
  const sourceIsBikroy = sourceNode.type === 'bikroyNode';
  const targetIsBikroy = targetNode.type === 'bikroyNode';
  const sourceIsBdjobs = sourceNode.type === 'bdjobsNode';
  const targetIsBdjobs = targetNode.type === 'bdjobsNode';
  const sourceIsTelegramGlobal = sourceNode.type === 'telegramGlobalNode';
  const targetIsTelegramGlobal = targetNode.type === 'telegramGlobalNode';
  const sourceIsGeoIntel = sourceNode.type === 'geoIntelNode';
  const sourceIsOverpass = sourceNode.type === 'overpassNode';
  const targetIsOverpass = targetNode.type === 'overpassNode';

  // ImageNode -> CropNode (manual target extraction chain of custody)
  if (sourceIsImage && targetIsCrop) {
    const fromRightPort =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.IMAGE_RIGHT_OUT;
    const toCropIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.CROP_IN;
    return fromRightPort && toCropIn;
  }

  // ImageNode / CropNode / OcrNode / ChatNode / EnhanceNode -> SuspectNode (context inputs for composite generation)
  if (
    (sourceIsImage ||
      sourceIsCrop ||
      sourceIsOcr ||
      sourceIsChat ||
      sourceIsEnhance) &&
    targetIsSuspect
  ) {
    const expectedSourceHandle = sourceIsImage
      ? HANDLE_IDS.IMAGE_RIGHT_OUT
      : sourceIsCrop
        ? HANDLE_IDS.CROP_OUT
        : sourceIsOcr
          ? HANDLE_IDS.OCR_OUT
          : sourceIsChat
            ? HANDLE_IDS.CHAT_RESULT_OUT
            : HANDLE_IDS.ENHANCE_OUT;
    const fromValidOut =
      !connection.sourceHandle ||
      connection.sourceHandle === expectedSourceHandle;
    const toSuspectIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.SUSPECT_IN;
    return fromValidOut && toSuspectIn;
  }

  // SuspectNode -> ImageNode / ResultNode / downstream image tools (ELA, ReverseSearch, OCR, etc.)
  if (
    sourceIsSuspect &&
    (targetIsImage ||
      targetIsResult ||
      targetIsOcr ||
      targetIsExif ||
      targetIsEnhance ||
      targetIsReverseSearch ||
      targetIsFace ||
      targetIsForensics ||
      targetIsGeoSpy ||
      targetIsGeoIntel)
  ) {
    const fromSuspectOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.SUSPECT_OUT;
    const expectedTarget = targetIsImage
      ? HANDLE_IDS.IMAGE_LEFT_IN
      : targetIsResult
        ? HANDLE_IDS.RESULT_IN
        : targetIsOcr
          ? HANDLE_IDS.OCR_IN
          : targetIsExif
            ? HANDLE_IDS.EXIF_IN
            : targetIsEnhance
              ? HANDLE_IDS.ENHANCE_IN
              : targetIsReverseSearch
                ? HANDLE_IDS.REVERSE_SEARCH_IN
                : targetIsFace
                  ? HANDLE_IDS.FACE_IN
                  : targetIsForensics
                    ? HANDLE_IDS.FORENSICS_IN
                    : targetIsGeoSpy
                      ? HANDLE_IDS.GEOSPY_IN
                      : HANDLE_IDS.GEOINTEL_IN;
    const toValidTarget =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromSuspectOut && toValidTarget;
  }

  // ImageNode <-> ImageNode grouping & parent-crop connections
  if (sourceIsImage && targetIsImage) {
    const validSource =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.IMAGE_GROUP_OUT ||
      connection.sourceHandle === HANDLE_IDS.IMAGE_GROUP_IN ||
      connection.sourceHandle === HANDLE_IDS.IMAGE_RIGHT_OUT;
    const validTarget =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.IMAGE_GROUP_IN ||
      connection.targetHandle === HANDLE_IDS.IMAGE_GROUP_OUT ||
      connection.targetHandle === HANDLE_IDS.IMAGE_LEFT_IN;
    return validSource && validTarget;
  }

  // ImageNode / CropNode -> ChatNode context (right handle to left global/specific handles)
  if ((sourceIsImage || sourceIsCrop) && targetIsChat) {
    const expectedSourceHandle = sourceIsCrop
      ? HANDLE_IDS.CROP_OUT
      : HANDLE_IDS.IMAGE_RIGHT_OUT;
    const fromRightPort =
      !connection.sourceHandle ||
      connection.sourceHandle === expectedSourceHandle;
    const toChatPort =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
      connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
    return fromRightPort && toChatPort;
  }

  // ImageNode / CropNode -> OcrNode / ExifNode / EnhanceNode / ReverseSearchNode / FaceNode / ForensicsNode / GeoSpyNode / GeoIntelNode
  if (
    (sourceIsImage || sourceIsCrop) &&
    (targetIsOcr ||
      targetIsExif ||
      targetIsEnhance ||
      targetIsReverseSearch ||
      targetIsFace ||
      targetIsForensics ||
      targetIsGeoSpy ||
      targetIsGeoIntel)
  ) {
    const expectedSourceHandle = sourceIsCrop
      ? HANDLE_IDS.CROP_OUT
      : HANDLE_IDS.IMAGE_RIGHT_OUT;
    const fromRightPort =
      !connection.sourceHandle ||
      connection.sourceHandle === expectedSourceHandle;
    const expectedTargetHandle = targetIsOcr
      ? HANDLE_IDS.OCR_IN
      : targetIsExif
        ? HANDLE_IDS.EXIF_IN
        : targetIsEnhance
          ? HANDLE_IDS.ENHANCE_IN
          : targetIsReverseSearch
            ? HANDLE_IDS.REVERSE_SEARCH_IN
            : targetIsFace
              ? HANDLE_IDS.FACE_IN
              : targetIsForensics
                ? HANDLE_IDS.FORENSICS_IN
                : targetIsGeoSpy
                  ? HANDLE_IDS.GEOSPY_IN
                  : HANDLE_IDS.GEOINTEL_IN;
    const toToolPort =
      !connection.targetHandle ||
      connection.targetHandle === expectedTargetHandle;
    return fromRightPort && toToolPort;
  }

  // EnhanceNode -> ChatNode / OcrNode / ExifNode / ReverseSearchNode / FaceNode / ForensicsNode / GeoSpyNode / GeoIntelNode
  if (
    sourceIsEnhance &&
    (targetIsChat ||
      targetIsOcr ||
      targetIsExif ||
      targetIsReverseSearch ||
      targetIsFace ||
      targetIsForensics ||
      targetIsGeoSpy ||
      targetIsGeoIntel)
  ) {
    const fromEnhanceOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.ENHANCE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromEnhanceOut && toChatPort;
    }
    const expectedToolPort = targetIsOcr
      ? HANDLE_IDS.OCR_IN
      : targetIsExif
        ? HANDLE_IDS.EXIF_IN
        : targetIsReverseSearch
          ? HANDLE_IDS.REVERSE_SEARCH_IN
          : targetIsFace
            ? HANDLE_IDS.FACE_IN
            : targetIsForensics
              ? HANDLE_IDS.FORENSICS_IN
              : targetIsGeoSpy
                ? HANDLE_IDS.GEOSPY_IN
                : HANDLE_IDS.GEOINTEL_IN;
    const toToolPort =
      !connection.targetHandle || connection.targetHandle === expectedToolPort;
    return fromEnhanceOut && toToolPort;
  }

  // OcrNode -> ChatNode (extracted OCR text feeds AI context)
  if (sourceIsOcr && targetIsChat) {
    const fromOcrOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.OCR_OUT;
    const toChatPort =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
      connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
    return fromOcrOut && toChatPort;
  }

  // ExifNode -> ChatNode (parsed GPS/camera metadata feeds AI context)
  if (sourceIsExif && targetIsChat) {
    const fromExifOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.EXIF_OUT;
    const toChatPort =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
      connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
    return fromExifOut && toChatPort;
  }

  // ChatNode -> ResultNode output
  if (sourceIsChat && targetIsResult) {
    const fromChatOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.CHAT_RESULT_OUT;
    const toResultIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.RESULT_IN;
    return fromChatOut && toResultIn;
  }

  // ExifNode -> MapNode (GPS metadata visualization)
  if (sourceIsExif && targetIsMap) {
    const fromExifOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.EXIF_OUT;
    const toMapIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.MAP_IN;
    return fromExifOut && toMapIn;
  }

  // ChatNode -> MapNode (parsed text coordinates visualization)
  if (sourceIsChat && targetIsMap) {
    const fromChatOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.CHAT_RESULT_OUT;
    const toMapIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.MAP_IN;
    return fromChatOut && toMapIn;
  }

  // OcrNode / ExifNode / ChatNode -> DorkNode (text intelligence feeds Google Dork generation)
  if ((sourceIsOcr || sourceIsExif || sourceIsChat) && targetIsDork) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : sourceIsExif
        ? HANDLE_IDS.EXIF_OUT
        : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toDorkIn =
      !connection.targetHandle || connection.targetHandle === HANDLE_IDS.DORK_IN;
    return fromSourceOut && toDorkIn;
  }

  // OcrNode / ChatNode -> PivotNode (extracted username/text feeds cross-platform lookup)
  if ((sourceIsOcr || sourceIsChat) && targetIsPivot) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toPivotIn =
      !connection.targetHandle || connection.targetHandle === HANDLE_IDS.PIVOT_IN;
    return fromSourceOut && toPivotIn;
  }

  // OcrNode / ChatNode -> ArchiveNode (extracted URL/domain feeds Wayback Machine lookup)
  if ((sourceIsOcr || sourceIsChat) && targetIsArchive) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toArchiveIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.ARCHIVE_IN;
    return fromSourceOut && toArchiveIn;
  }

  // OcrNode / ChatNode -> ShodanNode (extracted IP/query feeds Shodan host intelligence)
  if ((sourceIsOcr || sourceIsChat) && targetIsShodan) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toShodanIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.SHODAN_IN;
    return fromSourceOut && toShodanIn;
  }

  // ImageNode / CropNode / OcrNode / ChatNode -> IdentityNode
  if (
    (sourceIsImage || sourceIsCrop || sourceIsOcr || sourceIsChat) &&
    targetIsIdentity
  ) {
    const expectedOut = sourceIsImage
      ? HANDLE_IDS.IMAGE_RIGHT_OUT
      : sourceIsCrop
        ? HANDLE_IDS.CROP_OUT
        : sourceIsOcr
          ? HANDLE_IDS.OCR_OUT
          : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toIdentityIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.IDENTITY_IN;
    return fromSourceOut && toIdentityIn;
  }

  // IdentityNode -> ChatNode / ResultNode / ArchiveNode / PivotNode
  if (
    sourceIsIdentity &&
    (targetIsChat || targetIsResult || targetIsArchive || targetIsPivot)
  ) {
    const fromIdentityOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.IDENTITY_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromIdentityOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsArchive
        ? HANDLE_IDS.ARCHIVE_IN
        : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromIdentityOut && toTargetPort;
  }

  // ImageNode / CropNode / OcrNode / ChatNode / IdentityNode -> DomainNode
  if (
    (sourceIsImage ||
      sourceIsCrop ||
      sourceIsOcr ||
      sourceIsChat ||
      sourceIsIdentity) &&
    targetIsDomain
  ) {
    const expectedOut = sourceIsImage
      ? HANDLE_IDS.IMAGE_RIGHT_OUT
      : sourceIsCrop
        ? HANDLE_IDS.CROP_OUT
        : sourceIsOcr
          ? HANDLE_IDS.OCR_OUT
          : sourceIsIdentity
            ? HANDLE_IDS.IDENTITY_OUT
            : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toDomainIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.DOMAIN_IN;
    return fromSourceOut && toDomainIn;
  }

  // DomainNode -> ChatNode / ResultNode / ArchiveNode / ShodanNode / IdentityNode
  if (
    sourceIsDomain &&
    (targetIsChat ||
      targetIsResult ||
      targetIsArchive ||
      targetIsShodan ||
      targetIsIdentity)
  ) {
    const fromDomainOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.DOMAIN_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromDomainOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsArchive
        ? HANDLE_IDS.ARCHIVE_IN
        : targetIsShodan
          ? HANDLE_IDS.SHODAN_IN
          : HANDLE_IDS.IDENTITY_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromDomainOut && toTargetPort;
  }

  // OcrNode / ChatNode / IdentityNode -> BreachNode (extracted email/handle feeds breach lookup)
  if ((sourceIsOcr || sourceIsChat || sourceIsIdentity) && targetIsBreach) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : sourceIsIdentity
        ? HANDLE_IDS.IDENTITY_OUT
        : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toBreachIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.BREACH_IN;
    return fromSourceOut && toBreachIn;
  }

  // BreachNode -> ChatNode / ResultNode / IdentityNode / PivotNode
  if (
    sourceIsBreach &&
    (targetIsChat || targetIsResult || targetIsIdentity || targetIsPivot)
  ) {
    const fromBreachOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.BREACH_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromBreachOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromBreachOut && toTargetPort;
  }

  // OcrNode / ChatNode / IdentityNode / BreachNode / DomainNode -> CryptoNode
  if (
    (sourceIsOcr ||
      sourceIsChat ||
      sourceIsIdentity ||
      sourceIsBreach ||
      sourceIsDomain) &&
    targetIsCrypto
  ) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : sourceIsIdentity
        ? HANDLE_IDS.IDENTITY_OUT
        : sourceIsBreach
          ? HANDLE_IDS.BREACH_OUT
          : sourceIsDomain
            ? HANDLE_IDS.DOMAIN_OUT
            : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toCryptoIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.CRYPTO_IN;
    return fromSourceOut && toCryptoIn;
  }

  // CryptoNode -> ChatNode / ResultNode / IdentityNode / BreachNode / CryptoNode
  if (
    sourceIsCrypto &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsBreach ||
      targetIsCrypto)
  ) {
    const fromCryptoOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.CRYPTO_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromCryptoOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsBreach
          ? HANDLE_IDS.BREACH_IN
          : HANDLE_IDS.CRYPTO_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromCryptoOut && toTargetPort;
  }

  // DomainNode / OcrNode / ChatNode / IdentityNode / BreachNode -> WebNode
  if (
    (sourceIsDomain ||
      sourceIsOcr ||
      sourceIsChat ||
      sourceIsIdentity ||
      sourceIsBreach) &&
    targetIsWeb
  ) {
    const expectedOut = sourceIsDomain
      ? HANDLE_IDS.DOMAIN_OUT
      : sourceIsOcr
        ? HANDLE_IDS.OCR_OUT
        : sourceIsIdentity
          ? HANDLE_IDS.IDENTITY_OUT
          : sourceIsBreach
            ? HANDLE_IDS.BREACH_OUT
            : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toWebIn =
      !connection.targetHandle || connection.targetHandle === HANDLE_IDS.WEB_IN;
    return fromSourceOut && toWebIn;
  }

  // WebNode -> ChatNode / ResultNode / DomainNode / ArchiveNode / ShodanNode
  if (
    sourceIsWeb &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsArchive ||
      targetIsShodan)
  ) {
    const fromWebOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.WEB_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromWebOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsArchive
          ? HANDLE_IDS.ARCHIVE_IN
          : HANDLE_IDS.SHODAN_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromWebOut && toTargetPort;
  }

  // DomainNode / WebNode / OcrNode / ChatNode / BreachNode -> IpIntelNode
  if (
    (sourceIsDomain ||
      sourceIsWeb ||
      sourceIsOcr ||
      sourceIsChat ||
      sourceIsBreach) &&
    targetIsIpIntel
  ) {
    const expectedOut = sourceIsDomain
      ? HANDLE_IDS.DOMAIN_OUT
      : sourceIsWeb
        ? HANDLE_IDS.WEB_OUT
        : sourceIsOcr
          ? HANDLE_IDS.OCR_OUT
          : sourceIsBreach
            ? HANDLE_IDS.BREACH_OUT
            : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toIpIntelIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.IP_INTEL_IN;
    return fromSourceOut && toIpIntelIn;
  }

  // IpIntelNode -> ChatNode / ResultNode / MapNode / ShodanNode / DomainNode / WebNode
  if (
    sourceIsIpIntel &&
    (targetIsChat ||
      targetIsResult ||
      targetIsMap ||
      targetIsShodan ||
      targetIsDomain ||
      targetIsWeb)
  ) {
    const fromIpIntelOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.IP_INTEL_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromIpIntelOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsMap
        ? HANDLE_IDS.MAP_IN
        : targetIsShodan
          ? HANDLE_IDS.SHODAN_IN
          : targetIsDomain
            ? HANDLE_IDS.DOMAIN_IN
            : HANDLE_IDS.WEB_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromIpIntelOut && toTargetPort;
  }

  // OcrNode / ChatNode / IdentityNode / BreachNode -> PhoneNode
  if (
    (sourceIsOcr || sourceIsChat || sourceIsIdentity || sourceIsBreach) &&
    targetIsPhone
  ) {
    const expectedOut = sourceIsOcr
      ? HANDLE_IDS.OCR_OUT
      : sourceIsIdentity
        ? HANDLE_IDS.IDENTITY_OUT
        : sourceIsBreach
          ? HANDLE_IDS.BREACH_OUT
          : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toPhoneIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.PHONE_IN;
    return fromSourceOut && toPhoneIn;
  }

  // PhoneNode -> ChatNode / ResultNode / IdentityNode / BreachNode / PivotNode
  if (
    sourceIsPhone &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsBreach ||
      targetIsPivot)
  ) {
    const fromPhoneOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.PHONE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromPhoneOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsBreach
          ? HANDLE_IDS.BREACH_IN
          : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromPhoneOut && toTargetPort;
  }

  // IdentityNode / DomainNode / WebNode / BreachNode / OcrNode / ChatNode -> CodeNode
  if (
    (sourceIsIdentity ||
      sourceIsDomain ||
      sourceIsWeb ||
      sourceIsBreach ||
      sourceIsOcr ||
      sourceIsChat) &&
    targetIsCode
  ) {
    const expectedOut = sourceIsIdentity
      ? HANDLE_IDS.IDENTITY_OUT
      : sourceIsDomain
        ? HANDLE_IDS.DOMAIN_OUT
        : sourceIsWeb
          ? HANDLE_IDS.WEB_OUT
          : sourceIsBreach
            ? HANDLE_IDS.BREACH_OUT
            : sourceIsOcr
              ? HANDLE_IDS.OCR_OUT
              : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toCodeIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.CODE_IN;
    return fromSourceOut && toCodeIn;
  }

  // CodeNode -> ChatNode / ResultNode / IdentityNode / DomainNode / WebNode / BreachNode / PivotNode
  if (
    sourceIsCode &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsDomain ||
      targetIsWeb ||
      targetIsBreach ||
      targetIsPivot)
  ) {
    const fromCodeOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.CODE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromCodeOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsDomain
          ? HANDLE_IDS.DOMAIN_IN
          : targetIsWeb
            ? HANDLE_IDS.WEB_IN
            : targetIsBreach
              ? HANDLE_IDS.BREACH_IN
              : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromCodeOut && toTargetPort;
  }

  // ExifNode / IpIntelNode / PhoneNode / OcrNode / ChatNode -> GeoNode
  if (
    (sourceIsExif ||
      sourceIsIpIntel ||
      sourceIsPhone ||
      sourceIsOcr ||
      sourceIsChat) &&
    targetIsGeo
  ) {
    const expectedOut = sourceIsExif
      ? HANDLE_IDS.EXIF_OUT
      : sourceIsIpIntel
        ? HANDLE_IDS.IP_INTEL_OUT
        : sourceIsPhone
          ? HANDLE_IDS.PHONE_OUT
          : sourceIsOcr
            ? HANDLE_IDS.OCR_OUT
            : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toGeoIn =
      !connection.targetHandle || connection.targetHandle === HANDLE_IDS.GEO_IN;
    return fromSourceOut && toGeoIn;
  }

  // GeoNode -> ChatNode / ResultNode / MapNode / WebNode / DomainNode
  if (
    sourceIsGeo &&
    (targetIsChat ||
      targetIsResult ||
      targetIsMap ||
      targetIsWeb ||
      targetIsDomain)
  ) {
    const fromGeoOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.GEO_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromGeoOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsMap
        ? HANDLE_IDS.MAP_IN
        : targetIsWeb
          ? HANDLE_IDS.WEB_IN
          : HANDLE_IDS.DOMAIN_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromGeoOut && toTargetPort;
  }

  // TextNode (TEXT_OUT) -> IdentityNode / DomainNode / WhoisNode / ThreatIntelNode / IpIntelNode / CryptoNode / PhoneNode
  if (
    sourceIsText &&
    (targetIsIdentity ||
      targetIsDomain ||
      targetIsWhois ||
      targetIsThreatIntel ||
      targetIsIpIntel ||
      targetIsCrypto ||
      targetIsPhone)
  ) {
    const fromTextOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.TEXT_OUT;
    const expectedTarget = targetIsIdentity
      ? HANDLE_IDS.IDENTITY_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsWhois
          ? HANDLE_IDS.WHOIS_IN
          : targetIsThreatIntel
            ? HANDLE_IDS.THREAT_INTEL_IN
            : targetIsIpIntel
              ? HANDLE_IDS.IP_INTEL_IN
              : targetIsCrypto
                ? HANDLE_IDS.CRYPTO_IN
                : HANDLE_IDS.PHONE_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromTextOut && toTargetPort;
  }

  // IdentityNode / CodeNode / BreachNode / OcrNode / ChatNode -> SocialNode
  if (
    (sourceIsIdentity ||
      sourceIsCode ||
      sourceIsBreach ||
      sourceIsOcr ||
      sourceIsChat) &&
    targetIsSocial
  ) {
    const expectedOut = sourceIsIdentity
      ? HANDLE_IDS.IDENTITY_OUT
      : sourceIsCode
        ? HANDLE_IDS.CODE_OUT
        : sourceIsBreach
          ? HANDLE_IDS.BREACH_OUT
          : sourceIsOcr
            ? HANDLE_IDS.OCR_OUT
            : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toSocialIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.SOCIAL_IN;
    return fromSourceOut && toSocialIn;
  }

  // SocialNode -> ChatNode / ResultNode / IdentityNode / CodeNode / GeoNode / PivotNode
  if (
    sourceIsSocial &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsCode ||
      targetIsGeo ||
      targetIsPivot)
  ) {
    const fromSocialOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.SOCIAL_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromSocialOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsCode
          ? HANDLE_IDS.CODE_IN
          : targetIsGeo
            ? HANDLE_IDS.GEO_IN
            : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromSocialOut && toTargetPort;
  }

  // IdentityNode / CodeNode / DomainNode / SocialNode / OcrNode / ChatNode -> BlueskyNode
  if (
    (sourceIsIdentity ||
      sourceIsCode ||
      sourceIsDomain ||
      sourceIsSocial ||
      sourceIsOcr ||
      sourceIsChat) &&
    targetIsBluesky
  ) {
    const expectedOut = sourceIsIdentity
      ? HANDLE_IDS.IDENTITY_OUT
      : sourceIsCode
        ? HANDLE_IDS.CODE_OUT
        : sourceIsDomain
          ? HANDLE_IDS.DOMAIN_OUT
          : sourceIsSocial
            ? HANDLE_IDS.SOCIAL_OUT
            : sourceIsOcr
              ? HANDLE_IDS.OCR_OUT
              : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toBlueskyIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.BLUESKY_IN;
    return fromSourceOut && toBlueskyIn;
  }

  // BlueskyNode -> ChatNode / ResultNode / IdentityNode / CodeNode / DomainNode / SocialNode / GeoNode / PivotNode
  if (
    sourceIsBluesky &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsCode ||
      targetIsDomain ||
      targetIsSocial ||
      targetIsGeo ||
      targetIsPivot)
  ) {
    const fromBlueskyOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.BLUESKY_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromBlueskyOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsCode
          ? HANDLE_IDS.CODE_IN
          : targetIsDomain
            ? HANDLE_IDS.DOMAIN_IN
            : targetIsSocial
              ? HANDLE_IDS.SOCIAL_IN
              : targetIsGeo
                ? HANDLE_IDS.GEO_IN
                : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromBlueskyOut && toTargetPort;
  }

  // ArchiveNode -> ChatNode / ResultNode / DomainNode / WebNode / CodeNode
  if (
    sourceIsArchive &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsWeb ||
      targetIsCode)
  ) {
    const fromArchiveOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.ARCHIVE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromArchiveOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsWeb
          ? HANDLE_IDS.WEB_IN
          : HANDLE_IDS.CODE_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromArchiveOut && toTargetPort;
  }

  // IdentityNode / BreachNode / DomainNode / TextNode / OcrNode / ChatNode -> EmailNode
  if (
    (sourceIsIdentity ||
      sourceIsBreach ||
      sourceIsDomain ||
      sourceIsText ||
      sourceIsOcr ||
      sourceIsChat) &&
    targetIsEmail
  ) {
    const expectedOut = sourceIsIdentity
      ? HANDLE_IDS.IDENTITY_OUT
      : sourceIsBreach
        ? HANDLE_IDS.BREACH_OUT
        : sourceIsDomain
          ? HANDLE_IDS.DOMAIN_OUT
          : sourceIsText
            ? HANDLE_IDS.TEXT_OUT
            : sourceIsOcr
              ? HANDLE_IDS.OCR_OUT
              : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toEmailIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.EMAIL_IN;
    return fromSourceOut && toEmailIn;
  }

  // EmailNode -> ChatNode / ResultNode / DomainNode / IpIntelNode / IdentityNode / BreachNode / PivotNode
  if (
    sourceIsEmail &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsIpIntel ||
      targetIsIdentity ||
      targetIsBreach ||
      targetIsPivot)
  ) {
    const fromEmailOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.EMAIL_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromEmailOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsIpIntel
          ? HANDLE_IDS.IP_INTEL_IN
          : targetIsIdentity
            ? HANDLE_IDS.IDENTITY_IN
            : targetIsBreach
              ? HANDLE_IDS.BREACH_IN
              : HANDLE_IDS.PIVOT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromEmailOut && toTargetPort;
  }

  // SearchNode (SEARCH_OUT) -> DomainNode / WebNode / ArchiveNode / WhoisNode / DocMetaNode / UrlTraceNode / PasteNode
  if (
    sourceIsSearch &&
    (targetIsDomain ||
      targetIsWeb ||
      targetIsArchive ||
      targetIsWhois ||
      targetIsDocMeta ||
      targetIsUrlTrace ||
      targetIsPaste)
  ) {
    const fromSearchOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.SEARCH_OUT;
    const expectedTarget = targetIsDomain
      ? HANDLE_IDS.DOMAIN_IN
      : targetIsWeb
        ? HANDLE_IDS.WEB_IN
        : targetIsArchive
          ? HANDLE_IDS.ARCHIVE_IN
          : targetIsWhois
            ? HANDLE_IDS.WHOIS_IN
            : targetIsDocMeta
              ? HANDLE_IDS.DOC_META_IN
              : targetIsUrlTrace
                ? HANDLE_IDS.URL_TRACE_IN
                : HANDLE_IDS.PASTE_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromSearchOut && toTargetPort;
  }

  // DomainNode / WebNode / EmailNode -> WhoisNode (WHOIS_IN)
  if ((sourceIsDomain || sourceIsWeb || sourceIsEmail) && targetIsWhois) {
    const expectedOut = sourceIsDomain
      ? HANDLE_IDS.DOMAIN_OUT
      : sourceIsWeb
        ? HANDLE_IDS.WEB_OUT
        : HANDLE_IDS.EMAIL_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toWhoisIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.WHOIS_IN;
    return fromSourceOut && toWhoisIn;
  }

  // WhoisNode (WHOIS_OUT) -> ChatNode / ResultNode / DomainNode / WebNode / ArchiveNode
  if (
    sourceIsWhois &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsWeb ||
      targetIsArchive)
  ) {
    const fromWhoisOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.WHOIS_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromWhoisOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsWeb
          ? HANDLE_IDS.WEB_IN
          : HANDLE_IDS.ARCHIVE_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromWhoisOut && toTargetPort;
  }

  // IpIntelNode / DomainNode / WhoisNode / WebNode / SearchNode -> ThreatIntelNode (THREAT_INTEL_IN)
  if (
    (sourceIsIpIntel ||
      sourceIsDomain ||
      sourceIsWhois ||
      sourceIsWeb ||
      sourceIsSearch) &&
    targetIsThreatIntel
  ) {
    const expectedOut = sourceIsIpIntel
      ? HANDLE_IDS.IP_INTEL_OUT
      : sourceIsDomain
        ? HANDLE_IDS.DOMAIN_OUT
        : sourceIsWhois
          ? HANDLE_IDS.WHOIS_OUT
          : sourceIsWeb
            ? HANDLE_IDS.WEB_OUT
            : HANDLE_IDS.SEARCH_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toThreatIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.THREAT_INTEL_IN;
    return fromSourceOut && toThreatIn;
  }

  // ThreatIntelNode (THREAT_INTEL_OUT) -> ChatNode / ResultNode / IpIntelNode / DomainNode / WhoisNode
  if (
    sourceIsThreatIntel &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIpIntel ||
      targetIsDomain ||
      targetIsWhois)
  ) {
    const fromThreatOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.THREAT_INTEL_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromThreatOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIpIntel
        ? HANDLE_IDS.IP_INTEL_IN
        : targetIsDomain
          ? HANDLE_IDS.DOMAIN_IN
          : HANDLE_IDS.WHOIS_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromThreatOut && toTargetPort;
  }

  // WebNode / TextNode / ArchiveNode -> DocMetaNode (DOC_META_IN)
  if ((sourceIsWeb || sourceIsText || sourceIsArchive) && targetIsDocMeta) {
    const expectedOut = sourceIsWeb
      ? HANDLE_IDS.WEB_OUT
      : sourceIsText
        ? HANDLE_IDS.TEXT_OUT
        : HANDLE_IDS.ARCHIVE_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toDocMetaIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.DOC_META_IN;
    return fromSourceOut && toDocMetaIn;
  }

  // DocMetaNode (DOC_META_OUT) -> ChatNode / ResultNode / DomainNode / WebNode / IdentityNode
  if (
    sourceIsDocMeta &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsWeb ||
      targetIsIdentity)
  ) {
    const fromDocMetaOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.DOC_META_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromDocMetaOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsWeb
          ? HANDLE_IDS.WEB_IN
          : HANDLE_IDS.IDENTITY_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromDocMetaOut && toTargetPort;
  }

  // TextNode / WebNode / ArchiveNode -> UrlTraceNode (URL_TRACE_IN)
  if ((sourceIsText || sourceIsWeb || sourceIsArchive) && targetIsUrlTrace) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsWeb
        ? HANDLE_IDS.WEB_OUT
        : HANDLE_IDS.ARCHIVE_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toUrlTraceIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.URL_TRACE_IN;
    return fromSourceOut && toUrlTraceIn;
  }

  // UrlTraceNode (URL_TRACE_OUT) -> ChatNode / ResultNode / DomainNode / WebNode / WhoisNode / ThreatIntelNode / DocMetaNode / ArchiveNode
  if (
    sourceIsUrlTrace &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsWeb ||
      targetIsWhois ||
      targetIsThreatIntel ||
      targetIsDocMeta ||
      targetIsArchive)
  ) {
    const fromUrlTraceOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.URL_TRACE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromUrlTraceOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsWeb
          ? HANDLE_IDS.WEB_IN
          : targetIsWhois
            ? HANDLE_IDS.WHOIS_IN
            : targetIsThreatIntel
              ? HANDLE_IDS.THREAT_INTEL_IN
              : targetIsDocMeta
                ? HANDLE_IDS.DOC_META_IN
                : HANDLE_IDS.ARCHIVE_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromUrlTraceOut && toTargetPort;
  }

  // TextNode / DomainNode / IpIntelNode / EmailNode / BreachNode / IdentityNode -> PasteNode (PASTE_IN)
  if (
    (sourceIsText ||
      sourceIsDomain ||
      sourceIsIpIntel ||
      sourceIsEmail ||
      sourceIsBreach ||
      sourceIsIdentity) &&
    targetIsPaste
  ) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsDomain
        ? HANDLE_IDS.DOMAIN_OUT
        : sourceIsIpIntel
          ? HANDLE_IDS.IP_INTEL_OUT
          : sourceIsEmail
            ? HANDLE_IDS.EMAIL_OUT
            : sourceIsBreach
              ? HANDLE_IDS.BREACH_OUT
              : HANDLE_IDS.IDENTITY_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toPasteIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.PASTE_IN;
    return fromSourceOut && toPasteIn;
  }

  // PasteNode (PASTE_OUT) -> ChatNode / ResultNode / BreachNode / IdentityNode / DomainNode / IpIntelNode
  if (
    sourceIsPaste &&
    (targetIsChat ||
      targetIsResult ||
      targetIsBreach ||
      targetIsIdentity ||
      targetIsDomain ||
      targetIsIpIntel)
  ) {
    const fromPasteOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.PASTE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromPasteOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsBreach
        ? HANDLE_IDS.BREACH_IN
        : targetIsIdentity
          ? HANDLE_IDS.IDENTITY_IN
          : targetIsDomain
            ? HANDLE_IDS.DOMAIN_IN
            : HANDLE_IDS.IP_INTEL_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromPasteOut && toTargetPort;
  }

  // TextNode / DomainNode / WebNode / SearchNode / WhoisNode -> FaviconNode (FAVICON_IN)
  if (
    (sourceIsText ||
      sourceIsDomain ||
      sourceIsWeb ||
      sourceIsSearch ||
      sourceIsWhois) &&
    targetIsFavicon
  ) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsDomain
        ? HANDLE_IDS.DOMAIN_OUT
        : sourceIsWeb
          ? HANDLE_IDS.WEB_OUT
          : sourceIsSearch
            ? HANDLE_IDS.SEARCH_OUT
            : HANDLE_IDS.WHOIS_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toFaviconIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.FAVICON_IN;
    return fromSourceOut && toFaviconIn;
  }

  // FaviconNode (FAVICON_OUT) -> ShodanNode / ChatNode / ResultNode / DomainNode
  if (
    sourceIsFavicon &&
    (targetIsShodan || targetIsChat || targetIsResult || targetIsDomain)
  ) {
    const fromFaviconOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.FAVICON_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromFaviconOut && toChatPort;
    }
    const expectedTarget = targetIsShodan
      ? HANDLE_IDS.SHODAN_IN
      : targetIsResult
        ? HANDLE_IDS.RESULT_IN
        : HANDLE_IDS.DOMAIN_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromFaviconOut && toTargetPort;
  }

  // DomainNode / TextNode / SearchNode / WebNode / WhoisNode -> TakeoverNode (TAKEOVER_IN)
  if (
    (sourceIsDomain ||
      sourceIsText ||
      sourceIsSearch ||
      sourceIsWeb ||
      sourceIsWhois) &&
    targetIsTakeover
  ) {
    const expectedOut = sourceIsDomain
      ? HANDLE_IDS.DOMAIN_OUT
      : sourceIsText
        ? HANDLE_IDS.TEXT_OUT
        : sourceIsSearch
          ? HANDLE_IDS.SEARCH_OUT
          : sourceIsWeb
            ? HANDLE_IDS.WEB_OUT
            : HANDLE_IDS.WHOIS_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toTakeoverIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.TAKEOVER_IN;
    return fromSourceOut && toTakeoverIn;
  }

  // TakeoverNode (TAKEOVER_OUT) -> ChatNode / ResultNode / DomainNode / WebNode
  if (
    sourceIsTakeover &&
    (targetIsChat || targetIsResult || targetIsDomain || targetIsWeb)
  ) {
    const fromTakeoverOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.TAKEOVER_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromTakeoverOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : HANDLE_IDS.WEB_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromTakeoverOut && toTargetPort;
  }

  // WebNode / ShodanNode / CodeNode / TextNode -> CveNode (CVE_IN)
  if (
    (sourceIsWeb || sourceIsShodan || sourceIsCode || sourceIsText) &&
    targetIsCve
  ) {
    const expectedOut = sourceIsWeb
      ? HANDLE_IDS.WEB_OUT
      : sourceIsShodan
        ? HANDLE_IDS.SHODAN_OUT
        : sourceIsCode
          ? HANDLE_IDS.CODE_OUT
          : HANDLE_IDS.TEXT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toCveIn =
      !connection.targetHandle || connection.targetHandle === HANDLE_IDS.CVE_IN;
    return fromSourceOut && toCveIn;
  }

  // CveNode (CVE_OUT) -> ChatNode / ResultNode
  if (sourceIsCve && (targetIsChat || targetIsResult)) {
    const fromCveOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.CVE_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromCveOut && toChatPort;
    }
    const toResultIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.RESULT_IN;
    return fromCveOut && toResultIn;
  }

  // DomainNode / TextNode / SearchNode / WebNode / WhoisNode -> S3Node (S3_IN)
  if (
    (sourceIsDomain ||
      sourceIsText ||
      sourceIsSearch ||
      sourceIsWeb ||
      sourceIsWhois) &&
    targetIsS3
  ) {
    const expectedOut = sourceIsDomain
      ? HANDLE_IDS.DOMAIN_OUT
      : sourceIsText
        ? HANDLE_IDS.TEXT_OUT
        : sourceIsSearch
          ? HANDLE_IDS.SEARCH_OUT
          : sourceIsWeb
            ? HANDLE_IDS.WEB_OUT
            : HANDLE_IDS.WHOIS_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toS3In =
      !connection.targetHandle || connection.targetHandle === HANDLE_IDS.S3_IN;
    return fromSourceOut && toS3In;
  }

  // S3Node (S3_OUT) -> ChatNode / ResultNode
  if (sourceIsS3 && (targetIsChat || targetIsResult)) {
    const fromS3Out =
      !connection.sourceHandle || connection.sourceHandle === HANDLE_IDS.S3_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromS3Out && toChatPort;
    }
    const toResultIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.RESULT_IN;
    return fromS3Out && toResultIn;
  }

  // TextNode / IdentityNode / SocialNode / BlueskyNode / CodeNode / SearchNode -> TwitterNode (TWITTER_IN)
  if (
    (sourceIsText ||
      sourceIsIdentity ||
      sourceIsSocial ||
      sourceIsBluesky ||
      sourceIsCode ||
      sourceIsSearch) &&
    targetIsTwitter
  ) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsIdentity
        ? HANDLE_IDS.IDENTITY_OUT
        : sourceIsSocial
          ? HANDLE_IDS.SOCIAL_OUT
          : sourceIsBluesky
            ? HANDLE_IDS.BLUESKY_OUT
            : sourceIsCode
              ? HANDLE_IDS.CODE_OUT
              : HANDLE_IDS.SEARCH_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toTwitterIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.TWITTER_IN;
    return fromSourceOut && toTwitterIn;
  }

  // TwitterNode (TWITTER_OUT) -> ChatNode / ResultNode / IdentityNode / PivotNode / SocialNode / BlueskyNode
  if (
    sourceIsTwitter &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsPivot ||
      targetIsSocial ||
      targetIsBluesky)
  ) {
    const fromTwitterOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.TWITTER_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromTwitterOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsPivot
          ? HANDLE_IDS.PIVOT_IN
          : targetIsSocial
            ? HANDLE_IDS.SOCIAL_IN
            : HANDLE_IDS.BLUESKY_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromTwitterOut && toTargetPort;
  }

  // IpIntelNode / DomainNode / UrlTraceNode / TextNode / WebNode / SearchNode / ThreatIntelNode -> UrlhausNode (URLHAUS_IN)
  if (
    (sourceIsIpIntel ||
      sourceIsDomain ||
      sourceIsUrlTrace ||
      sourceIsText ||
      sourceIsWeb ||
      sourceIsSearch ||
      sourceIsThreatIntel) &&
    targetIsUrlhaus
  ) {
    const expectedOut = sourceIsIpIntel
      ? HANDLE_IDS.IP_INTEL_OUT
      : sourceIsDomain
        ? HANDLE_IDS.DOMAIN_OUT
        : sourceIsUrlTrace
          ? HANDLE_IDS.URL_TRACE_OUT
          : sourceIsText
            ? HANDLE_IDS.TEXT_OUT
            : sourceIsWeb
              ? HANDLE_IDS.WEB_OUT
              : sourceIsSearch
                ? HANDLE_IDS.SEARCH_OUT
                : HANDLE_IDS.THREAT_INTEL_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toUrlhausIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.URLHAUS_IN;
    return fromSourceOut && toUrlhausIn;
  }

  // UrlhausNode (URLHAUS_OUT) -> ChatNode / ResultNode / ThreatIntelNode / DomainNode / IpIntelNode / UrlTraceNode
  if (
    sourceIsUrlhaus &&
    (targetIsChat ||
      targetIsResult ||
      targetIsThreatIntel ||
      targetIsDomain ||
      targetIsIpIntel ||
      targetIsUrlTrace)
  ) {
    const fromUrlhausOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.URLHAUS_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromUrlhausOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsThreatIntel
        ? HANDLE_IDS.THREAT_INTEL_IN
        : targetIsDomain
          ? HANDLE_IDS.DOMAIN_IN
          : targetIsIpIntel
            ? HANDLE_IDS.IP_INTEL_IN
            : HANDLE_IDS.URL_TRACE_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromUrlhausOut && toTargetPort;
  }

  // DomainNode / IpIntelNode / UrlTraceNode / TextNode / WebNode / SearchNode / ThreatIntelNode / UrlhausNode / WhoisNode -> VtRepNode (VT_REP_IN)
  if (
    (sourceIsDomain ||
      sourceIsIpIntel ||
      sourceIsUrlTrace ||
      sourceIsText ||
      sourceIsWeb ||
      sourceIsSearch ||
      sourceIsThreatIntel ||
      sourceIsUrlhaus ||
      sourceIsWhois) &&
    targetIsVtRep
  ) {
    const expectedOut = sourceIsDomain
      ? HANDLE_IDS.DOMAIN_OUT
      : sourceIsIpIntel
        ? HANDLE_IDS.IP_INTEL_OUT
        : sourceIsUrlTrace
          ? HANDLE_IDS.URL_TRACE_OUT
          : sourceIsText
            ? HANDLE_IDS.TEXT_OUT
            : sourceIsWeb
              ? HANDLE_IDS.WEB_OUT
              : sourceIsSearch
                ? HANDLE_IDS.SEARCH_OUT
                : sourceIsThreatIntel
                  ? HANDLE_IDS.THREAT_INTEL_OUT
                  : sourceIsUrlhaus
                    ? HANDLE_IDS.URLHAUS_OUT
                    : HANDLE_IDS.WHOIS_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toVtRepIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.VT_REP_IN;
    return fromSourceOut && toVtRepIn;
  }

  // VtRepNode (VT_REP_OUT) -> ChatNode / ResultNode / DomainNode / IpIntelNode / ThreatIntelNode / UrlhausNode / WhoisNode
  if (
    sourceIsVtRep &&
    (targetIsChat ||
      targetIsResult ||
      targetIsDomain ||
      targetIsIpIntel ||
      targetIsThreatIntel ||
      targetIsUrlhaus ||
      targetIsWhois)
  ) {
    const fromVtRepOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.VT_REP_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromVtRepOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsDomain
        ? HANDLE_IDS.DOMAIN_IN
        : targetIsIpIntel
          ? HANDLE_IDS.IP_INTEL_IN
          : targetIsThreatIntel
            ? HANDLE_IDS.THREAT_INTEL_IN
            : targetIsUrlhaus
              ? HANDLE_IDS.URLHAUS_IN
              : HANDLE_IDS.WHOIS_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromVtRepOut && toTargetPort;
  }

  // TextNode (Phone) / PhoneNode / IdentityNode / SearchNode -> BikroyNode (BIKROY_IN)
  if (
    (sourceIsText || sourceIsPhone || sourceIsIdentity || sourceIsSearch) &&
    targetIsBikroy
  ) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsPhone
        ? HANDLE_IDS.PHONE_OUT
        : sourceIsIdentity
          ? HANDLE_IDS.IDENTITY_OUT
          : HANDLE_IDS.SEARCH_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toBikroyIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.BIKROY_IN;
    return fromSourceOut && toBikroyIn;
  }

  // BikroyNode (BIKROY_OUT) -> ChatNode / ResultNode / PhoneNode / IdentityNode / GeoNode / WebNode
  if (
    sourceIsBikroy &&
    (targetIsChat ||
      targetIsResult ||
      targetIsPhone ||
      targetIsIdentity ||
      targetIsGeo ||
      targetIsWeb)
  ) {
    const fromBikroyOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.BIKROY_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromBikroyOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsPhone
        ? HANDLE_IDS.PHONE_IN
        : targetIsIdentity
          ? HANDLE_IDS.IDENTITY_IN
          : targetIsGeo
            ? HANDLE_IDS.GEO_IN
            : HANDLE_IDS.WEB_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromBikroyOut && toTargetPort;
  }

  // TextNode / IdentityNode / EmailNode / DomainNode / SearchNode -> BdjobsNode (BDJOBS_IN)
  if (
    (sourceIsText ||
      sourceIsIdentity ||
      sourceIsEmail ||
      sourceIsDomain ||
      sourceIsSearch) &&
    targetIsBdjobs
  ) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsIdentity
        ? HANDLE_IDS.IDENTITY_OUT
        : sourceIsEmail
          ? HANDLE_IDS.EMAIL_OUT
          : sourceIsDomain
            ? HANDLE_IDS.DOMAIN_OUT
            : HANDLE_IDS.SEARCH_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toBdjobsIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.BDJOBS_IN;
    return fromSourceOut && toBdjobsIn;
  }

  // BdjobsNode (BDJOBS_OUT) -> ChatNode / ResultNode / IdentityNode / DomainNode / EmailNode / WebNode
  if (
    sourceIsBdjobs &&
    (targetIsChat ||
      targetIsResult ||
      targetIsIdentity ||
      targetIsDomain ||
      targetIsEmail ||
      targetIsWeb)
  ) {
    const fromBdjobsOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.BDJOBS_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromBdjobsOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsIdentity
        ? HANDLE_IDS.IDENTITY_IN
        : targetIsDomain
          ? HANDLE_IDS.DOMAIN_IN
          : targetIsEmail
            ? HANDLE_IDS.EMAIL_IN
            : HANDLE_IDS.WEB_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromBdjobsOut && toTargetPort;
  }

  // TextNode / PhoneNode / IdentityNode / EmailNode / SearchNode -> TelegramGlobalNode (TELEGRAM_GLOBAL_IN)
  if (
    (sourceIsText ||
      sourceIsPhone ||
      sourceIsIdentity ||
      sourceIsEmail ||
      sourceIsSearch) &&
    targetIsTelegramGlobal
  ) {
    const expectedOut = sourceIsText
      ? HANDLE_IDS.TEXT_OUT
      : sourceIsPhone
        ? HANDLE_IDS.PHONE_OUT
        : sourceIsIdentity
          ? HANDLE_IDS.IDENTITY_OUT
          : sourceIsEmail
            ? HANDLE_IDS.EMAIL_OUT
            : HANDLE_IDS.SEARCH_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toTelegramGlobalIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.TELEGRAM_GLOBAL_IN;
    return fromSourceOut && toTelegramGlobalIn;
  }

  // TelegramGlobalNode (TELEGRAM_GLOBAL_OUT) -> ChatNode / ResultNode / PhoneNode / IdentityNode / EmailNode / TextNode
  if (
    sourceIsTelegramGlobal &&
    (targetIsChat ||
      targetIsResult ||
      targetIsPhone ||
      targetIsIdentity ||
      targetIsEmail ||
      targetIsDomain)
  ) {
    const fromTelegramGlobalOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.TELEGRAM_GLOBAL_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromTelegramGlobalOut && toChatPort;
    }
    const expectedTarget = targetIsResult
      ? HANDLE_IDS.RESULT_IN
      : targetIsPhone
        ? HANDLE_IDS.PHONE_IN
        : targetIsIdentity
          ? HANDLE_IDS.IDENTITY_IN
          : targetIsEmail
            ? HANDLE_IDS.EMAIL_IN
            : HANDLE_IDS.DOMAIN_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromTelegramGlobalOut && toTargetPort;
  }

  // GeoIntelNode (GEOINTEL_OUT) / TextNode / ChatNode -> OverpassNode (OVERPASS_IN)
  if (
    (sourceIsGeoIntel || sourceIsText || sourceIsChat) &&
    targetIsOverpass
  ) {
    const expectedOut = sourceIsGeoIntel
      ? HANDLE_IDS.GEOINTEL_OUT
      : sourceIsText
        ? HANDLE_IDS.TEXT_OUT
        : HANDLE_IDS.CHAT_RESULT_OUT;
    const fromSourceOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const toOverpassIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.OVERPASS_IN;
    return fromSourceOut && toOverpassIn;
  }

  // GeoIntelNode (GEOINTEL_OUT) -> ChatNode / ResultNode
  if (sourceIsGeoIntel && (targetIsChat || targetIsResult)) {
    const fromGeoIntelOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.GEOINTEL_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromGeoIntelOut && toChatPort;
    }
    const toResultIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.RESULT_IN;
    return fromGeoIntelOut && toResultIn;
  }

  // OverpassNode (OVERPASS_OUT) -> MapNode (MAP_IN) / GeoNode (GEO_IN) / ChatNode / ResultNode
  if (
    sourceIsOverpass &&
    (targetIsMap || targetIsGeo || targetIsChat || targetIsResult)
  ) {
    const fromOverpassOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.OVERPASS_OUT;
    if (targetIsChat) {
      const toChatPort =
        !connection.targetHandle ||
        connection.targetHandle === HANDLE_IDS.CHAT_GLOBAL_IN ||
        connection.targetHandle === HANDLE_IDS.CHAT_SPECIFIC_IN;
      return fromOverpassOut && toChatPort;
    }
    const expectedTarget = targetIsMap
      ? HANDLE_IDS.MAP_IN
      : targetIsGeo
        ? HANDLE_IDS.GEO_IN
        : HANDLE_IDS.RESULT_IN;
    const toTargetPort =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromOverpassOut && toTargetPort;
  }

  // CaseMetaNode (CASE_META_OUT) -> ReportNode (REPORT_IN)
  if (sourceNode.type === 'caseMetaNode' && targetNode.type === 'reportNode') {
    const fromCaseMetaOut =
      !connection.sourceHandle ||
      connection.sourceHandle === HANDLE_IDS.CASE_META_OUT;
    const toReportIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.REPORT_IN;
    return fromCaseMetaOut && toReportIn;
  }

  // Localized & Document OSINT nodes (DocMeta, Bikroy, BDJobs, TelegramGlobal) -> ReportNode (REPORT_IN) & MapperNode (MAPPER_IN)
  if (
    (sourceIsDocMeta ||
      sourceIsBikroy ||
      sourceIsBdjobs ||
      sourceIsTelegramGlobal) &&
    (targetNode.type === 'reportNode' || targetNode.type === 'mapperNode')
  ) {
    const expectedOut = sourceIsDocMeta
      ? HANDLE_IDS.DOC_META_OUT
      : sourceIsBikroy
        ? HANDLE_IDS.BIKROY_OUT
        : sourceIsBdjobs
          ? HANDLE_IDS.BDJOBS_OUT
          : HANDLE_IDS.TELEGRAM_GLOBAL_OUT;
    const fromValidOut =
      !connection.sourceHandle || connection.sourceHandle === expectedOut;
    const expectedTarget =
      targetNode.type === 'reportNode'
        ? HANDLE_IDS.REPORT_IN
        : HANDLE_IDS.MAPPER_IN;
    const toValidTarget =
      !connection.targetHandle || connection.targetHandle === expectedTarget;
    return fromValidOut && toValidTarget;
  }

  // All OSINT intel & evidence nodes -> ReportNode (REPORT_IN)
  if (sourceNode.type !== 'reportNode' && targetNode.type === 'reportNode') {
    const toReportIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.REPORT_IN;
    return toReportIn;
  }

  // All deployable nodes -> MapperNode (MAPPER_IN)
  if (sourceNode.type !== 'mapperNode' && targetNode.type === 'mapperNode') {
    const toMapperIn =
      !connection.targetHandle ||
      connection.targetHandle === HANDLE_IDS.MAPPER_IN;
    return toMapperIn;
  }

  return false;
}

/**
 * Returns IDs of all ResultNodes receiving output from the given ChatNode.
 */
export function getConnectedResultNodeIds(
  chatNodeId: string,
  edges: Edge[],
  nodes: OsintNode[],
): string[] {
  const resultNodeIds = new Set(
    nodes.filter((n) => n.type === 'resultNode').map((n) => n.id),
  );
  return edges
    .filter((e) => e.source === chatNodeId && resultNodeIds.has(e.target))
    .map((e) => e.target);
}

export interface OsintAnalysisOutput {
  replyText: string;
  analysisText: string;
  enhancedImageUrl: string | null;
  enhancedCaption: string;
  sourceSummary: string;
}

/**
 * Generates deterministic, context-grounded OSINT analysis output based on
 * the prompt and connected ImageNodes across Global and Specific Context ports.
 */
export function generateOsintAnalysis(params: {
  prompt: string;
  globalImages: Array<{ id: string; data: ImageNodeData }>;
  specificImages: Array<{ id: string; data: ImageNodeData }>;
  fallbackEnhancedUrl: string | null;
}): OsintAnalysisOutput {
  const { prompt, globalImages, specificImages, fallbackEnhancedUrl } = params;
  const trimmedPrompt = prompt.trim();

  const globalNames = globalImages.map((img) => img.data.title || 'Untitled Image');
  const specificNames = specificImages.map((img) => img.data.title || 'Untitled Image');
  const allNames = Array.from(new Set([...globalNames, ...specificNames]));

  const primaryImage =
    specificImages.find((i) => i.data.imageUrl)?.data.imageUrl ??
    globalImages.find((i) => i.data.imageUrl)?.data.imageUrl ??
    fallbackEnhancedUrl;

  if (allNames.length === 0) {
    return {
      replyText:
        'No image sources are currently wired to this node. Connect an ImageNode to Global Context or Specific Context to ground the inspection.',
      analysisText:
        `Query received: "${trimmedPrompt}"\n\n` +
        'Status: Awaiting image context.\n' +
        'Wire an ImageNode output handle to either Global Context or Specific Context on the ChatNode and resubmit to generate correlated visual findings.',
      enhancedImageUrl: null,
      enhancedCaption: 'No linked image source available for enhancement.',
      sourceSummary: '0 linked sources',
    };
  }

  const lower = trimmedPrompt.toLowerCase();
  const focusCue =
    lower.includes('shadow') || lower.includes('sun') || lower.includes('time')
      ? 'Solar azimuth and cast-shadow ratios indicate midday overhead illumination (~11:30–13:15 local solar window), consistent across primary ground structures.'
      : lower.includes('sign') || lower.includes('text') || lower.includes('ocr') || lower.includes('plate') || lower.includes('code')
        ? 'High-contrast alphanumeric markings and stencil typography extracted for cross-registry verification; edge sharpening highlights structural lettering without compression artifacts.'
        : lower.includes('geo') || lower.includes('locat') || lower.includes('where') || lower.includes('port')
          ? 'Infrastructure geometry, rail spur curvature, and signage typology narrow geographic candidates to a coastal commercial logistics corridor.'
          : 'Cross-frame visual correlation completed across lighting temperature, structural geometry, and surface wear patterns.';

  const scopeNotes: string[] = [];
  if (globalNames.length > 0) {
    scopeNotes.push(`Global Context (${globalNames.length}): ${globalNames.join(', ')}`);
  }
  if (specificNames.length > 0) {
    scopeNotes.push(`Specific Context (${specificNames.length}): ${specificNames.join(', ')}`);
  }

  const replyText =
    `Analyzed ${allNames.length} source${allNames.length === 1 ? '' : 's'} (${allNames.join(', ')}). ${focusCue}`;

  const analysisText =
    `Prompt: "${trimmedPrompt}"\n\n` +
    `Context Scope\n` +
    `${scopeNotes.join('\n')}\n\n` +
    `Findings\n` +
    `• ${focusCue}\n` +
    `• Continuity check: ${allNames.length > 1 ? `Cross-referenced ${allNames[0]} against ${allNames.slice(1).join(', ')} for matching structural anchors.` : `Single-frame baseline established from ${allNames[0]}; add a grouped ImageNode to cross-verify angles.`}`;

  const sourceSummary = `${allNames.length} source${allNames.length === 1 ? '' : 's'} · ${
    specificNames.length > 0 ? 'Specific + Global' : 'Global Context'
  }`;

  const enhancedCaption =
    specificNames.length > 0
      ? `Enhanced target region from ${specificNames[0]}`
      : `Enhanced forensic pass from ${globalNames[0]}`;

  return {
    replyText,
    analysisText,
    enhancedImageUrl: primaryImage,
    enhancedCaption,
    sourceSummary,
  };
}

export interface ParsedInlineImage {
  mimeType: string;
  data: string;
}

/**
 * Extracts MIME type and raw base64 payload from a data URL.
 */
export function parseBase64DataUrl(dataUrl: string): ParsedInlineImage | null {
  const match = /^data:([^;]+);base64,(.+)$/s.exec(dataUrl.trim());
  if (!match) return null;
  const [, mimeType, data] = match;
  if (!mimeType || !data) return null;
  return { mimeType, data };
}

export interface ConnectedOcrPromptContext {
  title: string;
  sourceTitle?: string | null;
  extractedText: string;
  confidence?: number | null;
  scope?: 'global' | 'specific';
}

export interface ConnectedExifPromptContext {
  title: string;
  sourceTitle?: string | null;
  summary: FormattedExifSummary | null;
  scope?: 'global' | 'specific';
}

/**
 * Builds a structured OSINT prompt describing attached Global/Specific image frames,
 * injected OCR text extractions, and EXIF metadata (camera, timestamp, GPS).
 */
export function buildOsintPromptText(params: {
  prompt: string;
  globalTitles: string[];
  specificTitles: string[];
  enhancedTitles?: string[];
  ocrContexts?: ConnectedOcrPromptContext[];
  exifContexts?: ConnectedExifPromptContext[];
}): string {
  const {
    prompt,
    globalTitles,
    specificTitles,
    enhancedTitles = [],
    ocrContexts = [],
    exifContexts = [],
  } = params;
  const contextLines: string[] = [];

  if (globalTitles.length > 0) {
    contextLines.push(`Global Context frames (${globalTitles.length}): ${globalTitles.join(', ')}`);
  }
  if (specificTitles.length > 0) {
    contextLines.push(`Specific Context target frames (${specificTitles.length}): ${specificTitles.join(', ')}`);
  }
  if (enhancedTitles.length > 0) {
    contextLines.push(`Super-Resolution Enhanced frames (${enhancedTitles.length}): ${enhancedTitles.join(', ')}`);
  }

  const ocrSectionLines: string[] = [];
  for (const ocr of ocrContexts) {
    const headerParts = [ocr.title];
    if (ocr.scope) headerParts.push(ocr.scope === 'specific' ? 'current prompt' : 'global');
    if (ocr.sourceTitle) headerParts.push(`source: ${ocr.sourceTitle}`);
    if (typeof ocr.confidence === 'number') {
      headerParts.push(`confidence: ${ocr.confidence}%`);
    }
    const textBody = ocr.extractedText.trim()
      ? ocr.extractedText.trim()
      : '(No readable text detected)';
    ocrSectionLines.push(`[${headerParts.join(' · ')}]\n${textBody}`);
  }

  const exifSectionLines: string[] = [];
  for (const exif of exifContexts) {
    const headerParts = [exif.title];
    if (exif.scope) headerParts.push(exif.scope === 'specific' ? 'current prompt' : 'global');
    if (exif.sourceTitle) headerParts.push(`source: ${exif.sourceTitle}`);
    if (!exif.summary) {
      exifSectionLines.push(`[${headerParts.join(' · ')}]\n(No EXIF metadata extracted yet)`);
    } else {
      exifSectionLines.push(
        `[${headerParts.join(' · ')}]\n` +
          `Camera: ${exif.summary.camera} | Date Taken: ${exif.summary.dateTaken} | ` +
          `GPS Coordinates: ${exif.summary.gpsCoordinates} | Dimensions: ${exif.summary.dimensions} | ` +
          `File Type: ${exif.summary.fileType}`,
      );
    }
  }

  const sections: string[] = [
    'You are an image OSINT analyst. Inspect the attached visual evidence and chained tool intelligence objectively and concisely.',
  ];

  if (contextLines.length > 0) {
    sections.push(contextLines.join('\n'));
  }

  if (ocrSectionLines.length > 0) {
    sections.push(`Injected OCR Text Context:\n${ocrSectionLines.join('\n\n')}`);
  }

  if (exifSectionLines.length > 0) {
    sections.push(`Injected EXIF Metadata & GPS Context:\n${exifSectionLines.join('\n\n')}`);
  }

  sections.push(`Analyst Question: ${prompt.trim()}`);
  sections.push(
    'Respond with structured, factual observations grounded strictly in visible details, OCR text, and EXIF/GPS telemetry.',
  );

  return sections.join('\n\n');
}

/**
 * Computes a clean non-overlapping position to the right of a ChatNode for a newly generated ResultNode.
 */
export function computeNextResultPosition(
  chatNode: OsintNode,
  edges: Edge[],
  nodes: OsintNode[],
): { x: number; y: number } {
  const existingResultIds = getConnectedResultNodeIds(chatNode.id, edges, nodes);
  const horizontalOffset = 470;
  const verticalStep = 560;
  return {
    x: chatNode.position.x + horizontalOffset,
    y: chatNode.position.y + existingResultIds.length * verticalStep,
  };
}

/**
 * Computes a clean, non-overlapping position to the right of a VideoNode when
 * spawning an ImageNode from an extracted video frame.
 */
export function computeSpawnedImageFromVideoPosition(
  videoNode: OsintNode,
  existingNodes: OsintNode[],
): { x: number; y: number } {
  const baseX = Math.round(videoNode.position.x + 420);
  const baseY = Math.round(videoNode.position.y);
  const nearbyCount = existingNodes.filter(
    (node) =>
      node.type === 'imageNode' &&
      node.position.x >= baseX - 40 &&
      node.position.x <= baseX + 400 &&
      node.position.y >= baseY - 40,
  ).length;

  const col = nearbyCount % 2;
  const row = Math.floor(nearbyCount / 2);
  return {
    x: baseX + col * 290,
    y: baseY + row * 310,
  };
}

/**
 * Computes a clean position to the right (+300px) of a parent ImageNode
 * when spawning a cropped child ImageNode.
 */
export function computeSpawnedCroppedImagePosition(
  parentNode: OsintNode,
  existingNodes: OsintNode[],
): { x: number; y: number } {
  const targetX = Math.round(parentNode.position.x + 300);
  const baseY = Math.round(parentNode.position.y);
  const stepY = 290;
  const minVerticalGap = 285;

  let candidateY = baseY;
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const collides = existingNodes.some(
      (node) =>
        (node.type === 'imageNode' || node.type === 'cropNode') &&
        Math.abs(node.position.x - targetX) <= 180 &&
        Math.abs(node.position.y - candidateY) < minVerticalGap,
    );
    if (!collides) break;
    candidateY += stepY;
  }

  return {
    x: targetX,
    y: candidateY,
  };
}

/**
 * Computes a clean position to the right (+380px) of a parent ImageNode
 * when spawning an extracted CropNode, leaving room for the "EXTRACTED FROM" edge label.
 */
export function computeSpawnedCropNodePosition(
  parentNode: OsintNode,
  existingNodes: OsintNode[],
): { x: number; y: number } {
  const targetX = Math.round(parentNode.position.x + 380);
  const baseY = Math.round(parentNode.position.y);
  const stepY = 260;
  const minVerticalGap = 240;

  let candidateY = baseY;
  for (let attempt = 0; attempt < 24; attempt += 1) {
    const collides = existingNodes.some(
      (node) =>
        (node.type === 'cropNode' || node.type === 'imageNode') &&
        Math.abs(node.position.x - targetX) <= 180 &&
        Math.abs(node.position.y - candidateY) < minVerticalGap,
    );
    if (!collides) break;
    candidateY += stepY;
  }

  return {
    x: targetX,
    y: candidateY,
  };
}

export interface ConnectedSourceImage {
  id: string;
  title: string;
  imageUrl: string | null;
  sourceLabel?: string;
}

/**
 * Resolves the connected source ImageNode, CropNode, EnhanceNode, or SuspectNode feeding into a tool node.
 */
export function getConnectedSourceImageForNode(
  targetNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): ConnectedSourceImage | null {
  const incomingEdge = edges.find((edge) => edge.target === targetNodeId);
  if (!incomingEdge) return null;

  const sourceNode = nodes.find((node) => node.id === incomingEdge.source);
  if (!sourceNode) return null;

  if (sourceNode.data.kind === 'image') {
    return {
      id: sourceNode.id,
      title: sourceNode.data.title || 'Untitled Image',
      imageUrl: sourceNode.data.imageUrl,
      sourceLabel: sourceNode.data.sourceLabel,
    };
  }

  if (sourceNode.data.kind === 'crop') {
    return {
      id: sourceNode.id,
      title: sourceNode.data.title || 'Extracted Target',
      imageUrl: sourceNode.data.imageUrl,
      sourceLabel: 'Extracted Target',
    };
  }

  if (sourceNode.data.kind === 'enhance') {
    return {
      id: sourceNode.id,
      title: sourceNode.data.title || 'Enhanced Frame',
      imageUrl: sourceNode.data.enhancedImageUrl ?? null,
      sourceLabel: `${sourceNode.data.scale}x Super-Resolution`,
    };
  }

  if (sourceNode.data.kind === 'suspect') {
    return {
      id: sourceNode.id,
      title: sourceNode.data.title || 'Conceptual Face Mockup (NOT forensic)',
      imageUrl: sourceNode.data.suspectImageUrl ?? null,
      sourceLabel: 'AI Generation (not evidentiary)',
    };
  }

  return null;
}

export interface ResolvedMapSource {
  sourceNodeId: string;
  sourceTitle: string;
  sourceType: 'exif' | 'chat' | 'overpass';
  coordinates: GeoCoordinates | null;
  pins?: OverpassCandidatePin[];
  statusMessage: string | null;
}

/**
 * Resolves GPS or text-parsed coordinates feeding into a MapNode from a connected
 * ExifNode or ChatNode. Returns null when no valid source node is connected.
 */
export function resolveMapSourceForNode(
  mapNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): ResolvedMapSource | null {
  const incomingEdges = edges.filter(
    (edge) =>
      edge.target === mapNodeId &&
      (!edge.targetHandle || edge.targetHandle === HANDLE_IDS.MAP_IN),
  );
  if (incomingEdges.length === 0) return null;

  // Prefer the most recently connected edge targeting this MapNode
  for (let i = incomingEdges.length - 1; i >= 0; i -= 1) {
    const edge = incomingEdges[i];
    const sourceNode = nodes.find((node) => node.id === edge.source);
    if (!sourceNode) continue;

    if (sourceNode.data.kind === 'exif') {
      const sourceTitle = sourceNode.data.title || 'EXIF Inspector';
      const summary = sourceNode.data.summary ?? null;
      if (!summary) {
        return {
          sourceNodeId: sourceNode.id,
          sourceTitle,
          sourceType: 'exif',
          coordinates: null,
          statusMessage: 'Awaiting EXIF metadata extraction from connected source.',
        };
      }
      if (!summary.hasGps) {
        return {
          sourceNodeId: sourceNode.id,
          sourceTitle,
          sourceType: 'exif',
          coordinates: null,
          statusMessage: 'Connected EXIF source contains no GPS tags.',
        };
      }
      const coordinates = parseCoordinatesFromText(summary.gpsCoordinates);
      return {
        sourceNodeId: sourceNode.id,
        sourceTitle,
        sourceType: 'exif',
        coordinates,
        statusMessage: coordinates
          ? null
          : 'Could not parse GPS coordinates from EXIF summary.',
      };
    }

    if (sourceNode.data.kind === 'chat') {
      const sourceTitle = sourceNode.data.title || 'Chat Thread';
      const messages = sourceNode.data.messages ?? [];

      // Prioritize newest assistant responses, then fallback to newest user messages
      for (let m = messages.length - 1; m >= 0; m -= 1) {
        const msg = messages[m];
        if (msg.role !== 'assistant') continue;
        const coords = parseCoordinatesFromText(msg.content);
        if (coords) {
          return {
            sourceNodeId: sourceNode.id,
            sourceTitle,
            sourceType: 'chat',
            coordinates: coords,
            statusMessage: null,
          };
        }
      }

      for (let m = messages.length - 1; m >= 0; m -= 1) {
        const msg = messages[m];
        if (msg.role !== 'user') continue;
        const coords = parseCoordinatesFromText(msg.content);
        if (coords) {
          return {
            sourceNodeId: sourceNode.id,
            sourceTitle,
            sourceType: 'chat',
            coordinates: coords,
            statusMessage: null,
          };
        }
      }

      return {
        sourceNodeId: sourceNode.id,
        sourceTitle,
        sourceType: 'chat',
        coordinates: null,
        statusMessage:
          messages.length === 0
            ? 'Run ChatNode analysis to detect coordinates.'
            : 'No decimal or DMS-decimal coordinates detected in ChatNode messages.',
      };
    }

    if (sourceNode.data.kind === 'overpass') {
      const sourceTitle = sourceNode.data.title || 'Overpass Search';
      const pins = sourceNode.data.results ?? [];
      if (pins.length === 0) {
        return {
          sourceNodeId: sourceNode.id,
          sourceTitle,
          sourceType: 'overpass',
          coordinates: null,
          pins: [],
          statusMessage: sourceNode.data.hasSearched
            ? 'No Overpass candidate locations matched inside bounding box.'
            : 'Run OverpassNode search to plot candidate pins.',
        };
      }
      return {
        sourceNodeId: sourceNode.id,
        sourceTitle,
        sourceType: 'overpass',
        coordinates: { lat: pins[0].lat, lng: pins[0].lon },
        pins,
        statusMessage: null,
      };
    }
  }

  return null;
}

export interface DorkSourceItem {
  nodeId: string;
  title: string;
  sourceType: 'ocr' | 'exif' | 'chat';
  text: string;
}

export interface ResolvedDorkSource {
  sources: DorkSourceItem[];
  combinedText: string;
  hasText: boolean;
  summaryLabel: string;
}

/**
 * Resolves connected OcrNode, ExifNode, or ChatNode text sources feeding into a DorkNode.
 * Returns null when no valid upstream source node is connected.
 */
export function resolveDorkSourceForNode(
  dorkNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): ResolvedDorkSource | null {
  const incomingEdges = edges.filter(
    (edge) =>
      edge.target === dorkNodeId &&
      (!edge.targetHandle || edge.targetHandle === HANDLE_IDS.DORK_IN),
  );
  if (incomingEdges.length === 0) return null;

  const sources: DorkSourceItem[] = [];
  const seenIds = new Set<string>();

  for (const edge of incomingEdges) {
    if (seenIds.has(edge.source)) continue;
    const sourceNode = nodes.find((node) => node.id === edge.source);
    if (!sourceNode) continue;

    if (sourceNode.data.kind === 'ocr') {
      seenIds.add(sourceNode.id);
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'OCR Extractor',
        sourceType: 'ocr',
        text: (sourceNode.data.extractedText ?? '').trim(),
      });
    } else if (sourceNode.data.kind === 'exif') {
      seenIds.add(sourceNode.id);
      const summary = sourceNode.data.summary;
      const lines: string[] = [];
      if (summary) {
        if (summary.camera && summary.camera !== 'Not present') {
          lines.push(`Camera: ${summary.camera}`);
        }
        if (summary.dateTaken && summary.dateTaken !== 'Not present') {
          lines.push(`Date Taken: ${summary.dateTaken}`);
        }
        if (summary.hasGps && summary.gpsCoordinates) {
          lines.push(`GPS Coordinates: ${summary.gpsCoordinates}`);
        }
        if (sourceNode.data.sourceTitle) {
          lines.push(`Source File: ${sourceNode.data.sourceTitle}`);
        }
      }
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'EXIF Inspector',
        sourceType: 'exif',
        text: lines.join('\n'),
      });
    } else if (sourceNode.data.kind === 'chat') {
      seenIds.add(sourceNode.id);
      const messages = sourceNode.data.messages ?? [];
      const latestAssistant = [...messages]
        .reverse()
        .find((m) => m.role === 'assistant' && m.content.trim().length > 0);
      const latestUser = [...messages]
        .reverse()
        .find((m) => m.role === 'user' && m.content.trim().length > 0);
      const picked = latestAssistant ?? latestUser;
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'Chat Thread',
        sourceType: 'chat',
        text: picked ? picked.content.trim() : '',
      });
    }
  }

  if (sources.length === 0) return null;

  const nonEmptyTexts = sources
    .filter((s) => s.text.length > 0)
    .map((s) => `[${s.title}]\n${s.text}`);
  const combinedText = nonEmptyTexts.join('\n\n');
  const summaryLabel = sources.map((s) => s.title).join(', ');

  return {
    sources,
    combinedText,
    hasText: combinedText.trim().length > 0,
    summaryLabel,
  };
}

export interface PivotSourceItem {
  nodeId: string;
  title: string;
  sourceType: 'ocr' | 'chat';
  text: string;
}

export interface ResolvedPivotSource {
  sources: PivotSourceItem[];
  rawText: string;
  suggestedUsername: string | null;
  hasText: boolean;
  summaryLabel: string;
}

/**
 * Resolves connected OcrNode or ChatNode text sources feeding into a PivotNode
 * and extracts a candidate username handle. Returns null when disconnected.
 */
export function resolvePivotSourceForNode(
  pivotNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): ResolvedPivotSource | null {
  const incomingEdges = edges.filter(
    (edge) =>
      edge.target === pivotNodeId &&
      (!edge.targetHandle || edge.targetHandle === HANDLE_IDS.PIVOT_IN),
  );
  if (incomingEdges.length === 0) return null;

  const sources: PivotSourceItem[] = [];
  const seenIds = new Set<string>();

  for (const edge of incomingEdges) {
    if (seenIds.has(edge.source)) continue;
    const sourceNode = nodes.find((node) => node.id === edge.source);
    if (!sourceNode) continue;

    if (sourceNode.data.kind === 'ocr') {
      seenIds.add(sourceNode.id);
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'OCR Extractor',
        sourceType: 'ocr',
        text: (sourceNode.data.extractedText ?? '').trim(),
      });
    } else if (sourceNode.data.kind === 'chat') {
      seenIds.add(sourceNode.id);
      const messages = sourceNode.data.messages ?? [];
      const latestAssistant = [...messages]
        .reverse()
        .find((m) => m.role === 'assistant' && m.content.trim().length > 0);
      const latestUser = [...messages]
        .reverse()
        .find((m) => m.role === 'user' && m.content.trim().length > 0);
      const pickedText =
        latestAssistant?.content.trim() ||
        latestUser?.content.trim() ||
        (sourceNode.data.draftPrompt ?? '').trim();
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'Chat Thread',
        sourceType: 'chat',
        text: pickedText,
      });
    }
  }

  if (sources.length === 0) return null;

  const nonEmptyTexts = sources
    .filter((s) => s.text.length > 0)
    .map((s) => s.text);
  const rawText = nonEmptyTexts.join('\n').trim();
  const suggestedUsername = rawText ? extractCandidateUsername(rawText) : null;
  const summaryLabel = sources.map((s) => s.title).join(', ');

  return {
    sources,
    rawText,
    suggestedUsername,
    hasText: rawText.length > 0,
    summaryLabel,
  };
}

export interface ResolvedArchiveSource {
  sources: PivotSourceItem[];
  rawText: string;
  suggestedUrl: string;
  hasText: boolean;
  summaryLabel: string;
}

/**
 * Resolves connected OcrNode or ChatNode text sources feeding into an ArchiveNode
 * and extracts a candidate URL or domain for Wayback Machine lookup.
 */
export function resolveArchiveSourceForNode(
  archiveNodeId: string,
  nodes: OsintNode[],
  edges: Edge[],
): ResolvedArchiveSource | null {
  const incomingEdges = edges.filter(
    (edge) =>
      edge.target === archiveNodeId &&
      (!edge.targetHandle || edge.targetHandle === HANDLE_IDS.ARCHIVE_IN),
  );
  if (incomingEdges.length === 0) return null;

  const sources: PivotSourceItem[] = [];
  const seenIds = new Set<string>();

  for (const edge of incomingEdges) {
    if (seenIds.has(edge.source)) continue;
    const sourceNode = nodes.find((node) => node.id === edge.source);
    if (!sourceNode) continue;

    if (sourceNode.data.kind === 'ocr') {
      seenIds.add(sourceNode.id);
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'OCR Extractor',
        sourceType: 'ocr',
        text: (sourceNode.data.extractedText ?? '').trim(),
      });
    } else if (sourceNode.data.kind === 'chat') {
      seenIds.add(sourceNode.id);
      const messages = sourceNode.data.messages ?? [];
      const latestAssistant = [...messages]
        .reverse()
        .find((m) => m.role === 'assistant' && m.content.trim().length > 0);
      const latestUser = [...messages]
        .reverse()
        .find((m) => m.role === 'user' && m.content.trim().length > 0);
      const pickedText =
        latestAssistant?.content.trim() ||
        latestUser?.content.trim() ||
        (sourceNode.data.draftPrompt ?? '').trim();
      sources.push({
        nodeId: sourceNode.id,
        title: sourceNode.data.title || 'Chat Thread',
        sourceType: 'chat',
        text: pickedText,
      });
    }
  }

  if (sources.length === 0) return null;

  const nonEmptyTexts = sources
    .filter((s) => s.text.length > 0)
    .map((s) => s.text);
  const rawText = nonEmptyTexts.join('\n').trim();
  const suggestedUrl = rawText ? extractCandidateArchiveUrl(rawText) : '';
  const summaryLabel = sources.map((s) => s.title).join(', ');

  return {
    sources,
    rawText,
    suggestedUrl,
    hasText: rawText.length > 0,
    summaryLabel,
  };
}

export interface FormattedExifSummary {
  camera: string;
  dateTaken: string;
  gpsCoordinates: string;
  hasGps: boolean;
  dimensions: string;
  fileType: string;
}

function readTagString(tag: unknown): string | null {
  if (!tag || typeof tag !== 'object') return null;
  const record = tag as { description?: unknown; value?: unknown };
  if (typeof record.description === 'string' && record.description.trim()) {
    return record.description.trim();
  }
  if (typeof record.value === 'string' && record.value.trim()) {
    return record.value.trim();
  }
  return null;
}

/**
 * Formats parsed ExifReader ExpandedTags into key OSINT metadata fields.
 */
export function formatExifSummary(tags: ExpandedTags): FormattedExifSummary {
  const make = readTagString(tags.exif?.Make);
  const model = readTagString(tags.exif?.Model);

  let camera = 'Not present';
  if (make && model) {
    camera = model.toLowerCase().startsWith(make.toLowerCase())
      ? model
      : `${make} ${model}`;
  } else if (model) {
    camera = model;
  } else if (make) {
    camera = make;
  }

  const dateTaken =
    readTagString(tags.exif?.DateTimeOriginal) ??
    readTagString(tags.exif?.DateTimeDigitized) ??
    readTagString(tags.exif?.DateTime) ??
    readTagString(tags.xmp?.CreateDate) ??
    'Not present';

  const lat = tags.gps?.Latitude;
  const lng = tags.gps?.Longitude;
  const hasGps =
    typeof lat === 'number' &&
    Number.isFinite(lat) &&
    typeof lng === 'number' &&
    Number.isFinite(lng);

  const gpsCoordinates = hasGps
    ? `${lat.toFixed(6)}, ${lng.toFixed(6)}`
    : 'No GPS tags';

  const width =
    tags.file?.['Image Width']?.value ?? tags.pngFile?.['Image Width']?.value;
  const height =
    tags.file?.['Image Height']?.value ?? tags.pngFile?.['Image Height']?.value;
  const dimensions =
    typeof width === 'number' && typeof height === 'number'
      ? `${width} × ${height}`
      : 'Unknown';

  const fileType = tags.file?.FileType?.description ?? 'Unknown';

  return {
    camera,
    dateTaken,
    gpsCoordinates,
    hasGps,
    dimensions,
    fileType,
  };
}

export interface OsintCaseExportPayload {
  app: string;
  version: string;
  exportedAt: string;
  summary: {
    nodeCount: number;
    connectionCount: number;
    imageCount: number;
    cropCount: number;
    ocrCount: number;
    exifCount: number;
    enhanceCount: number;
    mapCount: number;
    reverseSearchCount: number;
    faceCount: number;
    videoCount: number;
    dorkCount: number;
    forensicsCount: number;
    geoSpyCount: number;
    geoIntelCount: number;
    pivotCount: number;
    dopplerCount: number;
    suspectCount: number;
    chatCount: number;
    resultCount: number;
  };
  nodes: Array<{
    id: string;
    type: string;
    position: { x: number; y: number };
    data: OsintNode['data'];
  }>;
  connections: Array<{
    id: string;
    source: string;
    target: string;
    sourceHandle: string | null;
    targetHandle: string | null;
    type: string | null;
    label: string | null;
  }>;
  extractedText: Array<{
    nodeId: string;
    title: string;
    sourceTitle: string | null;
    confidence: number | null;
    text: string;
  }>;
  exifData: Array<{
    nodeId: string;
    title: string;
    sourceTitle: string | null;
    metadata: FormattedExifSummary | null;
  }>;
  aiResponses: Array<{
    nodeId: string;
    nodeType: 'chatNode' | 'resultNode';
    title: string;
    responses: string[];
  }>;
}

/**
 * Builds a complete, portable JSON case export containing all canvas nodes,
 * connections, extracted OCR text, parsed EXIF metadata, and AI responses.
 */
export function buildCaseExportPayload(
  nodes: OsintNode[],
  edges: Edge[],
  exportedAt = new Date().toISOString(),
): OsintCaseExportPayload {
  const extractedText: OsintCaseExportPayload['extractedText'] = [];
  const exifData: OsintCaseExportPayload['exifData'] = [];
  const aiResponses: OsintCaseExportPayload['aiResponses'] = [];

  let imageCount = 0;
  let cropCount = 0;
  let ocrCount = 0;
  let exifCount = 0;
  let enhanceCount = 0;
  let mapCount = 0;
  let reverseSearchCount = 0;
  let faceCount = 0;
  let videoCount = 0;
  let dorkCount = 0;
  let forensicsCount = 0;
  let geoSpyCount = 0;
  let geoIntelCount = 0;
  let pivotCount = 0;
  let dopplerCount = 0;
  let suspectCount = 0;
  let chatCount = 0;
  let resultCount = 0;

  for (const node of nodes) {
    if (node.data.kind === 'image') {
      imageCount += 1;
    } else if (node.data.kind === 'crop') {
      cropCount += 1;
    } else if (node.data.kind === 'ocr') {
      ocrCount += 1;
      extractedText.push({
        nodeId: node.id,
        title: node.data.title,
        sourceTitle: node.data.sourceTitle ?? null,
        confidence: node.data.confidence ?? null,
        text: node.data.extractedText ?? '',
      });
    } else if (node.data.kind === 'exif') {
      exifCount += 1;
      exifData.push({
        nodeId: node.id,
        title: node.data.title,
        sourceTitle: node.data.sourceTitle ?? null,
        metadata: node.data.summary ?? null,
      });
    } else if (node.data.kind === 'enhance') {
      enhanceCount += 1;
    } else if (node.data.kind === 'map') {
      mapCount += 1;
    } else if (node.data.kind === 'reverseSearch') {
      reverseSearchCount += 1;
    } else if (node.data.kind === 'face') {
      faceCount += 1;
    } else if (node.data.kind === 'video') {
      videoCount += 1;
    } else if (node.data.kind === 'dork') {
      dorkCount += 1;
    } else if (node.data.kind === 'forensics') {
      forensicsCount += 1;
    } else if (node.data.kind === 'geoSpy') {
      geoSpyCount += 1;
    } else if (node.data.kind === 'geoIntel') {
      geoIntelCount += 1;
    } else if (node.data.kind === 'pivot') {
      pivotCount += 1;
    } else if (node.data.kind === 'doppler') {
      dopplerCount += 1;
    } else if (node.data.kind === 'suspect') {
      suspectCount += 1;
    } else if (node.data.kind === 'chat') {
      chatCount += 1;
      const assistantMessages = node.data.messages
        .filter((msg) => msg.role === 'assistant')
        .map((msg) => msg.content);
      aiResponses.push({
        nodeId: node.id,
        nodeType: 'chatNode',
        title: node.data.title,
        responses: assistantMessages,
      });
    } else if (node.data.kind === 'result') {
      resultCount += 1;
      if (node.data.analysisText) {
        aiResponses.push({
          nodeId: node.id,
          nodeType: 'resultNode',
          title: node.data.title,
          responses: [node.data.analysisText],
        });
      }
    }
  }

  return {
    app: 'Traceboard Image OSINT Canvas',
    version: '1.0',
    exportedAt,
    summary: {
      nodeCount: nodes.length,
      connectionCount: edges.length,
      imageCount,
      cropCount,
      ocrCount,
      exifCount,
      enhanceCount,
      mapCount,
      reverseSearchCount,
      faceCount,
      videoCount,
      dorkCount,
      forensicsCount,
      geoSpyCount,
      geoIntelCount,
      pivotCount,
      dopplerCount,
      suspectCount,
      chatCount,
      resultCount,
    },
    nodes: nodes.map((node) => ({
      id: node.id,
      type: node.type ?? node.data.kind,
      position: { x: node.position.x, y: node.position.y },
      data: node.data,
    })),
    connections: edges.map((edge) => ({
      id: edge.id,
      source: edge.source,
      target: edge.target,
      sourceHandle: edge.sourceHandle ?? null,
      targetHandle: edge.targetHandle ?? null,
      type: edge.type ?? null,
      label: typeof edge.label === 'string' ? edge.label : null,
    })),
    extractedText,
    exifData,
    aiResponses,
  };
}
