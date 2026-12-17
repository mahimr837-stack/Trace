import type { Edge, Node } from 'reactflow';
import type { FormattedExifSummary } from '../utils/osintGraph';
import type { DorkTargetType } from '../utils/dorkGenerator';
import type { GeoSpyPrediction } from '../utils/geoSpy';
import type { GeoIntelClue } from '../utils/geoIntel';
import type { PivotPlatformResult, PivotSource } from '../utils/usernamePivot';
import type { ShodanHostResult } from '../utils/shodanOsint';
import type {
  ArchiveReconResult,
  ArchiveSnapshot,
} from '../utils/archiveOsint';
import type {
  ExtractedImageMetadata,
} from '../utils/imageMeta';
import type { FaceBoundingBox } from '../utils/faceDetectionHelpers';
import type { ReverseImageSearchResult } from '../utils/reverseSearch';
import type {
  IdentityAvatarFetchFailure,
  IdentityQueryType,
  IdentityScanSummary,
  IdentitySearchResultItem,
} from '../utils/identitySearch';
import type { IdentityCorrelationResult } from '../utils/identityCorrelation';
import type { DomainDnsRecords } from '../utils/domainRecon';
import type { BreachQueryType, BreachRecord } from '../utils/breachIntel';
import type { CryptoNetwork, CryptoReconResult } from '../utils/cryptoRecon';
import type { WebReconResult } from '../utils/webRecon';
import type { IpIntelResult } from '../utils/ipIntel';
import type { PhoneIntelResult } from '../utils/phoneIntel';
import type {
  CodeReconResultItem,
  CodeReconType,
} from '../utils/codeRecon';
import type { GeoLocateResult } from '../utils/geoLocate';
import type {
  ExtractedEntities,
  TextEntitySelectionMap,
} from '../utils/textExtract';
import type { CompiledDossierJson } from '../utils/reportDossier';
import type { RedditIntelResult } from '../utils/redditIntel';
import type { BlueskyIntelResult } from '../utils/blueskyIntel';
import type {
  EmailIntelMode,
  EmailIntelResult,
} from '../utils/emailIntel';
import type { WebSearchResult } from '../utils/webSearch';
import type { WhoisLookupResult } from '../utils/whoisIntel';
import type {
  ThreatIndicatorType,
  ThreatIntelResult,
} from '../utils/threatIntel';
import type { DocMetaResult } from '../utils/docMeta';
import type { UrlTraceResult } from '../utils/urlTrace';
import type { PasteSearchResult } from '../utils/pasteIntel';
import type { FaviconHashResult } from '../utils/faviconHash';
import type { TakeoverCheckResult } from '../utils/takeoverCheck';
import type { CveRecord } from '../utils/cveSearch';
import type { S3BucketFinding } from '../utils/s3Scan';
import type { TwitterIntelResult } from '../utils/twitterIntel';
import type {
  UrlhausIntelResult,
  UrlhausQueryType,
} from '../utils/urlhausIntel';
import type {
  VtReputationResult,
  VtTargetType,
} from '../utils/vtReputation';
import type { BikroyListing } from '../utils/bikroyIntel';
import type { BdjobsListing } from '../utils/bdjobsIntel';
import type { TelegramGlobalResultItem } from '../utils/telegramGlobalIntel';
import type { OverpassCandidatePin } from '../utils/overpassGeo';

export type IntelObservation = 'RETRIEVED' | 'FAILED';
export type IntelConfidence = 'HIGH' | 'MEDIUM' | 'LOW';

export interface IntelMetadata {
  collectionTime: string;
  sourceTime?: string;
  observation: IntelObservation;
  confidence: IntelConfidence;
  source: string;
}

export interface OsintProject {
  id: string;
  name: string;
  createdAt: string;
  updatedAt?: string;
  nodes: OsintNode[];
  edges: Edge[];
  nodeCounter?: number;
  nodeCount?: number;
  edgeCount?: number;
  isSummaryOnly?: boolean;
}

export interface ImageNodeData {
  kind: 'image';
  title: string;
  imageUrl: string | null;
  sourceLabel?: string;
  dimensions?: string;
  metadata?: ExtractedImageMetadata | null;
  metaSignature?: string | null;
  reverseSearchResults?: ReverseImageSearchResult[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
}

export interface CropNodeData {
  kind: 'crop';
  title: string;
  imageUrl: string | null;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  contextSnapshot?: string[];
}

export interface ChatNodeData {
  kind: 'chat';
  title: string;
  messages: ChatMessage[];
  draftPrompt?: string;
}

export interface ResultNodeData {
  kind: 'result';
  title: string;
  analysisText: string;
  enhancedImageUrl: string | null;
  enhancedCaption: string;
  sourceSummary: string;
  updatedAt: string;
  isError?: boolean;
}

export interface OcrNodeData {
  kind: 'ocr';
  title: string;
  extractedText?: string;
  confidence?: number | null;
  sourceTitle?: string | null;
  processedSignature?: string | null;
}

export interface ExifNodeData {
  kind: 'exif';
  title: string;
  summary?: FormattedExifSummary | null;
  sourceTitle?: string | null;
  processedSignature?: string | null;
}

export type EnhanceScale = 2 | 4;

export interface EnhanceNodeData {
  kind: 'enhance';
  title: string;
  scale: EnhanceScale;
  enhancedImageUrl?: string | null;
  sourceDimensions?: string | null;
  outputDimensions?: string | null;
  sourceTitle?: string | null;
  processedSignature?: string | null;
}

export interface MapNodeData {
  kind: 'map';
  title: string;
}

export interface ReverseSearchNodeData {
  kind: 'reverseSearch';
  title: string;
}

export interface FaceNodeData {
  kind: 'face';
  title: string;
  faceCount?: number | null;
  avgConfidence?: number | null;
  detections?: FaceBoundingBox[];
  uploadedImageUrl?: string | null;
  uploadedFileName?: string | null;
  sourceTitle?: string | null;
  metadata?: IntelMetadata;
}

export interface VideoExtractedFrame {
  id: string;
  timestamp: number;
  label: string;
  dataUrl: string;
  width: number;
  height: number;
}

export interface VideoNodeData {
  kind: 'video';
  title: string;
  fileName?: string | null;
  duration?: number | null;
  intervalSeconds: number;
  selectedTimestamp: number;
  frames: VideoExtractedFrame[];
}

export interface DorkNodeData {
  kind: 'dork';
  title: string;
  targetType: DorkTargetType;
  dorks: string[];
  lastSourceSummary?: string | null;
}

export type ForensicsViewMode = 'ela' | 'original';

export interface ForensicsNodeData {
  kind: 'forensics';
  title: string;
  viewMode: ForensicsViewMode;
  elaImageUrl?: string | null;
  dimensions?: string | null;
  maxChannelDiff?: number | null;
  meanChannelDiff?: number | null;
  sourceTitle?: string | null;
  processedSignature?: string | null;
}

export interface GeoSpyNodeData {
  kind: 'geoSpy';
  title: string;
  prediction?: GeoSpyPrediction | null;
  sourceTitle?: string | null;
  processedSignature?: string | null;
}

export interface GeoIntelNodeData {
  kind: 'geoIntel';
  title: string;
  clues: GeoIntelClue[];
  features?: string[];
  countryHint?: string | null;
  rawGeoJson?: string | null;
  sourceTitle?: string | null;
  metadata?: IntelMetadata;
}

export interface PivotNodeData {
  kind: 'pivot';
  title: string;
  usernameInput: string;
  lastCheckedUsername?: string | null;
  lastSourceSummary?: string | null;
  source?: PivotSource | null;
  results: PivotPlatformResult[];
}

export interface DopplerNodeData {
  kind: 'doppler';
  title: string;
  fileName?: string | null;
  durationSec?: number | null;
  sampleRate?: number | null;
  utcStartTime: string;
  peakPointCount?: number;
}

export interface SuspectNodeData {
  kind: 'suspect';
  title: string;
  descriptionPrompt: string;
  suspectImageUrl: string | null;
  lastCompiledPrompt?: string | null;
  lastSourceSummary?: string | null;
  lastProviderLabel?: string | null;
  metadata?: IntelMetadata;
}

export interface ShodanNodeData {
  kind: 'shodan';
  title: string;
  queryInput: string;
  lastQuery?: string | null;
  mode?: 'host' | 'search' | null;
  total?: number | null;
  results: ShodanHostResult[];
  metadata?: IntelMetadata;
}

export interface ArchiveNodeData {
  kind: 'archive';
  title: string;
  urlInput: string;
  lastCheckedUrl?: string | null;
  lastSourceSummary?: string | null;
  snapshots: ArchiveSnapshot[];
  hasQueried?: boolean;
  reconResult?: ArchiveReconResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface IdentityNodeData {
  kind: 'identity';
  title: string;
  query: string;
  queryType: IdentityQueryType;
  lastCheckedQuery?: string | null;
  summary?: IdentityScanSummary | null;
  durationMs?: number | null;
  correlation?: IdentityCorrelationResult | null;
  avatarFetchFailures?: IdentityAvatarFetchFailure[];
  results: IdentitySearchResultItem[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface DomainNodeData {
  kind: 'domain';
  title: string;
  domainInput: string;
  lastCheckedDomain?: string | null;
  dns: DomainDnsRecords | null;
  subdomains: string[];
  warnings?: string[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface BreachNodeData {
  kind: 'breach';
  title: string;
  query: string;
  queryType: BreachQueryType;
  lastCheckedQuery?: string | null;
  hasChecked?: boolean;
  breaches: BreachRecord[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface CryptoNodeData {
  kind: 'crypto';
  title: string;
  address: string;
  network: CryptoNetwork;
  lastResult: CryptoReconResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface WebNodeData {
  kind: 'web';
  title: string;
  urlInput: string;
  lastResult: WebReconResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface IpIntelNodeData {
  kind: 'ipIntel';
  title: string;
  ipInput: string;
  lastResult: IpIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface PhoneNodeData {
  kind: 'phone';
  title: string;
  phoneInput: string;
  defaultCountry: string;
  lastResult: PhoneIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface CodeNodeData {
  kind: 'code';
  title: string;
  query: string;
  searchType: CodeReconType;
  lastCheckedQuery?: string | null;
  lastSearchType?: CodeReconType | null;
  hasSearched?: boolean;
  results: CodeReconResultItem[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface GeoNodeData {
  kind: 'geo';
  title: string;
  latInput: string;
  lonInput: string;
  lastResult: GeoLocateResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface TextNodeData {
  kind: 'text';
  title: string;
  rawText: string;
  hasExtracted?: boolean;
  extracted: ExtractedEntities | null;
  selectedByCategory?: TextEntitySelectionMap;
}

export interface ReportNodeData {
  kind: 'report';
  title: string;
  compiledDossier: CompiledDossierJson | null;
  markdownReport: string;
  aiModelUsed?: string | null;
  generatedAt?: string | null;
}

export interface SocialNodeData {
  kind: 'social';
  title: string;
  usernameInput: string;
  lastResult: RedditIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface BlueskyNodeData {
  kind: 'bluesky';
  title: string;
  handleInput: string;
  lastResult: BlueskyIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface EmailNodeData {
  kind: 'email';
  title: string;
  mode: EmailIntelMode;
  emailInput: string;
  headersInput: string;
  lastResult: EmailIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface SearchNodeData {
  kind: 'search';
  title: string;
  query: string;
  lastCheckedQuery?: string | null;
  hasSearched?: boolean;
  results: WebSearchResult[];
  metadata?: IntelMetadata;
}

export interface WhoisNodeData {
  kind: 'whois';
  title: string;
  domainInput: string;
  lastResult: WhoisLookupResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface ThreatIntelNodeData {
  kind: 'threatIntel';
  title: string;
  indicatorInput: string;
  indicatorType: ThreatIndicatorType;
  lastResult: ThreatIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface DocMetaNodeData {
  kind: 'docMeta';
  title: string;
  urlInput: string;
  lastResult: DocMetaResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface UrlTraceNodeData {
  kind: 'urlTrace';
  title: string;
  urlInput: string;
  lastResult: UrlTraceResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface PasteNodeData {
  kind: 'paste';
  title: string;
  queryInput: string;
  lastResult: PasteSearchResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface FaviconNodeData {
  kind: 'favicon';
  title: string;
  domainInput: string;
  lastResult: FaviconHashResult | null;
  metadata?: IntelMetadata;
}

export interface TakeoverNodeData {
  kind: 'takeover';
  title: string;
  subdomainInput: string;
  lastResult: TakeoverCheckResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface CveNodeData {
  kind: 'cve';
  title: string;
  queryInput: string;
  lastCheckedQuery?: string | null;
  hasSearched?: boolean;
  results: CveRecord[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface S3NodeData {
  kind: 's3';
  title: string;
  targetInput: string;
  sanitizedTarget?: string | null;
  hasScanned?: boolean;
  results: S3BucketFinding[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface TwitterNodeData {
  kind: 'twitter';
  title: string;
  usernameInput: string;
  lastResult: TwitterIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface UrlhausNodeData {
  kind: 'urlhaus';
  title: string;
  queryInput: string;
  queryType: UrlhausQueryType;
  lastResult: UrlhausIntelResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface VtRepNodeData {
  kind: 'vtRep';
  title: string;
  targetInput: string;
  targetType: VtTargetType;
  lastResult: VtReputationResult | null;
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface MapperNodeData {
  kind: 'mapper';
  title: string;
  mermaidCode: string;
  nodeCount?: number;
  generatedAt?: string | null;
}

export type CaseClassification =
  | 'UNCLASSIFIED'
  | 'CONFIDENTIAL'
  | 'SECRET'
  | 'TOP SECRET';

export interface CaseMetaNodeData {
  kind: 'caseMeta';
  title: string;
  caseId: string;
  analystName: string;
  targetDescription: string;
  classification: CaseClassification;
}

export interface BikroyNodeData {
  kind: 'bikroy';
  title: string;
  queryInput: string;
  lastCheckedQuery?: string | null;
  hasSearched?: boolean;
  results: BikroyListing[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface BdjobsNodeData {
  kind: 'bdjobs';
  title: string;
  queryInput: string;
  lastCheckedQuery?: string | null;
  hasSearched?: boolean;
  results: BdjobsListing[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface TelegramGlobalNodeData {
  kind: 'telegramGlobal';
  title: string;
  queryInput: string;
  lastCheckedQuery?: string | null;
  hasSearched?: boolean;
  results: TelegramGlobalResultItem[];
  aiAnalysis?: string | null;
  aiModelUsed?: string | null;
  metadata?: IntelMetadata;
}

export interface OverpassNodeData {
  kind: 'overpass';
  title: string;
  featuresInput: string;
  bboxInput: string;
  countryHint?: string | null;
  hasSearched?: boolean;
  results: OverpassCandidatePin[];
  metadata?: IntelMetadata;
}

export type OsintNodeData =
  | ImageNodeData
  | CropNodeData
  | ChatNodeData
  | ResultNodeData
  | OcrNodeData
  | ExifNodeData
  | EnhanceNodeData
  | MapNodeData
  | ReverseSearchNodeData
  | FaceNodeData
  | VideoNodeData
  | DorkNodeData
  | ForensicsNodeData
  | GeoSpyNodeData
  | GeoIntelNodeData
  | PivotNodeData
  | DopplerNodeData
  | SuspectNodeData
  | ShodanNodeData
  | ArchiveNodeData
  | IdentityNodeData
  | DomainNodeData
  | BreachNodeData
  | CryptoNodeData
  | WebNodeData
  | IpIntelNodeData
  | PhoneNodeData
  | CodeNodeData
  | GeoNodeData
  | TextNodeData
  | ReportNodeData
  | SocialNodeData
  | BlueskyNodeData
  | EmailNodeData
  | SearchNodeData
  | WhoisNodeData
  | ThreatIntelNodeData
  | DocMetaNodeData
  | UrlTraceNodeData
  | PasteNodeData
  | FaviconNodeData
  | TakeoverNodeData
  | CveNodeData
  | S3NodeData
  | TwitterNodeData
  | UrlhausNodeData
  | VtRepNodeData
  | MapperNodeData
  | CaseMetaNodeData
  | BikroyNodeData
  | BdjobsNodeData
  | TelegramGlobalNodeData
  | OverpassNodeData;
export type OsintNode = Node<OsintNodeData>;

export type DeployableOsintNodeType =
  | 'imageNode'
  | 'cropNode'
  | 'chatNode'
  | 'resultNode'
  | 'ocrNode'
  | 'exifNode'
  | 'enhanceNode'
  | 'mapNode'
  | 'reverseSearchNode'
  | 'faceNode'
  | 'videoNode'
  | 'dorkNode'
  | 'forensicsNode'
  | 'geoSpyNode'
  | 'geoIntelNode'
  | 'pivotNode'
  | 'dopplerNode'
  | 'suspectNode'
  | 'shodanNode'
  | 'archiveNode'
  | 'identityNode'
  | 'domainNode'
  | 'breachNode'
  | 'cryptoNode'
  | 'webNode'
  | 'ipIntelNode'
  | 'phoneNode'
  | 'codeNode'
  | 'geoNode'
  | 'textNode'
  | 'reportNode'
  | 'socialNode'
  | 'blueskyNode'
  | 'emailNode'
  | 'searchNode'
  | 'whoisNode'
  | 'threatIntelNode'
  | 'docMetaNode'
  | 'urlTraceNode'
  | 'pasteNode'
  | 'faviconNode'
  | 'takeoverNode'
  | 'cveNode'
  | 's3Node'
  | 'twitterNode'
  | 'urlhausNode'
  | 'vtRepNode'
  | 'mapperNode'
  | 'caseMetaNode'
  | 'bikroyNode'
  | 'bdjobsNode'
  | 'telegramGlobalNode'
  | 'overpassNode';

export interface ChatContextEntry {
  globalImageIds: string[];
  specificImageIds: string[];
  allConnectedImageIds: string[];
  globalOcrIds: string[];
  specificOcrIds: string[];
  connectedOcrIds: string[];
  globalExifIds: string[];
  specificExifIds: string[];
  connectedExifIds: string[];
  globalEnhanceIds: string[];
  specificEnhanceIds: string[];
  connectedEnhanceIds: string[];
  hasActiveContext: boolean;
}

export type ChatContextMap = Record<string, ChatContextEntry>;
