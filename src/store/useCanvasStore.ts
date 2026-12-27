import { create } from 'zustand';
import {
  getProviderMeta,
  isVisionCapableModel,
  LLM_PROVIDERS,
  NON_VISION_MODEL_WARNING,
  runMultiProviderAnalysis,
  type LlmProviderId,
} from '../utils/llmProviders';
import {
  addEdge,
  applyEdgeChanges,
  applyNodeChanges,
  type Connection,
  type Edge,
  type EdgeChange,
  type NodeChange,
  type Viewport,
} from 'reactflow';
import type {
  ChatContextMap,
  ChatMessage,
  ChatNodeData,
  CropNodeData,
  DeployableOsintNodeType,
  EnhanceNodeData,
  EnhanceScale,
  ExifNodeData,
  FaceNodeData,
  ImageNodeData,
  OcrNodeData,
  OsintNode,
  ResultNodeData,
  VideoExtractedFrame,
  VideoNodeData,
  DorkNodeData,
  ForensicsNodeData,
  ForensicsViewMode,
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
  OsintProject,
} from '../types/osint';
import {
  buildOsintPromptText,
  computeChatContextMap,
  computeNextResultPosition,
  computeSpawnedCropNodePosition,
  computeSpawnedImageFromVideoPosition,
  type ConnectedExifPromptContext,
  type ConnectedOcrPromptContext,
  createOsintNode,
  getConnectedSourceImageForNode,
  HANDLE_IDS,
  isValidOsintConnection,
  parseBase64DataUrl,
  type ParsedInlineImage,
  resolveArchiveSourceForNode,
  resolveDorkSourceForNode,
} from '../utils/osintGraph';
import { buildVideoFrameTitle } from '../utils/videoFramesHelpers';
import { generateGoogleDorks } from '../utils/dorkGenerator';
import {
  getGlobalApiKey,
  getGlobalShodanApiKey,
  isApiAuthError,
  MISSING_API_KEY_MESSAGE,
  MISSING_SHODAN_KEY_MESSAGE,
  readGlobalSettings,
  saveGlobalSettings,
  saveGlobalShodanApiKey,
} from '../utils/globalSettings';
import {
  buildGeoIntelUserPrompt,
  GEOINTEL_SYSTEM_PROMPT,
  parseGeoIntelStructuredResponse,
} from '../utils/geoIntel';
import { resolvePivotSourceForNode } from '../utils/osintGraph';
import {
  runBackendPivotCheck,
  sanitizeUsernameInput,
} from '../utils/usernamePivot';
import { runShodanSearch } from '../utils/shodanOsint';
import {
  buildArchiveHistoryPrompt,
  runBackendArchiveRecon,
} from '../utils/archiveOsint';
import {
  CANVAS_SAVE_DEBOUNCE_MS,
  createDebouncedTask,
  loadProjectsFromIdb,
  loadProjectsSyncBackup,
  type PersistedProjectsState,
  pickFresherProject,
  saveProjectsSyncBackup,
  saveProjectsToIdb,
  serializeProjectsState,
} from '../utils/canvasPersistence';
import {
  computeDagLayout,
  type DagLayoutDirection,
} from '../utils/dagLayout';
import {
  buildConceptualMockupMetadata,
  buildSuspectCompositePrompt,
  requestTargetImageGeneration,
  resolveSuspectContextForNode,
} from '../utils/suspectComposite';
import {
  deleteProjectOnServer,
  fetchProjectById,
  fetchProjectList,
  saveProjectToServer,
  saveProjectToServerOnUnload,
} from '../utils/projectApi';
import { buildImageOsintAnalysisPrompt } from '../utils/imageMeta';
import { buildReverseSearchSynthesisPrompt } from '../utils/reverseSearch';
import {
  buildIdentityFootprintPrompt,
  isIdentityResultBlocked,
  isIdentityResultFound,
  runBackendIdentitySearch,
  sanitizeIdentityQuery,
} from '../utils/identitySearch';
import {
  buildDomainInfrastructurePrompt,
  runBackendDomainRecon,
  sanitizeDomainInput,
} from '../utils/domainRecon';
import {
  buildBreachExposurePrompt,
  runBackendBreachCheck,
  sanitizeBreachQuery,
  USERNAME_BREACH_UNSUPPORTED_MESSAGE,
} from '../utils/breachIntel';
import {
  buildCryptoWalletAnalysisPrompt,
  runBackendCryptoRecon,
  validateCryptoAddress,
} from '../utils/cryptoRecon';
import {
  buildWebArchitecturePrompt,
  runBackendWebRecon,
  sanitizeWebReconUrl,
} from '../utils/webRecon';
import {
  buildIpContextPrompt,
  runBackendIpIntel,
  validatePublicIp,
} from '../utils/ipIntel';
import {
  buildPhoneContextPrompt,
  runBackendPhoneIntel,
} from '../utils/phoneIntel';
import {
  buildCodeFootprintPrompt,
  runBackendCodeRecon,
  sanitizeCodeReconQuery,
} from '../utils/codeRecon';
import {
  buildGeoTerrainPrompt,
  runBackendGeoIntel,
  validateCoordinates,
} from '../utils/geoLocate';
import {
  getUtf8ByteLength,
  MAX_TEXT_EXTRACT_BYTES,
  resolveEntityForTargetKind,
  runBackendTextExtract,
  type TextEntityCategory,
  type TextPipeTargetKind,
} from '../utils/textExtract';
import {
  buildReportExecutiveSummaryPrompt,
  compileReportDossier,
  renderDossierMarkdown,
  triggerBrowserDownload,
} from '../utils/reportDossier';
import {
  buildProjectExportFilename,
  DEFAULT_CANVAS_VIEWPORT,
  parseAndValidateProjectFile,
  serializeProjectFile,
  type TraceProjectExportPayload,
} from '../utils/projectFile';
import {
  buildRedditBehaviorPrompt,
  runBackendRedditIntel,
  sanitizeRedditUsername,
} from '../utils/redditIntel';
import {
  buildBlueskyBehaviorPrompt,
  runBackendBlueskyIntel,
  sanitizeBlueskyHandle,
} from '../utils/blueskyIntel';
import {
  buildEmailContextPrompt,
  runBackendEmailIntel,
  validateEmailInput,
} from '../utils/emailIntel';
import {
  extractDomainFromSearchUrl,
  runBackendWebSearch,
  sanitizeWebSearchQuery,
} from '../utils/webSearch';
import {
  buildWhoisRiskPrompt,
  runBackendWhoisLookup,
  sanitizeWhoisDomain,
} from '../utils/whoisIntel';
import {
  buildThreatContextPrompt,
  isValidIpv4Indicator,
  runBackendThreatIntel,
  sanitizeThreatIndicator,
  type ThreatIndicatorType,
} from '../utils/threatIntel';
import {
  buildDocOpsecPrompt,
  pickDocumentUrlFromSearchResults,
  runBackendDocMeta,
  sanitizeDocMetaUrl,
} from '../utils/docMeta';
import {
  buildUrlTraceContextPrompt,
  runBackendUrlTrace,
  sanitizeTraceUrl,
} from '../utils/urlTrace';
import {
  buildPasteLeakPrompt,
  runBackendPasteSearch,
  sanitizePasteQuery,
} from '../utils/pasteIntel';
import {
  runBackendFaviconHash,
  sanitizeFaviconDomain,
} from '../utils/faviconHash';
import {
  buildTakeoverImpactPrompt,
  runBackendTakeoverCheck,
  sanitizeSubdomainInput,
} from '../utils/takeoverCheck';
import {
  buildCveRiskPrompt,
  runBackendCveSearch,
  sanitizeCveQuery,
} from '../utils/cveSearch';
import {
  buildS3PosturePrompt,
  runBackendS3Scan,
  sanitizeS3Target,
} from '../utils/s3Scan';
import {
  buildTwitterBehaviorPrompt,
  runBackendTwitterIntel,
  sanitizeTwitterUsername,
} from '../utils/twitterIntel';
import {
  buildUrlhausThreatPrompt,
  runBackendUrlhausIntel,
  sanitizeUrlhausQuery,
  type UrlhausQueryType,
} from '../utils/urlhausIntel';
import {
  buildVtHistoryPrompt,
  isValidVtIpv4,
  runBackendVtReputation,
  sanitizeVtTarget,
  type VtTargetType,
} from '../utils/vtReputation';
import {
  buildBikroySellerPrompt,
  runBackendBikroySearch,
  sanitizeBikroyQuery,
} from '../utils/bikroyIntel';
import {
  buildBdjobsEmploymentPrompt,
  runBackendBdjobsSearch,
  sanitizeBdjobsQuery,
} from '../utils/bdjobsIntel';
import {
  buildTelegramLeakAnalysisPrompt,
  readTelegramCredentialsFromStorage,
  runBackendTelegramGlobalSearch,
  sanitizeTelegramGlobalQuery,
} from '../utils/telegramGlobalIntel';
import {
  DEFAULT_DHAKA_BBOX,
  formatBoundingBoxText,
  parseBoundingBoxInput,
  parseOverpassFeaturesInput,
  resolveCountryPresetBbox,
  runBackendOverpassSearch,
} from '../utils/overpassGeo';

const PORT_AERIAL_URL = '/src/assets/images/osint_port_aerial_1794763184788.jpg';
const STREET_SIGNAGE_URL = '/src/assets/images/osint_street_signage_1794763185376.jpg';
const ENHANCED_CROP_URL = '/src/assets/images/osint_enhanced_crop_1794763184939.jpg';

const INITIAL_NODES: OsintNode[] = [
  {
    id: 'img-1',
    type: 'imageNode',
    position: { x: 40, y: 110 },
    data: {
      kind: 'image',
      title: 'Port Terminal Aerial',
      imageUrl: PORT_AERIAL_URL,
      sourceLabel: 'Overhead Frame',
    },
  },
  {
    id: 'img-2',
    type: 'imageNode',
    position: { x: 40, y: 410 },
    data: {
      kind: 'image',
      title: 'Street Approach Signage',
      imageUrl: STREET_SIGNAGE_URL,
      sourceLabel: 'Ground Frame',
    },
  },
  {
    id: 'img-3',
    type: 'imageNode',
    position: { x: 340, y: 410 },
    data: {
      kind: 'image',
      title: 'Container ISO Detail',
      imageUrl: ENHANCED_CROP_URL,
      sourceLabel: 'Zoomed Target',
    },
  },
  {
    id: 'chat-1',
    type: 'chatNode',
    position: { x: 670, y: 110 },
    data: {
      kind: 'chat',
      title: 'Harbor Sector Inquiry',
      messages: [
        {
          id: 'msg-1',
          role: 'user',
          content: 'Cross-check container markings and shadow azimuth across linked frames.',
          timestamp: '09:14',
          contextSnapshot: [
            'Port Terminal Aerial',
            'Street Approach Signage',
            'Container ISO Detail',
          ],
        },
        {
          id: 'msg-2',
          role: 'assistant',
          content:
            'Ready for live multimodal OSINT inspection. Click Models in the top-left toolbar to choose a provider and model, wire or upload images, and click Analyze to generate a connected ResultNode.',
          timestamp: '09:14',
        },
      ],
    },
  },
  {
    id: 'res-1',
    type: 'resultNode',
    position: { x: 1140, y: 110 },
    data: {
      kind: 'result',
      title: 'Forensic Output',
      analysisText:
        'Prompt: "Cross-check container markings and shadow azimuth across linked frames."\n\n' +
        'Context Scope\n' +
        'Global Context (2): Port Terminal Aerial, Street Approach Signage\n' +
        'Specific Context (1): Container ISO Detail\n\n' +
        'Findings\n' +
        '• Solar azimuth and cast-shadow ratios along the quay cranes indicate midday illumination.\n' +
        '• Specific target crop clarifies ISO container stencil MSCU 493026 0 adjacent to crane leg.',
      enhancedImageUrl: ENHANCED_CROP_URL,
      enhancedCaption: 'Reference target frame from Container ISO Detail',
      sourceSummary: '3 sources · Specific + Global',
      updatedAt: '09:14',
    },
  },
];

const INITIAL_EDGES: Edge[] = [
  {
    id: 'edge-group-img1-img2',
    source: 'img-1',
    target: 'img-2',
    sourceHandle: HANDLE_IDS.IMAGE_GROUP_OUT,
    targetHandle: HANDLE_IDS.IMAGE_GROUP_IN,
    type: 'redBezier',
  },
  {
    id: 'edge-img1-chat1-global',
    source: 'img-1',
    target: 'chat-1',
    sourceHandle: HANDLE_IDS.IMAGE_RIGHT_OUT,
    targetHandle: HANDLE_IDS.CHAT_GLOBAL_IN,
    type: 'redBezier',
  },
  {
    id: 'edge-img3-chat1-specific',
    source: 'img-3',
    target: 'chat-1',
    sourceHandle: HANDLE_IDS.IMAGE_RIGHT_OUT,
    targetHandle: HANDLE_IDS.CHAT_SPECIFIC_IN,
    type: 'redBezier',
  },
  {
    id: 'edge-chat1-res1',
    source: 'chat-1',
    target: 'res-1',
    sourceHandle: HANDLE_IDS.CHAT_RESULT_OUT,
    targetHandle: HANDLE_IDS.RESULT_IN,
    type: 'redBezier',
  },
];

function formatNowTime(): string {
  const now = new Date();
  return now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
}

async function resolveImageToInlinePart(imageUrl: string): Promise<ParsedInlineImage | null> {
  const direct = parseBase64DataUrl(imageUrl);
  if (direct) return direct;

  // Convert local static asset URLs into base64 inlineData via fetch + FileReader
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  let response: Response;
  try {
    response = await fetch(imageUrl, { signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) return null;
  const blob = await response.blob();
  if (blob.type && !blob.type.startsWith('image/')) {
    return null;
  }
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        resolve(reader.result);
      } else {
        reject(new Error('Failed to read image data'));
      }
    };
    reader.onerror = () => reject(new Error('Failed to convert image blob to base64'));
    reader.readAsDataURL(blob);
  });

  return parseBase64DataUrl(dataUrl);
}

const INITIAL_DEFAULT_PROJECT: OsintProject = {
  id: 'proj-harbor-1',
  name: 'Harbor Sector Inquiry',
  createdAt: '2026-11-18T09:14:00.000Z',
  nodes: INITIAL_NODES,
  edges: INITIAL_EDGES,
  nodeCounter: 4,
};

function extractSuspectUrlsFromNodes(
  nodes: OsintNode[],
): Record<string, string | null> {
  const urls: Record<string, string | null> = {};
  for (const node of nodes) {
    if (node.data.kind === 'suspect') {
      urls[node.id] = node.data.suspectImageUrl ?? null;
    }
  }
  return urls;
}

function syncActiveProjectInList(
  projects: OsintProject[],
  currentProjectId: string | null,
  nodes: OsintNode[],
  edges: Edge[],
  nodeCounter: number,
): OsintProject[] {
  if (!currentProjectId) return projects;
  let changed = false;
  const nowIso = new Date().toISOString();
  const updated = projects.map((proj) => {
    if (proj.id !== currentProjectId) return proj;
    if (
      proj.nodes === nodes &&
      proj.edges === edges &&
      proj.nodeCounter === nodeCounter &&
      !proj.isSummaryOnly
    ) {
      return proj;
    }
    changed = true;
    return {
      ...proj,
      updatedAt: nowIso,
      nodes,
      edges,
      nodeCounter,
      nodeCount: nodes.length,
      edgeCount: edges.length,
      isSummaryOnly: false,
    };
  });
  return changed ? updated : projects;
}

const debouncedProjectsSaver = createDebouncedTask(
  async (payload: PersistedProjectsState) => {
    saveProjectsSyncBackup(payload);
    try {
      await saveProjectsToIdb(payload);
    } catch {
      // Ignore storage quota or private-browsing IndexedDB restrictions
    }
  },
  CANVAS_SAVE_DEBOUNCE_MS,
);

const debouncedServerProjectSaver = createDebouncedTask(
  async (project: OsintProject) => {
    try {
      await saveProjectToServer(project);
    } catch {
      // Ignore offline/network errors; IndexedDB still holds a local copy
    }
  },
  CANVAS_SAVE_DEBOUNCE_MS,
);

let suppressAutoSave = false;

function flushCanvasStateImmediately(options?: { isUnloading?: boolean }): void {
  const isUnloading = Boolean(options?.isUnloading);
  const state = useCanvasStore.getState();

  debouncedProjectsSaver.cancel();
  debouncedServerProjectSaver.cancel();

  if (!state.isHydrated || suppressAutoSave) {
    return;
  }

  const currentProj = state.projects.find((p) => p.id === state.currentProjectId);
  const latestProjects =
    currentProj && !currentProj.isSummaryOnly
      ? syncActiveProjectInList(
          state.projects,
          state.currentProjectId,
          state.nodes,
          state.edges,
          state.nodeCounter,
        )
      : state.projects;

  const serialized = serializeProjectsState({
    projects: latestProjects,
    currentProjectId: state.currentProjectId,
  });

  // 1. Synchronous write-ahead backup so rapid navigation/unload never loses nodes
  saveProjectsSyncBackup(serialized);

  // 2. Immediate IndexedDB flush (bypasses debounce timer)
  void saveProjectsToIdb(serialized).catch(() => {});

  // 3. Persist active project to backend /api/projects/save
  const activeProject = serialized.projects.find(
    (p) => p.id === serialized.currentProjectId,
  );
  if (activeProject && !activeProject.isSummaryOnly) {
    if (isUnloading) {
      saveProjectToServerOnUnload(activeProject);
    } else {
      void saveProjectToServer(activeProject).catch(() => {});
    }
  }
}

export function flushPendingCanvasSave(): void {
  flushCanvasStateImmediately({ isUnloading: true });
}

export function flushCanvasOnVisibilityHidden(): void {
  flushCanvasStateImmediately({ isUnloading: false });
}

interface CanvasState {
  projects: OsintProject[];
  currentProjectId: string | null;
  nodes: OsintNode[];
  edges: Edge[];
  viewport: Viewport;
  chatContextMap: ChatContextMap;
  nodeCounter: number;
  provider: LlmProviderId;
  apiKey: string;
  model: string;
  shodanApiKey: string;
  providerConfigs: Record<LlmProviderId, { apiKey: string; model: string }>;
  alertMessage: string | null;
  analyzingChatIds: Record<string, boolean>;
  analyzingImageOsintIds: Record<string, boolean>;
  synthesizingReverseSearchIds: Record<string, boolean>;
  enumeratingIdentityIds: Record<string, boolean>;
  analyzingIdentityFootprintIds: Record<string, boolean>;
  runningDomainReconIds: Record<string, boolean>;
  analyzingDomainInfraIds: Record<string, boolean>;
  checkingBreachIds: Record<string, boolean>;
  analyzingBreachExposureIds: Record<string, boolean>;
  tracingCryptoIds: Record<string, boolean>;
  analyzingCryptoWalletIds: Record<string, boolean>;
  scanningWebIds: Record<string, boolean>;
  analyzingWebArchIds: Record<string, boolean>;
  analyzingIpIds: Record<string, boolean>;
  analyzingIpContextIds: Record<string, boolean>;
  analyzingPhoneIds: Record<string, boolean>;
  analyzingPhoneContextIds: Record<string, boolean>;
  searchingCodeIds: Record<string, boolean>;
  analyzingCodeFootprintIds: Record<string, boolean>;
  geocodingGeoIds: Record<string, boolean>;
  analyzingGeoTerrainIds: Record<string, boolean>;
  extractingTextIds: Record<string, boolean>;
  generatingReportIds: Record<string, boolean>;
  analyzingSocialIds: Record<string, boolean>;
  analyzingSocialBehaviorIds: Record<string, boolean>;
  analyzingBlueskyIds: Record<string, boolean>;
  analyzingBlueskyBehaviorIds: Record<string, boolean>;
  analyzingEmailIds: Record<string, boolean>;
  analyzingEmailContextIds: Record<string, boolean>;
  searchingWebIds: Record<string, boolean>;
  lookingUpWhoisIds: Record<string, boolean>;
  analyzingWhoisRiskIds: Record<string, boolean>;
  checkingThreatIntelIds: Record<string, boolean>;
  analyzingThreatContextIds: Record<string, boolean>;
  extractingDocMetaIds: Record<string, boolean>;
  analyzingDocContextIds: Record<string, boolean>;
  tracingUrlIds: Record<string, boolean>;
  analyzingUrlContextIds: Record<string, boolean>;
  searchingPasteIds: Record<string, boolean>;
  analyzingPasteLeakIds: Record<string, boolean>;
  hashingFaviconIds: Record<string, boolean>;
  checkingTakeoverIds: Record<string, boolean>;
  analyzingTakeoverImpactIds: Record<string, boolean>;
  searchingCveIds: Record<string, boolean>;
  analyzingCveIds: Record<string, boolean>;
  scanningS3Ids: Record<string, boolean>;
  analyzingS3PostureIds: Record<string, boolean>;
  analyzingTwitterIds: Record<string, boolean>;
  analyzingTwitterBehaviorIds: Record<string, boolean>;
  checkingUrlhausIds: Record<string, boolean>;
  analyzingUrlhausThreatIds: Record<string, boolean>;
  checkingVtRepIds: Record<string, boolean>;
  analyzingVtHistoryIds: Record<string, boolean>;
  searchingBikroyIds: Record<string, boolean>;
  analyzingBikroySellerIds: Record<string, boolean>;
  searchingBdjobsIds: Record<string, boolean>;
  analyzingBdjobsEmploymentIds: Record<string, boolean>;
  searchingTelegramGlobalIds: Record<string, boolean>;
  analyzingTelegramLeaksIds: Record<string, boolean>;
  searchingOverpassIds: Record<string, boolean>;
  chatNodeErrors: Record<string, string | null>;
  generatingDorkIds: Record<string, boolean>;
  extractingGeoIntelIds: Record<string, boolean>;
  pivotingNodeIds: Record<string, boolean>;
  searchingShodanIds: Record<string, boolean>;
  checkingArchiveIds: Record<string, boolean>;
  analyzingArchiveHistoryIds: Record<string, boolean>;
  generatingSuspectIds: Record<string, boolean>;
  suspectImageUrls: Record<string, string | null>;
  geoSpyApiKeys: Record<string, string>;
  isHydrated: boolean;
  hasAttemptedHydration: boolean;
  createProject: (name: string) => string;
  deleteProject: (id: string) => void;
  renameProject: (id: string, newName: string) => void;
  loadProject: (id: string) => void;
  fetchProjectsFromServer: () => Promise<void>;
  setModelConfig: (config: {
    provider: LlmProviderId;
    apiKey: string;
    model: string;
    baseUrl?: string;
    localBaseUrl?: string;
    modalBaseUrl?: string;
    activeCustomProviderId?: string | null;
  }) => void;
  setShodanApiKey: (shodanApiKey: string) => void;
  setAlertMessage: (message: string | null) => void;
  clearAlert: () => void;
  hydrateFromIndexedDb: () => Promise<void>;
  setViewportState: (viewport: Viewport) => void;
  exportProject: (overrideViewport?: Viewport) => TraceProjectExportPayload;
  importProject: (
    jsonData: string,
  ) => { ok: boolean; viewport?: Viewport; error?: string };
  clearCanvas: () => Promise<void>;
  resetToSampleCanvas: () => void;
  autoLayoutNodes: (direction?: DagLayoutDirection) => void;
  onNodesChange: (changes: NodeChange[]) => void;
  onEdgesChange: (changes: EdgeChange[]) => void;
  onConnect: (connection: Connection) => void;
  deleteEdge: (edgeId: string) => void;
  deployNode: (
    nodeType: DeployableOsintNodeType,
    position?: { x: number; y: number },
  ) => void;
  addImageNode: (position?: { x: number; y: number }) => void;
  addChatNode: (position?: { x: number; y: number }) => void;
  addResultNode: (position?: { x: number; y: number }) => void;
  addOcrNode: (position?: { x: number; y: number }) => void;
  addExifNode: (position?: { x: number; y: number }) => void;
  addEnhanceNode: (position?: { x: number; y: number }) => void;
  addMapNode: (position?: { x: number; y: number }) => void;
  addReverseSearchNode: (position?: { x: number; y: number }) => void;
  addFaceNode: (position?: { x: number; y: number }) => void;
  addVideoNode: (position?: { x: number; y: number }) => void;
  addDorkNode: (position?: { x: number; y: number }) => void;
  addForensicsNode: (position?: { x: number; y: number }) => void;
  addGeoSpyNode: (position?: { x: number; y: number }) => void;
  addGeoIntelNode: (position?: { x: number; y: number }) => void;
  addPivotNode: (position?: { x: number; y: number }) => void;
  addDopplerNode: (position?: { x: number; y: number }) => void;
  addSuspectNode: (position?: { x: number; y: number }) => void;
  addArchiveNode: (position?: { x: number; y: number }) => void;
  addIdentityNode: (position?: { x: number; y: number }) => void;
  addDomainNode: (position?: { x: number; y: number }) => void;
  addBreachNode: (position?: { x: number; y: number }) => void;
  addCryptoNode: (position?: { x: number; y: number }) => void;
  addWebNode: (position?: { x: number; y: number }) => void;
  addIpIntelNode: (position?: { x: number; y: number }) => void;
  addPhoneNode: (position?: { x: number; y: number }) => void;
  addCodeNode: (position?: { x: number; y: number }) => void;
  addGeoNode: (position?: { x: number; y: number }) => void;
  addTextNode: (position?: { x: number; y: number }) => void;
  addReportNode: (position?: { x: number; y: number }) => void;
  addSocialNode: (position?: { x: number; y: number }) => void;
  addBlueskyNode: (position?: { x: number; y: number }) => void;
  addEmailNode: (position?: { x: number; y: number }) => void;
  addSearchNode: (position?: { x: number; y: number }) => void;
  addWhoisNode: (position?: { x: number; y: number }) => void;
  addThreatIntelNode: (position?: { x: number; y: number }) => void;
  addDocMetaNode: (position?: { x: number; y: number }) => void;
  addUrlTraceNode: (position?: { x: number; y: number }) => void;
  addPasteNode: (position?: { x: number; y: number }) => void;
  addFaviconNode: (position?: { x: number; y: number }) => void;
  addTakeoverNode: (position?: { x: number; y: number }) => void;
  addCveNode: (position?: { x: number; y: number }) => void;
  addS3Node: (position?: { x: number; y: number }) => void;
  addTwitterNode: (position?: { x: number; y: number }) => void;
  addUrlhausNode: (position?: { x: number; y: number }) => void;
  addVtRepNode: (position?: { x: number; y: number }) => void;
  addMapperNode: (position?: { x: number; y: number }) => void;
  addCaseMetaNode: (position?: { x: number; y: number }) => void;
  addBikroyNode: (position?: { x: number; y: number }) => void;
  addBdjobsNode: (position?: { x: number; y: number }) => void;
  addTelegramGlobalNode: (position?: { x: number; y: number }) => void;
  addOverpassNode: (position?: { x: number; y: number }) => void;
  updateImageNodeTitle: (nodeId: string, title: string) => void;
  updateImageNodeImage: (nodeId: string, imageUrl: string | null, sourceLabel?: string) => void;
  updateImageNodeData: (nodeId: string, patch: Partial<ImageNodeData>) => void;
  updateCropNodeTitle: (nodeId: string, title: string) => void;
  updateChatNodeTitle: (nodeId: string, title: string) => void;
  updateChatNodeDraftPrompt: (nodeId: string, draftPrompt: string) => void;
  updateOcrNodeData: (nodeId: string, patch: Partial<OcrNodeData>) => void;
  updateExifNodeData: (nodeId: string, patch: Partial<ExifNodeData>) => void;
  updateEnhanceNodeData: (nodeId: string, patch: Partial<EnhanceNodeData>) => void;
  updateFaceNodeData: (nodeId: string, patch: Partial<FaceNodeData>) => void;
  updateVideoNodeData: (nodeId: string, patch: Partial<VideoNodeData>) => void;
  updateDorkNodeData: (nodeId: string, patch: Partial<DorkNodeData>) => void;
  updateForensicsNodeData: (nodeId: string, patch: Partial<ForensicsNodeData>) => void;
  setForensicsNodeViewMode: (nodeId: string, viewMode: ForensicsViewMode) => void;
  updateGeoSpyNodeData: (nodeId: string, patch: Partial<GeoSpyNodeData>) => void;
  setGeoSpyApiKey: (nodeId: string, apiKey: string) => void;
  updateGeoIntelNodeData: (nodeId: string, patch: Partial<GeoIntelNodeData>) => void;
  updatePivotNodeData: (nodeId: string, patch: Partial<PivotNodeData>) => void;
  updateDopplerNodeData: (nodeId: string, patch: Partial<DopplerNodeData>) => void;
  updateSuspectNodeData: (nodeId: string, patch: Partial<SuspectNodeData>) => void;
  updateShodanNodeData: (nodeId: string, patch: Partial<ShodanNodeData>) => void;
  updateArchiveNodeData: (nodeId: string, patch: Partial<ArchiveNodeData>) => void;
  updateIdentityNodeData: (nodeId: string, patch: Partial<IdentityNodeData>) => void;
  updateDomainNodeData: (nodeId: string, patch: Partial<DomainNodeData>) => void;
  updateBreachNodeData: (nodeId: string, patch: Partial<BreachNodeData>) => void;
  updateCryptoNodeData: (nodeId: string, patch: Partial<CryptoNodeData>) => void;
  updateWebNodeData: (nodeId: string, patch: Partial<WebNodeData>) => void;
  updateIpIntelNodeData: (nodeId: string, patch: Partial<IpIntelNodeData>) => void;
  updatePhoneNodeData: (nodeId: string, patch: Partial<PhoneNodeData>) => void;
  updateCodeNodeData: (nodeId: string, patch: Partial<CodeNodeData>) => void;
  updateGeoNodeData: (nodeId: string, patch: Partial<GeoNodeData>) => void;
  updateTextNodeData: (nodeId: string, patch: Partial<TextNodeData>) => void;
  updateReportNodeData: (nodeId: string, patch: Partial<ReportNodeData>) => void;
  updateSocialNodeData: (nodeId: string, patch: Partial<SocialNodeData>) => void;
  updateBlueskyNodeData: (nodeId: string, patch: Partial<BlueskyNodeData>) => void;
  updateEmailNodeData: (nodeId: string, patch: Partial<EmailNodeData>) => void;
  updateSearchNodeData: (nodeId: string, patch: Partial<SearchNodeData>) => void;
  updateWhoisNodeData: (nodeId: string, patch: Partial<WhoisNodeData>) => void;
  updateThreatIntelNodeData: (
    nodeId: string,
    patch: Partial<ThreatIntelNodeData>,
  ) => void;
  updateDocMetaNodeData: (
    nodeId: string,
    patch: Partial<DocMetaNodeData>,
  ) => void;
  updateUrlTraceNodeData: (
    nodeId: string,
    patch: Partial<UrlTraceNodeData>,
  ) => void;
  updatePasteNodeData: (
    nodeId: string,
    patch: Partial<PasteNodeData>,
  ) => void;
  updateFaviconNodeData: (
    nodeId: string,
    patch: Partial<FaviconNodeData>,
  ) => void;
  updateTakeoverNodeData: (
    nodeId: string,
    patch: Partial<TakeoverNodeData>,
  ) => void;
  updateCveNodeData: (nodeId: string, patch: Partial<CveNodeData>) => void;
  updateS3NodeData: (nodeId: string, patch: Partial<S3NodeData>) => void;
  updateTwitterNodeData: (
    nodeId: string,
    patch: Partial<TwitterNodeData>,
  ) => void;
  updateUrlhausNodeData: (
    nodeId: string,
    patch: Partial<UrlhausNodeData>,
  ) => void;
  updateVtRepNodeData: (
    nodeId: string,
    patch: Partial<VtRepNodeData>,
  ) => void;
  updateMapperNodeData: (
    nodeId: string,
    patch: Partial<MapperNodeData>,
  ) => void;
  updateCaseMetaNodeData: (
    nodeId: string,
    patch: Partial<CaseMetaNodeData>,
  ) => void;
  updateBikroyNodeData: (
    nodeId: string,
    patch: Partial<BikroyNodeData>,
  ) => void;
  updateBdjobsNodeData: (
    nodeId: string,
    patch: Partial<BdjobsNodeData>,
  ) => void;
  updateTelegramGlobalNodeData: (
    nodeId: string,
    patch: Partial<TelegramGlobalNodeData>,
  ) => void;
  updateOverpassNodeData: (
    nodeId: string,
    patch: Partial<OverpassNodeData>,
  ) => void;
  setSuspectImageUrl: (nodeId: string, suspectImageUrl: string | null) => void;
  spawnImageNodeFromVideoFrame: (
    videoNodeId: string,
    frame: VideoExtractedFrame,
  ) => string | null;
  spawnCropNode: (params: {
    parentNodeId: string;
    croppedImageUrl: string;
  }) => string | null;
  spawnCroppedImageNode: (params: {
    parentNodeId: string;
    croppedImageUrl: string;
    dimensionsLabel?: string;
  }) => string | null;
  injectMobileImage: (params: {
    targetId?: string | null;
    imageBase64: string;
    position?: { x: number; y: number };
    title?: string;
  }) => { action: 'created' | 'updated'; nodeId: string };
  setEnhanceNodeScale: (nodeId: string, scale: EnhanceScale) => void;
  analyzeChatNode: (chatNodeId: string, prompt: string) => Promise<boolean>;
  analyzeImageOsintForNode: (
    imageNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  synthesizeReverseSearchForNode: (
    imageNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runIdentitySearchForNode: (
    identityNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeIdentityFootprintForNode: (
    identityNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runDomainReconForNode: (
    domainNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeDomainInfrastructureForNode: (
    domainNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runBreachCheckForNode: (
    breachNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeBreachExposureForNode: (
    breachNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runCryptoReconForNode: (
    cryptoNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeCryptoWalletForNode: (
    cryptoNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runWebReconForNode: (
    webNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeWebArchitectureForNode: (
    webNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runIpIntelForNode: (
    ipIntelNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeIpContextForNode: (
    ipIntelNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runPhoneIntelForNode: (
    phoneNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzePhoneContextForNode: (
    phoneNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runCodeReconForNode: (
    codeNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeCodeFootprintForNode: (
    codeNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runGeoLocateForNode: (
    geoNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeGeoTerrainForNode: (
    geoNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runTextExtractForNode: (
    textNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  selectTextEntityForNode: (
    textNodeId: string,
    category: TextEntityCategory,
    value: string,
  ) => void;
  generateReportDossierForNode: (
    reportNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runRedditIntelForNode: (
    socialNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeSocialBehaviorForNode: (
    socialNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runBlueskyIntelForNode: (
    blueskyNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeBlueskyBehaviorForNode: (
    blueskyNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runEmailIntelForNode: (
    emailNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeEmailContextForNode: (
    emailNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runWebSearchForNode: (
    searchNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runWhoisLookupForNode: (
    whoisNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeWhoisRegistrationForNode: (
    whoisNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runThreatIntelForNode: (
    threatIntelNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeThreatContextForNode: (
    threatIntelNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runDocMetaForNode: (
    docMetaNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runDocMetaUploadForNode: (
    docMetaNodeId: string,
    upload: { fileBase64: string; fileName: string },
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeDocContextForNode: (
    docMetaNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runUrlTraceForNode: (
    urlTraceNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeUrlContextForNode: (
    urlTraceNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runPasteSearchForNode: (
    pasteNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzePasteLeakForNode: (
    pasteNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runFaviconHashForNode: (
    faviconNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runTakeoverCheckForNode: (
    takeoverNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeTakeoverImpactForNode: (
    takeoverNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runCveSearchForNode: (
    cveNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeCveRiskForNode: (
    cveNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runS3ScanForNode: (
    s3NodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeS3PostureForNode: (
    s3NodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runTwitterIntelForNode: (
    twitterNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeTwitterBehaviorForNode: (
    twitterNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runUrlhausIntelForNode: (
    urlhausNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeUrlhausThreatForNode: (
    urlhausNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runVtRepForNode: (
    vtRepNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeVtHistoryForNode: (
    vtRepNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runBikroySearchForNode: (
    bikroyNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeBikroySellerForNode: (
    bikroyNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runBdjobsSearchForNode: (
    bdjobsNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeBdjobsEmploymentForNode: (
    bdjobsNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runTelegramGlobalSearchForNode: (
    telegramGlobalNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeTelegramLeaksForNode: (
    telegramGlobalNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runOverpassSearchForNode: (
    overpassNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  generateDorksForNode: (
    dorkNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  extractGeoIntelCluesForNode: (
    geoIntelNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runPivotForNode: (
    pivotNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runShodanForNode: (
    shodanNodeId: string,
    overrideApiKey?: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  runArchiveForNode: (
    archiveNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  analyzeArchiveHistoryForNode: (
    archiveNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  generateSuspectImageForNode: (
    suspectNodeId: string,
  ) => Promise<{ ok: boolean; error?: string }>;
}

const initialGlobalSettings = readGlobalSettings();

export const useCanvasStore = create<CanvasState>((set, get) => ({
  projects: [INITIAL_DEFAULT_PROJECT],
  currentProjectId: INITIAL_DEFAULT_PROJECT.id,
  nodes: INITIAL_NODES,
  edges: INITIAL_EDGES,
  viewport: { ...DEFAULT_CANVAS_VIEWPORT },
  chatContextMap: computeChatContextMap(INITIAL_NODES, INITIAL_EDGES),
  nodeCounter: 4,
  provider: initialGlobalSettings.provider,
  apiKey: initialGlobalSettings.apiKey,
  model: initialGlobalSettings.model,
  shodanApiKey: initialGlobalSettings.shodanApiKey,
  providerConfigs: initialGlobalSettings.providerConfigs,
  alertMessage: null,
  analyzingChatIds: {},
  analyzingImageOsintIds: {},
  synthesizingReverseSearchIds: {},
  enumeratingIdentityIds: {},
  analyzingIdentityFootprintIds: {},
  runningDomainReconIds: {},
  analyzingDomainInfraIds: {},
  checkingBreachIds: {},
  analyzingBreachExposureIds: {},
  tracingCryptoIds: {},
  analyzingCryptoWalletIds: {},
  scanningWebIds: {},
  analyzingWebArchIds: {},
  analyzingIpIds: {},
  analyzingIpContextIds: {},
  analyzingPhoneIds: {},
  analyzingPhoneContextIds: {},
  searchingCodeIds: {},
  analyzingCodeFootprintIds: {},
  geocodingGeoIds: {},
  analyzingGeoTerrainIds: {},
  extractingTextIds: {},
  generatingReportIds: {},
  analyzingSocialIds: {},
  analyzingSocialBehaviorIds: {},
  analyzingBlueskyIds: {},
  analyzingBlueskyBehaviorIds: {},
  analyzingEmailIds: {},
  analyzingEmailContextIds: {},
  searchingWebIds: {},
  lookingUpWhoisIds: {},
  analyzingWhoisRiskIds: {},
  checkingThreatIntelIds: {},
  analyzingThreatContextIds: {},
  extractingDocMetaIds: {},
  analyzingDocContextIds: {},
  tracingUrlIds: {},
  analyzingUrlContextIds: {},
  searchingPasteIds: {},
  analyzingPasteLeakIds: {},
  hashingFaviconIds: {},
  checkingTakeoverIds: {},
  analyzingTakeoverImpactIds: {},
  searchingCveIds: {},
  analyzingCveIds: {},
  scanningS3Ids: {},
  analyzingS3PostureIds: {},
  analyzingTwitterIds: {},
  analyzingTwitterBehaviorIds: {},
  checkingUrlhausIds: {},
  analyzingUrlhausThreatIds: {},
  checkingVtRepIds: {},
  analyzingVtHistoryIds: {},
  searchingBikroyIds: {},
  analyzingBikroySellerIds: {},
  searchingBdjobsIds: {},
  analyzingBdjobsEmploymentIds: {},
  searchingTelegramGlobalIds: {},
  analyzingTelegramLeaksIds: {},
  searchingOverpassIds: {},
  chatNodeErrors: {},
  generatingDorkIds: {},
  extractingGeoIntelIds: {},
  pivotingNodeIds: {},
  searchingShodanIds: {},
  checkingArchiveIds: {},
  analyzingArchiveHistoryIds: {},
  generatingSuspectIds: {},
  suspectImageUrls: {},
  geoSpyApiKeys: {},
  isHydrated: false,
  hasAttemptedHydration: false,

  createProject: (name) => {
    const trimmedName =
      name.trim() || `Investigation #${get().projects.length + 1}`;
    const newProject: OsintProject = {
      id: `proj-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      name: trimmedName,
      createdAt: new Date().toISOString(),
      nodes: [],
      edges: [],
      nodeCounter: 1,
      nodeCount: 0,
      edgeCount: 0,
      isSummaryOnly: false,
    };

    debouncedServerProjectSaver.flush();

    set((state) => {
      const syncedProjects = syncActiveProjectInList(
        state.projects,
        state.currentProjectId,
        state.nodes,
        state.edges,
        state.nodeCounter,
      );
      return {
        projects: [newProject, ...syncedProjects],
        currentProjectId: newProject.id,
        nodes: newProject.nodes,
        edges: newProject.edges,
        nodeCounter: 1,
        chatContextMap: {},
        suspectImageUrls: {},
        alertMessage: null,
      };
    });

    void saveProjectToServer(newProject).catch(() => {
      // Non-blocking: IndexedDB still captures the state if server is unreachable
    });

    return newProject.id;
  },

  deleteProject: (id) => {
    set((state) => {
      const syncedProjects = syncActiveProjectInList(
        state.projects,
        state.currentProjectId,
        state.nodes,
        state.edges,
        state.nodeCounter,
      );
      const nextProjects = syncedProjects.filter((p) => p.id !== id);
      if (state.currentProjectId !== id) {
        return {
          projects: nextProjects,
        };
      }

      const fallback = nextProjects[0] ?? null;
      if (!fallback) {
        return {
          projects: [],
          currentProjectId: null,
          nodes: [],
          edges: [],
          nodeCounter: 1,
          chatContextMap: {},
          suspectImageUrls: {},
          alertMessage: null,
        };
      }

      const nextCounter =
        fallback.nodeCounter ?? Math.max(fallback.nodes.length + 1, 1);

      return {
        projects: nextProjects,
        currentProjectId: fallback.id,
        nodes: fallback.nodes,
        edges: fallback.edges,
        nodeCounter: nextCounter,
        chatContextMap: computeChatContextMap(fallback.nodes, fallback.edges),
        suspectImageUrls: extractSuspectUrlsFromNodes(fallback.nodes),
        alertMessage: null,
      };
    });

    void deleteProjectOnServer(id).catch(() => {
      // Non-blocking if project was never written to disk
    });
  },

  renameProject: (id, newName) => {
    const trimmed = newName.trim();
    if (!trimmed) return;

    const existingBefore = get().projects.find((p) => p.id === id);

    set((state) => ({
      projects: state.projects.map((proj) =>
        proj.id === id ? { ...proj, name: trimmed } : proj,
      ),
    }));

    if (existingBefore && !existingBefore.isSummaryOnly) {
      const updated = get().projects.find((p) => p.id === id);
      if (updated) {
        void saveProjectToServer(updated).catch(() => {});
      }
    } else {
      // Project was only loaded as a summary from /api/projects; fetch full JSON before saving the rename
      void fetchProjectById(id)
        .then((fullProject) => {
          if (!fullProject) return;
          const renamedProject: OsintProject = {
            ...fullProject,
            name: trimmed,
            isSummaryOnly: false,
          };
          suppressAutoSave = true;
          try {
            set((state) => ({
              projects: state.projects.map((p) =>
                p.id === id ? renamedProject : p,
              ),
            }));
          } finally {
            suppressAutoSave = false;
          }
          return saveProjectToServer(renamedProject);
        })
        .catch(() => {});
    }
  },

  loadProject: (id) => {
    flushCanvasStateImmediately({ isUnloading: false });

    const syncBackup = loadProjectsSyncBackup();
    const syncCandidate = syncBackup?.projects.find((p) => p.id === id) ?? null;

    suppressAutoSave = true;
    try {
      set((state) => {
        const currentProj = state.projects.find(
          (p) => p.id === state.currentProjectId,
        );
        const syncedProjects =
          currentProj && !currentProj.isSummaryOnly
            ? syncActiveProjectInList(
                state.projects,
                state.currentProjectId,
                state.nodes,
                state.edges,
                state.nodeCounter,
              )
            : state.projects;
        const memTarget = syncedProjects.find((p) => p.id === id) ?? null;
        const target = pickFresherProject(memTarget, syncCandidate);
        if (!target) {
          return { projects: syncedProjects, currentProjectId: id };
        }

        const nextCounter =
          target.nodeCounter ?? Math.max(target.nodes.length + 1, 1);
        const nextProjects = syncedProjects.some((p) => p.id === target.id)
          ? syncedProjects.map((p) => (p.id === target.id ? target : p))
          : [target, ...syncedProjects];

        return {
          projects: nextProjects,
          currentProjectId: target.id,
          nodes: target.nodes,
          edges: target.edges,
          nodeCounter: nextCounter,
          chatContextMap: computeChatContextMap(target.nodes, target.edges),
          suspectImageUrls: extractSuspectUrlsFromNodes(target.nodes),
          alertMessage: null,
          analyzingChatIds: {},
          chatNodeErrors: {},
          generatingDorkIds: {},
          extractingGeoIntelIds: {},
          pivotingNodeIds: {},
          generatingSuspectIds: {},
        };
      });
    } finally {
      suppressAutoSave = false;
    }

    // Reconcile full project graph across backend disk (/api/projects/:id), IndexedDB, and sync backup
    void Promise.all([
      fetchProjectById(id).catch(() => null),
      loadProjectsFromIdb().catch(() => null),
    ])
      .then(([diskProject, idbState]) => {
        const idbProject = idbState?.projects.find((p) => p.id === id) ?? null;
        const latestSync = loadProjectsSyncBackup()?.projects.find((p) => p.id === id) ?? null;
        const memProject = get().projects.find((p) => p.id === id) ?? null;

        const localBest = pickFresherProject(
          pickFresherProject(memProject, idbProject),
          latestSync,
        );
        const winner = pickFresherProject(diskProject, localBest);
        if (!winner || winner.isSummaryOnly) return;

        // If local IndexedDB/backup was fresher than disk, sync the full graph back to disk
        if (winner !== diskProject) {
          void saveProjectToServer(winner).catch(() => {});
        }

        const normalizedWinner: OsintProject = {
          ...winner,
          nodeCount: winner.nodes.length,
          edgeCount: winner.edges.length,
          isSummaryOnly: false,
        };

        suppressAutoSave = true;
        try {
          set((state) => {
            const existsInList = state.projects.some(
              (p) => p.id === normalizedWinner.id,
            );
            const nextProjects = existsInList
              ? state.projects.map((p) =>
                  p.id === normalizedWinner.id ? normalizedWinner : p,
                )
              : [normalizedWinner, ...state.projects];

            if (state.currentProjectId !== normalizedWinner.id) {
              return { projects: nextProjects };
            }

            const nextCounter =
              normalizedWinner.nodeCounter ??
              Math.max(normalizedWinner.nodes.length + 1, 1);

            return {
              projects: nextProjects,
              currentProjectId: normalizedWinner.id,
              nodes: normalizedWinner.nodes,
              edges: normalizedWinner.edges,
              nodeCounter: nextCounter,
              chatContextMap: computeChatContextMap(
                normalizedWinner.nodes,
                normalizedWinner.edges,
              ),
              suspectImageUrls: extractSuspectUrlsFromNodes(
                normalizedWinner.nodes,
              ),
            };
          });
        } finally {
          suppressAutoSave = false;
        }
      })
      .catch(() => {
        // Keep in-memory / IndexedDB project if server is unreachable
      });
  },

  fetchProjectsFromServer: async () => {
    try {
      const [summaries, idbState] = await Promise.all([
        fetchProjectList(),
        loadProjectsFromIdb().catch(() => null),
      ]);
      const syncState = loadProjectsSyncBackup();

      const localById = new Map<string, OsintProject>();
      for (const proj of idbState?.projects ?? []) {
        if (!proj.isSummaryOnly) {
          localById.set(proj.id, proj);
        }
      }
      for (const proj of syncState?.projects ?? []) {
        if (!proj.isSummaryOnly) {
          const prev = localById.get(proj.id);
          const fresher = pickFresherProject(prev, proj);
          if (fresher) localById.set(proj.id, fresher);
        }
      }

      suppressAutoSave = true;
      try {
        set((state) => {
          const existingById = new Map(state.projects.map((p) => [p.id, p]));
          const mergedProjects: OsintProject[] = summaries.map((summary) => {
            const existing = existingById.get(summary.id);
            const localFull = pickFresherProject(
              existing && !existing.isSummaryOnly ? existing : null,
              localById.get(summary.id) ?? null,
            );
            const summaryStub: OsintProject = {
              id: summary.id,
              name: summary.name,
              createdAt: summary.createdAt,
              updatedAt: summary.updatedAt,
              nodes: [],
              edges: [],
              nodeCounter: Math.max(summary.nodeCount + 1, 1),
              nodeCount: summary.nodeCount,
              edgeCount: summary.edgeCount,
              isSummaryOnly: true,
            };

            if (localFull && !localFull.isSummaryOnly) {
              const serverMs = summary.updatedAt ? Date.parse(summary.updatedAt) : 0;
              const localMs = localFull.updatedAt ? Date.parse(localFull.updatedAt) : 0;
              if (localMs >= serverMs) {
                return {
                  ...localFull,
                  nodeCount: localFull.nodes.length,
                  edgeCount: localFull.edges.length,
                  isSummaryOnly: false,
                };
              }
              // Disk is strictly newer than local cache — mark summary so loadProject fetches full disk JSON
              return summaryStub;
            }
            return summaryStub;
          });

          const nextCurrentId =
            state.currentProjectId &&
            mergedProjects.some((p) => p.id === state.currentProjectId)
              ? state.currentProjectId
              : mergedProjects[0]?.id ?? null;

          return {
            projects: mergedProjects,
            currentProjectId: nextCurrentId,
            isHydrated: true,
            hasAttemptedHydration: true,
          };
        });
      } finally {
        suppressAutoSave = false;
      }
    } catch {
      // Leave current in-memory / IndexedDB projects intact when server is unreachable
    }
  },

  hydrateFromIndexedDb: async () => {
    if (get().hasAttemptedHydration) return;
    set({ hasAttemptedHydration: true });

    const [idbState, serverSummaries] = await Promise.all([
      loadProjectsFromIdb().catch(() => null),
      fetchProjectList().catch(() => null),
    ]);
    const syncState = loadProjectsSyncBackup();

    // Build reconciled local full-project map (IndexedDB + synchronous localStorage backup)
    const localFullById = new Map<string, OsintProject>();
    for (const proj of idbState?.projects ?? []) {
      if (!proj.isSummaryOnly) {
        localFullById.set(proj.id, proj);
      }
    }
    for (const proj of syncState?.projects ?? []) {
      if (!proj.isSummaryOnly) {
        const prev = localFullById.get(proj.id);
        const fresher = pickFresherProject(prev, proj);
        if (fresher) localFullById.set(proj.id, fresher);
      }
    }

    const preferredLocalCurrentId =
      syncState?.currentProjectId ?? idbState?.currentProjectId ?? null;

    if (serverSummaries !== null) {
      if (serverSummaries.length > 0) {
        const mergedProjects: OsintProject[] = serverSummaries.map((s) => {
          const localFull = localFullById.get(s.id) ?? null;
          if (localFull) {
            const serverMs = s.updatedAt ? Date.parse(s.updatedAt) : 0;
            const localMs = localFull.updatedAt ? Date.parse(localFull.updatedAt) : 0;
            if (localMs >= serverMs) {
              return {
                ...localFull,
                nodeCount: localFull.nodes.length,
                edgeCount: localFull.edges.length,
                isSummaryOnly: false,
              };
            }
          }
          return {
            id: s.id,
            name: s.name,
            createdAt: s.createdAt,
            updatedAt: s.updatedAt,
            nodes: [],
            edges: [],
            nodeCounter: Math.max(s.nodeCount + 1, 1),
            nodeCount: s.nodeCount,
            edgeCount: s.edgeCount,
            isSummaryOnly: true,
          };
        });

        const activeId =
          preferredLocalCurrentId &&
          mergedProjects.some((p) => p.id === preferredLocalCurrentId)
            ? preferredLocalCurrentId
            : mergedProjects[0].id;

        const diskActive = await fetchProjectById(activeId).catch(() => null);
        const reconciledActive = pickFresherProject(
          diskActive,
          localFullById.get(activeId) ?? null,
        );

        if (reconciledActive && reconciledActive !== diskActive) {
          void saveProjectToServer(reconciledActive).catch(() => {});
        }

        suppressAutoSave = true;
        try {
          if (reconciledActive && !reconciledActive.isSummaryOnly) {
            const normalizedActive: OsintProject = {
              ...reconciledActive,
              nodeCount: reconciledActive.nodes.length,
              edgeCount: reconciledActive.edges.length,
              isSummaryOnly: false,
            };
            const hydratedList = mergedProjects.map((p) =>
              p.id === normalizedActive.id ? normalizedActive : p,
            );
            const nextCounter =
              normalizedActive.nodeCounter ??
              Math.max(normalizedActive.nodes.length + 1, 1);
            set({
              projects: hydratedList,
              currentProjectId: normalizedActive.id,
              nodes: normalizedActive.nodes,
              edges: normalizedActive.edges,
              nodeCounter: nextCounter,
              chatContextMap: computeChatContextMap(
                normalizedActive.nodes,
                normalizedActive.edges,
              ),
              suspectImageUrls: extractSuspectUrlsFromNodes(
                normalizedActive.nodes,
              ),
              isHydrated: true,
            });
          } else {
            set({
              projects: mergedProjects,
              currentProjectId: activeId,
              isHydrated: true,
            });
          }
        } finally {
          suppressAutoSave = false;
        }
        return;
      }

      // Server /data folder is empty — migrate any existing local IndexedDB / sync backup projects once
      const localProjects = Array.from(localFullById.values());
      suppressAutoSave = true;
      try {
        if (localProjects.length > 0) {
          for (const proj of localProjects) {
            void saveProjectToServer(proj).catch(() => {});
          }
          const activeProject =
            localProjects.find((p) => p.id === preferredLocalCurrentId) ??
            localProjects[0];
          const nextCounter =
            activeProject.nodeCounter ??
            Math.max(activeProject.nodes.length + 1, 1);
          set({
            projects: localProjects.map((p) => ({
              ...p,
              nodeCount: p.nodes.length,
              edgeCount: p.edges.length,
              isSummaryOnly: false,
            })),
            currentProjectId: activeProject.id,
            nodes: activeProject.nodes,
            edges: activeProject.edges,
            nodeCounter: nextCounter,
            chatContextMap: computeChatContextMap(
              activeProject.nodes,
              activeProject.edges,
            ),
            suspectImageUrls: extractSuspectUrlsFromNodes(activeProject.nodes),
            isHydrated: true,
          });
        } else {
          set({
            projects: [],
            currentProjectId: null,
            nodes: [],
            edges: [],
            nodeCounter: 1,
            chatContextMap: {},
            suspectImageUrls: {},
            isHydrated: true,
          });
        }
      } finally {
        suppressAutoSave = false;
      }
      return;
    }

    // Backend /api/projects is unreachable — fall back to reconciled local IndexedDB + sync backup
    const localProjects = Array.from(localFullById.values());
    suppressAutoSave = true;
    try {
      if (localProjects.length > 0) {
        const activeProject =
          localProjects.find((p) => p.id === preferredLocalCurrentId) ??
          localProjects[0];
        const nextCounter =
          activeProject.nodeCounter ??
          Math.max(activeProject.nodes.length + 1, 1);
        set({
          projects: localProjects,
          currentProjectId: activeProject.id,
          nodes: activeProject.nodes,
          edges: activeProject.edges,
          nodeCounter: nextCounter,
          chatContextMap: computeChatContextMap(
            activeProject.nodes,
            activeProject.edges,
          ),
          suspectImageUrls: extractSuspectUrlsFromNodes(activeProject.nodes),
          isHydrated: true,
        });
      } else {
        set({ isHydrated: true });
      }
    } finally {
      suppressAutoSave = false;
    }
  },

  setViewportState: (viewport) => {
    set({ viewport });
  },

  exportProject: (overrideViewport) => {
    const state = get();
    const payload = serializeProjectFile({
      nodes: state.nodes,
      edges: state.edges,
      viewport: overrideViewport ?? state.viewport,
    });
    const filename = buildProjectExportFilename();
    triggerBrowserDownload(
      JSON.stringify(payload, null, 2),
      filename,
      'application/json;charset=utf-8',
    );
    return payload;
  },

  importProject: (jsonData) => {
    const parsed = parseAndValidateProjectFile(jsonData);
    if (!parsed.ok) {
      set({ alertMessage: parsed.error });
      return { ok: false, error: parsed.error };
    }

    const { payload, nextNodeCounter } = parsed;
    set((state) => {
      const updatedProjects = syncActiveProjectInList(
        state.projects,
        state.currentProjectId,
        payload.nodes,
        payload.edges,
        nextNodeCounter,
      );
      return {
        projects: updatedProjects,
        nodes: payload.nodes,
        edges: payload.edges,
        viewport: payload.viewport,
        nodeCounter: nextNodeCounter,
        chatContextMap: computeChatContextMap(payload.nodes, payload.edges),
        suspectImageUrls: extractSuspectUrlsFromNodes(payload.nodes),
        alertMessage: null,
        isHydrated: true,
        hasAttemptedHydration: true,
      };
    });

    return { ok: true, viewport: payload.viewport };
  },

  clearCanvas: async () => {
    set((state) => {
      const updatedProjects = syncActiveProjectInList(
        state.projects,
        state.currentProjectId,
        [],
        [],
        1,
      );
      return {
        projects: updatedProjects,
        nodes: [],
        edges: [],
        nodeCounter: 1,
        chatContextMap: {},
        alertMessage: null,
        analyzingChatIds: {},
        generatingDorkIds: {},
        extractingGeoIntelIds: {},
        pivotingNodeIds: {},
        generatingSuspectIds: {},
        suspectImageUrls: {},
        geoSpyApiKeys: {},
        isHydrated: true,
        hasAttemptedHydration: true,
      };
    });
  },

  resetToSampleCanvas: () => {
    set((state) => {
      const updatedProjects = syncActiveProjectInList(
        state.projects,
        state.currentProjectId,
        INITIAL_NODES,
        INITIAL_EDGES,
        4,
      );
      return {
        projects: updatedProjects,
        nodes: INITIAL_NODES,
        edges: INITIAL_EDGES,
        nodeCounter: 4,
        chatContextMap: computeChatContextMap(INITIAL_NODES, INITIAL_EDGES),
        alertMessage: null,
        analyzingChatIds: {},
      };
    });
  },

  autoLayoutNodes: (direction = 'LR') => {
    set((state) => {
      if (state.nodes.length === 0) return state;
      const nextNodes = computeDagLayout(state.nodes, state.edges, {
        direction,
      });
      return {
        nodes: nextNodes,
        chatContextMap: computeChatContextMap(nextNodes, state.edges),
      };
    });
  },

  setModelConfig: ({
    provider,
    apiKey,
    model,
    baseUrl,
    localBaseUrl,
    modalBaseUrl,
    activeCustomProviderId,
  }) =>
    set((state) => {
      const effectiveApiKey = provider === 'local' ? '' : apiKey;
      const nextConfigs = {
        ...state.providerConfigs,
        [provider]: { apiKey: effectiveApiKey, model },
      };
      saveGlobalSettings({
        provider,
        apiKey: effectiveApiKey,
        model,
        ...(baseUrl !== undefined ? { baseUrl } : {}),
        ...(localBaseUrl !== undefined ? { localBaseUrl } : {}),
        ...(modalBaseUrl !== undefined ? { modalBaseUrl } : {}),
        ...(activeCustomProviderId !== undefined
          ? { activeCustomProviderId }
          : {}),
        providerConfigs: nextConfigs,
      });
      return {
        provider,
        apiKey: effectiveApiKey,
        model,
        providerConfigs: nextConfigs,
        alertMessage: null,
      };
    }),
  setShodanApiKey: (shodanApiKey) => {
    const trimmed = shodanApiKey.trim();
    saveGlobalShodanApiKey(trimmed);
    set({ shodanApiKey: trimmed, alertMessage: null });
  },
  setAlertMessage: (alertMessage) => set({ alertMessage }),
  clearAlert: () => set({ alertMessage: null }),

  onNodesChange: (changes) => {
    set((state) => {
      const nextNodes = applyNodeChanges(changes, state.nodes) as OsintNode[];
      return {
        nodes: nextNodes,
        chatContextMap: computeChatContextMap(nextNodes, state.edges),
      };
    });
  },

  onEdgesChange: (changes) => {
    set((state) => {
      const nextEdges = applyEdgeChanges(changes, state.edges);
      return {
        edges: nextEdges,
        chatContextMap: computeChatContextMap(state.nodes, nextEdges),
      };
    });
  },

  onConnect: (connection) => {
    const state = get();
    if (!isValidOsintConnection(connection, state.nodes)) {
      return;
    }

    const nextEdges = addEdge(
      {
        ...connection,
        type: 'redBezier',
      },
      state.edges,
    );

    const sourceNode = state.nodes.find((n) => n.id === connection.source);
    const suspectImageUrl =
      sourceNode && sourceNode.data.kind === 'suspect'
        ? state.suspectImageUrls[sourceNode.id] ?? sourceNode.data.suspectImageUrl
        : null;

    let nextNodes = state.nodes;
    if (sourceNode && sourceNode.data.kind === 'suspect' && suspectImageUrl) {
      const suspectData = sourceNode.data;
      const nowTime = formatNowTime();
      nextNodes = state.nodes.map((node) => {
        if (node.id !== connection.target) return node;
        if (node.data.kind === 'image') {
          return {
            ...node,
            data: {
              ...node.data,
              imageUrl: suspectImageUrl,
              sourceLabel: `AI Generation (not evidentiary) · ${suspectData.title}`,
            } satisfies ImageNodeData,
          };
        }
        if (node.data.kind === 'result') {
          return {
            ...node,
            data: {
              ...node.data,
              enhancedImageUrl: suspectImageUrl,
              enhancedCaption: `Conceptual AI mockup (non-evidentiary) from ${suspectData.title}`,
              analysisText:
                suspectData.lastCompiledPrompt ||
                suspectData.descriptionPrompt ||
                node.data.analysisText,
              sourceSummary:
                suspectData.lastProviderLabel ||
                'AI Generation (not evidentiary)',
              updatedAt: nowTime,
              isError: false,
            } satisfies ResultNodeData,
          };
        }
        return node;
      });
    }

    const targetNode = state.nodes.find((n) => n.id === connection.target);
    let pendingTextPipeTrigger: {
      targetId: string;
      kind: TextPipeTargetKind;
    } | null = null;

    if (
      sourceNode &&
      sourceNode.data.kind === 'text' &&
      targetNode &&
      (targetNode.data.kind === 'identity' ||
        targetNode.data.kind === 'domain' ||
        targetNode.data.kind === 'ipIntel' ||
        targetNode.data.kind === 'crypto' ||
        targetNode.data.kind === 'phone')
    ) {
      const targetKind: TextPipeTargetKind = targetNode.data.kind;
      const resolved = resolveEntityForTargetKind({
        extracted: sourceNode.data.extracted,
        selectedByCategory: sourceNode.data.selectedByCategory,
        targetKind,
      });

      if (resolved) {
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id) return node;
          if (node.data.kind === 'identity' && resolved.kind === 'identity') {
            return {
              ...node,
              data: {
                ...node.data,
                query: resolved.value,
                queryType: resolved.identityType ?? 'email',
              } satisfies IdentityNodeData,
            };
          }
          if (node.data.kind === 'domain' && resolved.kind === 'domain') {
            return {
              ...node,
              data: {
                ...node.data,
                domainInput: resolved.value,
              } satisfies DomainNodeData,
            };
          }
          if (node.data.kind === 'ipIntel' && resolved.kind === 'ipIntel') {
            return {
              ...node,
              data: {
                ...node.data,
                ipInput: resolved.value,
              } satisfies IpIntelNodeData,
            };
          }
          if (node.data.kind === 'crypto' && resolved.kind === 'crypto') {
            return {
              ...node,
              data: {
                ...node.data,
                address: resolved.value,
                network: resolved.cryptoNetwork ?? node.data.network,
              } satisfies CryptoNodeData,
            };
          }
          if (node.data.kind === 'phone' && resolved.kind === 'phone') {
            return {
              ...node,
              data: {
                ...node.data,
                phoneInput: resolved.value,
              } satisfies PhoneNodeData,
            };
          }
          return node;
        });

        pendingTextPipeTrigger = {
          targetId: targetNode.id,
          kind: targetKind,
        };
      }
    }

    let pendingEmailPipeTargetId: string | null = null;
    if (
      sourceNode &&
      sourceNode.data.kind === 'text' &&
      targetNode &&
      targetNode.data.kind === 'email'
    ) {
      const selectedEmail =
        sourceNode.data.selectedByCategory?.emails ??
        sourceNode.data.extracted?.emails?.[0];
      if (selectedEmail) {
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'email') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              mode: 'email',
              emailInput: selectedEmail,
            } satisfies EmailNodeData,
          };
        });
        pendingEmailPipeTargetId = targetNode.id;
      }
    }

    let pendingWhoisPipeTargetId: string | null = null;
    if (
      sourceNode &&
      sourceNode.data.kind === 'text' &&
      targetNode &&
      targetNode.data.kind === 'whois'
    ) {
      const resolvedDomain = resolveEntityForTargetKind({
        extracted: sourceNode.data.extracted,
        selectedByCategory: sourceNode.data.selectedByCategory,
        targetKind: 'domain',
      });
      if (resolvedDomain?.value) {
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'whois') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              domainInput: resolvedDomain.value,
            } satisfies WhoisNodeData,
          };
        });
        pendingWhoisPipeTargetId = targetNode.id;
      }
    }

    let pendingSearchPipeTrigger: {
      targetId: string;
      kind: 'domain' | 'web' | 'archive' | 'whois';
    } | null = null;

    if (
      sourceNode &&
      sourceNode.data.kind === 'search' &&
      targetNode &&
      (targetNode.data.kind === 'domain' ||
        targetNode.data.kind === 'web' ||
        targetNode.data.kind === 'archive' ||
        targetNode.data.kind === 'whois')
    ) {
      const firstUrl = sourceNode.data.results[0]?.url?.trim();
      if (firstUrl) {
        if (targetNode.data.kind === 'domain') {
          const domain = extractDomainFromSearchUrl(firstUrl);
          if (domain) {
            nextNodes = nextNodes.map((node) => {
              if (node.id !== targetNode.id || node.data.kind !== 'domain') {
                return node;
              }
              return {
                ...node,
                data: {
                  ...node.data,
                  domainInput: domain,
                } satisfies DomainNodeData,
              };
            });
            pendingSearchPipeTrigger = {
              targetId: targetNode.id,
              kind: 'domain',
            };
          }
        } else if (targetNode.data.kind === 'whois') {
          const domain = extractDomainFromSearchUrl(firstUrl);
          if (domain) {
            nextNodes = nextNodes.map((node) => {
              if (node.id !== targetNode.id || node.data.kind !== 'whois') {
                return node;
              }
              return {
                ...node,
                data: {
                  ...node.data,
                  domainInput: domain,
                } satisfies WhoisNodeData,
              };
            });
            pendingSearchPipeTrigger = {
              targetId: targetNode.id,
              kind: 'whois',
            };
          }
        } else if (targetNode.data.kind === 'web') {
          nextNodes = nextNodes.map((node) => {
            if (node.id !== targetNode.id || node.data.kind !== 'web') {
              return node;
            }
            return {
              ...node,
              data: {
                ...node.data,
                urlInput: firstUrl,
              } satisfies WebNodeData,
            };
          });
          pendingSearchPipeTrigger = {
            targetId: targetNode.id,
            kind: 'web',
          };
        } else if (targetNode.data.kind === 'archive') {
          nextNodes = nextNodes.map((node) => {
            if (node.id !== targetNode.id || node.data.kind !== 'archive') {
              return node;
            }
            return {
              ...node,
              data: {
                ...node.data,
                urlInput: firstUrl,
              } satisfies ArchiveNodeData,
            };
          });
          pendingSearchPipeTrigger = {
            targetId: targetNode.id,
            kind: 'archive',
          };
        }
      }
    }

    let pendingThreatPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'threatIntel') {
      let pipedIndicator: string | null = null;
      let pipedType: ThreatIndicatorType = 'ip';

      if (sourceNode.data.kind === 'ipIntel') {
        const candidate = (
          sourceNode.data.lastResult?.ip || sourceNode.data.ipInput
        ).trim();
        if (candidate && isValidIpv4Indicator(candidate)) {
          pipedIndicator = candidate;
          pipedType = 'ip';
        }
      } else if (sourceNode.data.kind === 'domain') {
        const candidate = (
          sourceNode.data.lastCheckedDomain || sourceNode.data.domainInput
        ).trim();
        if (candidate) {
          pipedIndicator = candidate;
          pipedType = 'domain';
        }
      } else if (sourceNode.data.kind === 'whois') {
        const candidate = (
          sourceNode.data.lastResult?.domain || sourceNode.data.domainInput
        ).trim();
        if (candidate) {
          pipedIndicator = candidate;
          pipedType = 'domain';
        }
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        const domain = firstUrl ? extractDomainFromSearchUrl(firstUrl) : null;
        if (domain) {
          pipedIndicator = domain;
          pipedType = 'domain';
        }
      } else if (sourceNode.data.kind === 'text') {
        const resolvedIp = resolveEntityForTargetKind({
          extracted: sourceNode.data.extracted,
          selectedByCategory: sourceNode.data.selectedByCategory,
          targetKind: 'ipIntel',
        });
        const resolvedDomain = resolveEntityForTargetKind({
          extracted: sourceNode.data.extracted,
          selectedByCategory: sourceNode.data.selectedByCategory,
          targetKind: 'domain',
        });
        if (resolvedIp?.value && isValidIpv4Indicator(resolvedIp.value)) {
          pipedIndicator = resolvedIp.value;
          pipedType = 'ip';
        } else if (resolvedDomain?.value) {
          pipedIndicator = resolvedDomain.value;
          pipedType = 'domain';
        }
      }

      if (pipedIndicator) {
        const finalIndicator = pipedIndicator;
        const finalType = pipedType;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'threatIntel') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              indicatorInput: finalIndicator,
              indicatorType: finalType,
            } satisfies ThreatIntelNodeData,
          };
        });
        pendingThreatPipeTargetId = targetNode.id;
      }
    }

    let pendingDocMetaPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'docMeta') {
      let pipedUrl: string | null = null;

      if (sourceNode.data.kind === 'search') {
        pipedUrl = pickDocumentUrlFromSearchResults(
          sourceNode.data.results.map((r) => r.url),
        );
      } else if (sourceNode.data.kind === 'web') {
        const candidate = (
          sourceNode.data.lastResult?.url || sourceNode.data.urlInput
        ).trim();
        if (candidate) pipedUrl = candidate;
      } else if (sourceNode.data.kind === 'text') {
        const selectedUrl = sourceNode.data.selectedByCategory?.urls;
        pipedUrl =
          selectedUrl ||
          pickDocumentUrlFromSearchResults(
            sourceNode.data.extracted?.urls ?? [],
          );
      }

      if (pipedUrl) {
        const finalUrl = pipedUrl;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'docMeta') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              urlInput: finalUrl,
            } satisfies DocMetaNodeData,
          };
        });
        pendingDocMetaPipeTargetId = targetNode.id;
      }
    }

    let pendingUrlTracePipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'urlTrace') {
      let pipedUrl: string | null = null;

      if (sourceNode.data.kind === 'text') {
        const selectedUrl = sourceNode.data.selectedByCategory?.urls;
        pipedUrl = selectedUrl || sourceNode.data.extracted?.urls?.[0] || null;
      } else if (sourceNode.data.kind === 'search') {
        pipedUrl = sourceNode.data.results[0]?.url?.trim() || null;
      } else if (sourceNode.data.kind === 'web') {
        pipedUrl =
          (sourceNode.data.lastResult?.url || sourceNode.data.urlInput).trim() ||
          null;
      }

      if (pipedUrl) {
        const finalUrl = pipedUrl;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'urlTrace') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              urlInput: finalUrl,
            } satisfies UrlTraceNodeData,
          };
        });
        pendingUrlTracePipeTargetId = targetNode.id;
      }
    }

    let pendingPastePipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'paste') {
      let pipedQuery: string | null = null;

      if (sourceNode.data.kind === 'text') {
        const selectedEmail = sourceNode.data.selectedByCategory?.emails;
        const selectedDomain = sourceNode.data.selectedByCategory?.domains;
        const selectedIp = sourceNode.data.selectedByCategory?.ips;
        pipedQuery =
          selectedEmail ||
          sourceNode.data.extracted?.emails?.[0] ||
          selectedDomain ||
          sourceNode.data.extracted?.domains?.[0] ||
          selectedIp ||
          sourceNode.data.extracted?.ips?.[0] ||
          null;
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        const domain = firstUrl ? extractDomainFromSearchUrl(firstUrl) : null;
        pipedQuery =
          domain ||
          sourceNode.data.lastCheckedQuery?.trim() ||
          sourceNode.data.query.trim() ||
          null;
      } else if (sourceNode.data.kind === 'domain') {
        pipedQuery =
          (
            sourceNode.data.lastCheckedDomain || sourceNode.data.domainInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'ipIntel') {
        pipedQuery =
          (sourceNode.data.lastResult?.ip || sourceNode.data.ipInput).trim() ||
          null;
      } else if (sourceNode.data.kind === 'email') {
        pipedQuery =
          (
            sourceNode.data.lastResult?.email || sourceNode.data.emailInput
          ).trim() || null;
      }

      if (pipedQuery) {
        const finalQuery = pipedQuery;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'paste') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              queryInput: finalQuery,
            } satisfies PasteNodeData,
          };
        });
        pendingPastePipeTargetId = targetNode.id;
      }
    }

    let pendingFaviconPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'favicon') {
      let pipedDomain: string | null = null;

      if (sourceNode.data.kind === 'text') {
        const resolved = resolveEntityForTargetKind({
          extracted: sourceNode.data.extracted,
          selectedByCategory: sourceNode.data.selectedByCategory,
          targetKind: 'domain',
        });
        pipedDomain = resolved?.value ?? null;
      } else if (sourceNode.data.kind === 'domain') {
        pipedDomain =
          (
            sourceNode.data.lastCheckedDomain || sourceNode.data.domainInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'whois') {
        pipedDomain =
          (
            sourceNode.data.lastResult?.domain || sourceNode.data.domainInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'web') {
        const rawUrl = (
          sourceNode.data.lastResult?.url || sourceNode.data.urlInput
        ).trim();
        pipedDomain = rawUrl ? extractDomainFromSearchUrl(rawUrl) : null;
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        pipedDomain = firstUrl ? extractDomainFromSearchUrl(firstUrl) : null;
      }

      if (pipedDomain) {
        const finalDomain = pipedDomain;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'favicon') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              domainInput: finalDomain,
            } satisfies FaviconNodeData,
          };
        });
        pendingFaviconPipeTargetId = targetNode.id;
      }
    }

    if (
      sourceNode &&
      sourceNode.data.kind === 'favicon' &&
      sourceNode.data.lastResult &&
      targetNode &&
      targetNode.data.kind === 'shodan'
    ) {
      const shodanQuery = `http.favicon.hash:${sourceNode.data.lastResult.hash}`;
      nextNodes = nextNodes.map((node) => {
        if (node.id !== targetNode.id || node.data.kind !== 'shodan') {
          return node;
        }
        return {
          ...node,
          data: {
            ...node.data,
            queryInput: shodanQuery,
          } satisfies ShodanNodeData,
        };
      });
    }

    let pendingTakeoverPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'takeover') {
      let pipedSubdomain: string | null = null;

      if (sourceNode.data.kind === 'domain') {
        pipedSubdomain =
          sourceNode.data.subdomains[0]?.trim() ||
          sourceNode.data.lastCheckedDomain?.trim() ||
          sourceNode.data.domainInput.trim() ||
          null;
      } else if (sourceNode.data.kind === 'text') {
        const resolved = resolveEntityForTargetKind({
          extracted: sourceNode.data.extracted,
          selectedByCategory: sourceNode.data.selectedByCategory,
          targetKind: 'domain',
        });
        pipedSubdomain = resolved?.value ?? null;
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        pipedSubdomain = firstUrl ? extractDomainFromSearchUrl(firstUrl) : null;
      } else if (sourceNode.data.kind === 'web') {
        const rawUrl = (
          sourceNode.data.lastResult?.url || sourceNode.data.urlInput
        ).trim();
        pipedSubdomain = rawUrl ? extractDomainFromSearchUrl(rawUrl) : null;
      } else if (sourceNode.data.kind === 'whois') {
        pipedSubdomain =
          (
            sourceNode.data.lastResult?.domain || sourceNode.data.domainInput
          ).trim() || null;
      }

      if (pipedSubdomain) {
        const finalSubdomain = pipedSubdomain;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'takeover') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              subdomainInput: finalSubdomain,
            } satisfies TakeoverNodeData,
          };
        });
        pendingTakeoverPipeTargetId = targetNode.id;
      }
    }

    let pendingCvePipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'cve') {
      let pipedQuery: string | null = null;

      if (sourceNode.data.kind === 'web' && sourceNode.data.lastResult) {
        const headers = sourceNode.data.lastResult.headers ?? {};
        const serverHeader = headers['server'] || headers['Server'] || '';
        const poweredBy =
          headers['x-powered-by'] || headers['X-Powered-By'] || '';
        const firstTech = sourceNode.data.lastResult.technologies[0]?.name || '';
        const rawCandidate =
          (serverHeader.includes('/') ? serverHeader : '') ||
          (poweredBy.includes('/') ? poweredBy : '') ||
          firstTech ||
          serverHeader ||
          poweredBy;
        if (rawCandidate.trim()) {
          pipedQuery = rawCandidate.trim().replace(/\//g, ' ').slice(0, 120);
        }
      } else if (sourceNode.data.kind === 'shodan') {
        const firstHost = sourceNode.data.results[0];
        const firstProduct = firstHost?.product?.trim() || '';
        pipedQuery =
          firstProduct ||
          sourceNode.data.lastQuery?.trim() ||
          sourceNode.data.queryInput.trim() ||
          null;
      }

      if (pipedQuery) {
        const finalQuery = pipedQuery;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'cve') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              queryInput: finalQuery,
            } satisfies CveNodeData,
          };
        });
        pendingCvePipeTargetId = targetNode.id;
      }
    }

    let pendingS3PipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 's3') {
      let pipedTarget: string | null = null;

      if (sourceNode.data.kind === 'domain') {
        pipedTarget =
          (
            sourceNode.data.lastCheckedDomain || sourceNode.data.domainInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'text') {
        const resolved = resolveEntityForTargetKind({
          extracted: sourceNode.data.extracted,
          selectedByCategory: sourceNode.data.selectedByCategory,
          targetKind: 'domain',
        });
        pipedTarget = resolved?.value ?? null;
      } else if (sourceNode.data.kind === 'whois') {
        pipedTarget =
          (
            sourceNode.data.lastResult?.domain || sourceNode.data.domainInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'web') {
        const rawUrl = (
          sourceNode.data.lastResult?.url || sourceNode.data.urlInput
        ).trim();
        pipedTarget = rawUrl ? extractDomainFromSearchUrl(rawUrl) : null;
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        pipedTarget = firstUrl ? extractDomainFromSearchUrl(firstUrl) : null;
      }

      if (pipedTarget) {
        const finalTarget = pipedTarget;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 's3') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              targetInput: finalTarget,
            } satisfies S3NodeData,
          };
        });
        pendingS3PipeTargetId = targetNode.id;
      }
    }

    let pendingTwitterPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'twitter') {
      let pipedUsername: string | null = null;

      if (sourceNode.data.kind === 'identity') {
        const raw = (
          sourceNode.data.lastCheckedQuery || sourceNode.data.query
        ).trim();
        const candidate = raw.includes('@') && raw.indexOf('@') > 0
          ? raw.split('@')[0]
          : raw;
        const checked = sanitizeTwitterUsername(candidate);
        if (checked.valid) pipedUsername = checked.username;
      } else if (sourceNode.data.kind === 'text') {
        const rawText = sourceNode.data.rawText || '';
        const xUrlMatch = rawText.match(
          /https?:\/\/(?:www\.|mobile\.)?(?:twitter\.com|x\.com)\/([a-zA-Z0-9_]{1,15})\b/i,
        );
        const mentionMatch = rawText.match(/(?:^|\s)@([a-zA-Z0-9_]{1,15})\b/);
        const emailVal =
          sourceNode.data.selectedByCategory?.emails ??
          sourceNode.data.extracted?.emails?.[0];
        const candidate =
          xUrlMatch?.[1] ||
          mentionMatch?.[1] ||
          (emailVal ? emailVal.split('@')[0] : '');
        const checked = sanitizeTwitterUsername(candidate);
        if (checked.valid) pipedUsername = checked.username;
      } else if (sourceNode.data.kind === 'social') {
        const raw =
          sourceNode.data.lastResult?.profile.username ||
          sourceNode.data.usernameInput;
        const checked = sanitizeTwitterUsername(raw);
        if (checked.valid) pipedUsername = checked.username;
      } else if (sourceNode.data.kind === 'bluesky') {
        const raw = (
          sourceNode.data.lastResult?.profile.handle ||
          sourceNode.data.handleInput
        ).split('.')[0];
        const checked = sanitizeTwitterUsername(raw);
        if (checked.valid) pipedUsername = checked.username;
      }

      if (pipedUsername) {
        const finalUser = pipedUsername;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'twitter') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              usernameInput: finalUser,
            } satisfies TwitterNodeData,
          };
        });
        pendingTwitterPipeTargetId = targetNode.id;
      }
    }

    let pendingUrlhausPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'urlhaus') {
      let pipedQuery: string | null = null;
      let pipedType: UrlhausQueryType | null = null;

      if (sourceNode.data.kind === 'ipIntel') {
        const rawIp = (
          sourceNode.data.lastResult?.ip || sourceNode.data.ipInput
        ).trim();
        if (rawIp) {
          pipedQuery = rawIp;
          pipedType = 'host';
        }
      } else if (sourceNode.data.kind === 'domain') {
        const rawDomain = (
          sourceNode.data.lastCheckedDomain || sourceNode.data.domainInput
        ).trim();
        if (rawDomain) {
          pipedQuery = rawDomain;
          pipedType = 'host';
        }
      } else if (sourceNode.data.kind === 'urlTrace') {
        const rawUrl = (
          sourceNode.data.lastResult?.finalUrl ||
          sourceNode.data.lastResult?.originalUrl ||
          sourceNode.data.urlInput
        ).trim();
        if (rawUrl) {
          pipedQuery = rawUrl;
          pipedType = 'url';
        }
      } else if (sourceNode.data.kind === 'text') {
        const selectedUrl = sourceNode.data.selectedByCategory?.urls;
        const firstUrl = selectedUrl || sourceNode.data.extracted?.urls?.[0];
        if (firstUrl) {
          pipedQuery = firstUrl;
          pipedType = 'url';
        } else {
          const selectedDomain = sourceNode.data.selectedByCategory?.domains;
          const firstDomain =
            selectedDomain || sourceNode.data.extracted?.domains?.[0];
          const selectedIp = sourceNode.data.selectedByCategory?.ips;
          const firstIp = selectedIp || sourceNode.data.extracted?.ips?.[0];
          const candidateHost = firstDomain || firstIp || null;
          if (candidateHost) {
            pipedQuery = candidateHost;
            pipedType = 'host';
          }
        }
      } else if (sourceNode.data.kind === 'web') {
        const rawUrl = (
          sourceNode.data.lastResult?.url || sourceNode.data.urlInput
        ).trim();
        if (rawUrl) {
          pipedQuery = rawUrl;
          pipedType = 'url';
        }
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        if (firstUrl) {
          pipedQuery = firstUrl;
          pipedType = 'url';
        }
      } else if (sourceNode.data.kind === 'threatIntel') {
        const rawHost = (
          sourceNode.data.lastResult?.indicator ||
          sourceNode.data.indicatorInput
        ).trim();
        if (rawHost) {
          pipedQuery = rawHost;
          pipedType = 'host';
        }
      }

      if (pipedQuery && pipedType) {
        const finalQuery = pipedQuery;
        const finalType = pipedType;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'urlhaus') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              queryInput: finalQuery,
              queryType: finalType,
            } satisfies UrlhausNodeData,
          };
        });
        pendingUrlhausPipeTargetId = targetNode.id;
      }
    }

    let pendingVtRepPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'vtRep') {
      let pipedTarget: string | null = null;
      let pipedType: VtTargetType | null = null;

      if (sourceNode.data.kind === 'domain') {
        const raw = (
          sourceNode.data.lastCheckedDomain || sourceNode.data.domainInput
        ).trim();
        if (raw) {
          pipedTarget = raw;
          pipedType = 'domain';
        }
      } else if (sourceNode.data.kind === 'ipIntel') {
        const raw = (
          sourceNode.data.lastResult?.ip || sourceNode.data.ipInput
        ).trim();
        if (raw) {
          pipedTarget = raw;
          pipedType = 'ip';
        }
      } else if (sourceNode.data.kind === 'urlTrace') {
        const rawUrl = (
          sourceNode.data.lastResult?.finalUrl ||
          sourceNode.data.lastResult?.originalUrl ||
          sourceNode.data.urlInput
        ).trim();
        if (rawUrl) {
          const host = extractDomainFromSearchUrl(rawUrl) || rawUrl;
          pipedTarget = host;
          pipedType = isValidVtIpv4(host) ? 'ip' : 'domain';
        }
      } else if (sourceNode.data.kind === 'text') {
        const selectedDomain = sourceNode.data.selectedByCategory?.domains;
        const firstDomain =
          selectedDomain || sourceNode.data.extracted?.domains?.[0];
        const selectedIp = sourceNode.data.selectedByCategory?.ips;
        const firstIp = selectedIp || sourceNode.data.extracted?.ips?.[0];
        const selectedUrl = sourceNode.data.selectedByCategory?.urls;
        const firstUrl = selectedUrl || sourceNode.data.extracted?.urls?.[0];
        if (firstDomain) {
          pipedTarget = firstDomain;
          pipedType = 'domain';
        } else if (firstIp) {
          pipedTarget = firstIp;
          pipedType = 'ip';
        } else if (firstUrl) {
          const host = extractDomainFromSearchUrl(firstUrl);
          if (host) {
            pipedTarget = host;
            pipedType = isValidVtIpv4(host) ? 'ip' : 'domain';
          }
        }
      } else if (sourceNode.data.kind === 'whois') {
        const raw = (
          sourceNode.data.lastResult?.domain || sourceNode.data.domainInput
        ).trim();
        if (raw) {
          pipedTarget = raw;
          pipedType = 'domain';
        }
      } else if (sourceNode.data.kind === 'web') {
        const rawUrl = (
          sourceNode.data.lastResult?.url || sourceNode.data.urlInput
        ).trim();
        const host = rawUrl ? extractDomainFromSearchUrl(rawUrl) : null;
        if (host) {
          pipedTarget = host;
          pipedType = isValidVtIpv4(host) ? 'ip' : 'domain';
        }
      } else if (sourceNode.data.kind === 'search') {
        const firstUrl = sourceNode.data.results[0]?.url?.trim();
        const host = firstUrl ? extractDomainFromSearchUrl(firstUrl) : null;
        if (host) {
          pipedTarget = host;
          pipedType = isValidVtIpv4(host) ? 'ip' : 'domain';
        }
      } else if (sourceNode.data.kind === 'threatIntel') {
        const raw = (
          sourceNode.data.lastResult?.indicator ||
          sourceNode.data.indicatorInput
        ).trim();
        if (raw) {
          pipedTarget = raw;
          pipedType = isValidVtIpv4(raw) ? 'ip' : 'domain';
        }
      } else if (sourceNode.data.kind === 'urlhaus') {
        const raw = (
          sourceNode.data.lastResult?.query || sourceNode.data.queryInput
        ).trim();
        const host = raw ? extractDomainFromSearchUrl(raw) || raw : null;
        if (host) {
          pipedTarget = host;
          pipedType = isValidVtIpv4(host) ? 'ip' : 'domain';
        }
      }

      if (pipedTarget && pipedType) {
        const finalTarget = pipedTarget;
        const finalType = pipedType;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'vtRep') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              targetInput: finalTarget,
              targetType: finalType,
            } satisfies VtRepNodeData,
          };
        });
        pendingVtRepPipeTargetId = targetNode.id;
      }
    }

    let pendingBikroyPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'bikroy') {
      let pipedQuery: string | null = null;

      if (sourceNode.data.kind === 'phone') {
        pipedQuery =
          (
            sourceNode.data.lastResult?.national ||
            sourceNode.data.lastResult?.e164 ||
            sourceNode.data.phoneInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'text') {
        const selectedPhone = sourceNode.data.selectedByCategory?.phones;
        const firstPhone =
          selectedPhone || sourceNode.data.extracted?.phones?.[0];
        if (firstPhone) {
          pipedQuery = firstPhone;
        } else {
          const emailVal =
            sourceNode.data.selectedByCategory?.emails ||
            sourceNode.data.extracted?.emails?.[0];
          pipedQuery = emailVal ? emailVal.split('@')[0] : null;
        }
      } else if (sourceNode.data.kind === 'identity') {
        pipedQuery =
          (sourceNode.data.lastCheckedQuery || sourceNode.data.query).trim() ||
          null;
      } else if (sourceNode.data.kind === 'search') {
        pipedQuery =
          (sourceNode.data.lastCheckedQuery || sourceNode.data.query).trim() ||
          null;
      }

      if (pipedQuery) {
        const finalQuery = pipedQuery;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'bikroy') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              queryInput: finalQuery,
            } satisfies BikroyNodeData,
          };
        });
        pendingBikroyPipeTargetId = targetNode.id;
      }
    }

    let pendingBdjobsPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'bdjobs') {
      let pipedQuery: string | null = null;

      if (sourceNode.data.kind === 'email') {
        pipedQuery =
          (
            sourceNode.data.lastResult?.email ||
            sourceNode.data.emailInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'identity') {
        pipedQuery =
          (sourceNode.data.lastCheckedQuery || sourceNode.data.query).trim() ||
          null;
      } else if (sourceNode.data.kind === 'text') {
        const selectedEmail =
          sourceNode.data.selectedByCategory?.emails ||
          sourceNode.data.extracted?.emails?.[0];
        const selectedDomain =
          sourceNode.data.selectedByCategory?.domains ||
          sourceNode.data.extracted?.domains?.[0];
        if (selectedEmail) {
          pipedQuery = selectedEmail;
        } else if (selectedDomain) {
          pipedQuery = selectedDomain;
        } else if (sourceNode.data.rawText.trim()) {
          pipedQuery = sourceNode.data.rawText.trim().split(/\r?\n/)[0].slice(0, 80);
        }
      } else if (sourceNode.data.kind === 'domain') {
        pipedQuery =
          (
            sourceNode.data.lastCheckedDomain ||
            sourceNode.data.domainInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'search') {
        pipedQuery =
          (sourceNode.data.lastCheckedQuery || sourceNode.data.query).trim() ||
          null;
      }

      if (pipedQuery) {
        const finalQuery = pipedQuery;
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'bdjobs') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              queryInput: finalQuery,
            } satisfies BdjobsNodeData,
          };
        });
        pendingBdjobsPipeTargetId = targetNode.id;
      }
    }

    let pendingTelegramGlobalPipeTargetId: string | null = null;
    if (sourceNode && targetNode && targetNode.data.kind === 'telegramGlobal') {
      let pipedQuery: string | null = null;

      if (sourceNode.data.kind === 'phone') {
        pipedQuery =
          (
            sourceNode.data.lastResult?.e164 ||
            sourceNode.data.lastResult?.national ||
            sourceNode.data.phoneInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'identity') {
        pipedQuery =
          (sourceNode.data.lastCheckedQuery || sourceNode.data.query).trim() ||
          null;
      } else if (sourceNode.data.kind === 'text') {
        const selectedPhone =
          sourceNode.data.selectedByCategory?.phones ||
          sourceNode.data.extracted?.phones?.[0];
        const selectedEmail =
          sourceNode.data.selectedByCategory?.emails ||
          sourceNode.data.extracted?.emails?.[0];
        const selectedDomain =
          sourceNode.data.selectedByCategory?.domains ||
          sourceNode.data.extracted?.domains?.[0];
        if (selectedPhone) {
          pipedQuery = selectedPhone;
        } else if (selectedEmail) {
          pipedQuery = selectedEmail;
        } else if (selectedDomain) {
          pipedQuery = selectedDomain;
        } else if (sourceNode.data.rawText.trim()) {
          pipedQuery = sourceNode.data.rawText
            .trim()
            .split(/\r?\n/)[0]
            .slice(0, 80);
        }
      } else if (sourceNode.data.kind === 'email') {
        pipedQuery =
          (
            sourceNode.data.lastResult?.email ||
            sourceNode.data.emailInput
          ).trim() || null;
      } else if (sourceNode.data.kind === 'search') {
        pipedQuery =
          (sourceNode.data.lastCheckedQuery || sourceNode.data.query).trim() ||
          null;
      }

      if (pipedQuery) {
        const finalQuery = pipedQuery;
        nextNodes = nextNodes.map((node) => {
          if (
            node.id !== targetNode.id ||
            node.data.kind !== 'telegramGlobal'
          ) {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              queryInput: finalQuery,
            } satisfies TelegramGlobalNodeData,
          };
        });
        const creds = readTelegramCredentialsFromStorage();
        if (creds.apiId && creds.apiHash && creds.session) {
          pendingTelegramGlobalPipeTargetId = targetNode.id;
        }
      }
    }

    if (sourceNode && targetNode && targetNode.data.kind === 'overpass') {
      let pipedFeaturesJson: string | null = null;
      let pipedCountryHint: string | null = null;

      if (sourceNode.data.kind === 'geoIntel') {
        const feats = sourceNode.data.features ?? [];
        const hint = sourceNode.data.countryHint ?? null;
        if (sourceNode.data.rawGeoJson?.trim()) {
          pipedFeaturesJson = sourceNode.data.rawGeoJson;
          pipedCountryHint = hint;
        } else if (feats.length > 0 || hint) {
          pipedFeaturesJson = JSON.stringify(
            { features: feats, country_hint: hint },
            null,
            2,
          );
          pipedCountryHint = hint;
        } else if (sourceNode.data.clues.length > 0) {
          const fallbackFeats = sourceNode.data.clues
            .map((c) => c.observation)
            .slice(0, 5);
          pipedFeaturesJson = JSON.stringify(
            { features: fallbackFeats, country_hint: null },
            null,
            2,
          );
        }
      } else if (sourceNode.data.kind === 'text') {
        if (sourceNode.data.rawText.trim()) {
          pipedFeaturesJson = sourceNode.data.rawText.trim();
        }
      } else if (sourceNode.data.kind === 'chat') {
        const lastAssistant = [...sourceNode.data.messages]
          .reverse()
          .find((m) => m.role === 'assistant');
        if (lastAssistant?.content.trim()) {
          pipedFeaturesJson = lastAssistant.content.trim();
        }
      }

      if (pipedFeaturesJson) {
        const finalFeaturesInput = pipedFeaturesJson;
        const presetBbox = resolveCountryPresetBbox(pipedCountryHint);
        const defaultBboxStr = formatBoundingBoxText(DEFAULT_DHAKA_BBOX);
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'overpass') {
            return node;
          }
          const shouldUpdateBbox =
            presetBbox &&
            (!node.data.bboxInput.trim() ||
              node.data.bboxInput.trim() === defaultBboxStr);
          return {
            ...node,
            data: {
              ...node.data,
              featuresInput: finalFeaturesInput,
              ...(pipedCountryHint ? { countryHint: pipedCountryHint } : {}),
              ...(shouldUpdateBbox
                ? { bboxInput: formatBoundingBoxText(presetBbox) }
                : {}),
            } satisfies OverpassNodeData,
          };
        });
      }
    }

    // OverpassNode -> GeoNode auto-piping (pipes first candidate pin lat/lon)
    let pendingGeoFromOverpassId: string | null = null;
    if (
      sourceNode &&
      targetNode &&
      sourceNode.data.kind === 'overpass' &&
      targetNode.data.kind === 'geo'
    ) {
      const firstPin = sourceNode.data.results[0];
      if (firstPin) {
        nextNodes = nextNodes.map((node) => {
          if (node.id !== targetNode.id || node.data.kind !== 'geo') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              latInput: String(firstPin.lat),
              lonInput: String(firstPin.lon),
            } satisfies GeoNodeData,
          };
        });
        pendingGeoFromOverpassId = targetNode.id;
      }
    }

    set({
      nodes: nextNodes,
      edges: nextEdges,
      chatContextMap: computeChatContextMap(nextNodes, nextEdges),
    });

    if (pendingGeoFromOverpassId) {
      void get().runGeoLocateForNode(pendingGeoFromOverpassId);
    }

    if (pendingTelegramGlobalPipeTargetId) {
      void get().runTelegramGlobalSearchForNode(
        pendingTelegramGlobalPipeTargetId,
      );
    }

    if (pendingBdjobsPipeTargetId) {
      void get().runBdjobsSearchForNode(pendingBdjobsPipeTargetId);
    }

    if (pendingBikroyPipeTargetId) {
      void get().runBikroySearchForNode(pendingBikroyPipeTargetId);
    }

    if (pendingVtRepPipeTargetId) {
      void get().runVtRepForNode(pendingVtRepPipeTargetId);
    }

    if (pendingUrlhausPipeTargetId) {
      void get().runUrlhausIntelForNode(pendingUrlhausPipeTargetId);
    }

    if (pendingTwitterPipeTargetId) {
      void get().runTwitterIntelForNode(pendingTwitterPipeTargetId);
    }

    if (pendingS3PipeTargetId) {
      void get().runS3ScanForNode(pendingS3PipeTargetId);
    }

    if (pendingCvePipeTargetId) {
      void get().runCveSearchForNode(pendingCvePipeTargetId);
    }

    if (pendingTakeoverPipeTargetId) {
      void get().runTakeoverCheckForNode(pendingTakeoverPipeTargetId);
    }

    if (pendingFaviconPipeTargetId) {
      void get().runFaviconHashForNode(pendingFaviconPipeTargetId);
    }

    if (pendingPastePipeTargetId) {
      void get().runPasteSearchForNode(pendingPastePipeTargetId);
    }

    if (pendingUrlTracePipeTargetId) {
      void get().runUrlTraceForNode(pendingUrlTracePipeTargetId);
    }

    if (pendingDocMetaPipeTargetId) {
      void get().runDocMetaForNode(pendingDocMetaPipeTargetId);
    }

    if (pendingThreatPipeTargetId) {
      void get().runThreatIntelForNode(pendingThreatPipeTargetId);
    }

    if (pendingWhoisPipeTargetId) {
      void get().runWhoisLookupForNode(pendingWhoisPipeTargetId);
    }

    if (pendingSearchPipeTrigger) {
      const { targetId, kind } = pendingSearchPipeTrigger;
      if (kind === 'domain') {
        void get().runDomainReconForNode(targetId);
      } else if (kind === 'whois') {
        void get().runWhoisLookupForNode(targetId);
      } else if (kind === 'web') {
        void get().runWebReconForNode(targetId);
      } else if (kind === 'archive') {
        void get().runArchiveForNode(targetId);
      }
    }

    if (pendingEmailPipeTargetId) {
      void get().runEmailIntelForNode(pendingEmailPipeTargetId);
    }

    if (pendingTextPipeTrigger) {
      const { targetId, kind } = pendingTextPipeTrigger;
      if (kind === 'identity') {
        void get().runIdentitySearchForNode(targetId);
      } else if (kind === 'domain') {
        void get().runDomainReconForNode(targetId);
      } else if (kind === 'ipIntel') {
        void get().runIpIntelForNode(targetId);
      } else if (kind === 'crypto') {
        void get().runCryptoReconForNode(targetId);
      } else if (kind === 'phone') {
        void get().runPhoneIntelForNode(targetId);
      }
    }
  },

  deleteEdge: (edgeId) => {
    set((state) => {
      const nextEdges = state.edges.filter((edge) => edge.id !== edgeId);
      return {
        edges: nextEdges,
        chatContextMap: computeChatContextMap(state.nodes, nextEdges),
      };
    });
  },

  deployNode: (nodeType, position) => {
    set((state) => {
      const index = state.nodeCounter;
      const newNode = createOsintNode({
        nodeType,
        index,
        existingNodes: state.nodes,
        position,
      });
      const nextNodes = [...state.nodes, newNode];
      return {
        nodes: nextNodes,
        nodeCounter: index + 1,
        chatContextMap: computeChatContextMap(nextNodes, state.edges),
      };
    });
  },

  addImageNode: (position) => {
    get().deployNode('imageNode', position);
  },

  addChatNode: (position) => {
    get().deployNode('chatNode', position);
  },

  addResultNode: (position) => {
    get().deployNode('resultNode', position);
  },

  addOcrNode: (position) => {
    get().deployNode('ocrNode', position);
  },

  addExifNode: (position) => {
    get().deployNode('exifNode', position);
  },

  addEnhanceNode: (position) => {
    get().deployNode('enhanceNode', position);
  },

  addMapNode: (position) => {
    get().deployNode('mapNode', position);
  },

  addReverseSearchNode: (position) => {
    get().deployNode('reverseSearchNode', position);
  },

  addFaceNode: (position) => {
    get().deployNode('faceNode', position);
  },

  addVideoNode: (position) => {
    get().deployNode('videoNode', position);
  },

  addDorkNode: (position) => {
    get().deployNode('dorkNode', position);
  },

  addForensicsNode: (position) => {
    get().deployNode('forensicsNode', position);
  },

  addGeoSpyNode: (position) => {
    get().deployNode('geoSpyNode', position);
  },

  addGeoIntelNode: (position) => {
    get().deployNode('geoIntelNode', position);
  },

  addPivotNode: (position) => {
    get().deployNode('pivotNode', position);
  },

  addDopplerNode: (position) => {
    get().deployNode('dopplerNode', position);
  },

  addSuspectNode: (position) => {
    get().deployNode('suspectNode', position);
  },

  addArchiveNode: (position) => {
    get().deployNode('archiveNode', position);
  },

  addIdentityNode: (position) => {
    get().deployNode('identityNode', position);
  },

  addDomainNode: (position) => {
    get().deployNode('domainNode', position);
  },

  addBreachNode: (position) => {
    get().deployNode('breachNode', position);
  },

  addCryptoNode: (position) => {
    get().deployNode('cryptoNode', position);
  },

  addWebNode: (position) => {
    get().deployNode('webNode', position);
  },

  addIpIntelNode: (position) => {
    get().deployNode('ipIntelNode', position);
  },

  addPhoneNode: (position) => {
    get().deployNode('phoneNode', position);
  },

  addCodeNode: (position) => {
    get().deployNode('codeNode', position);
  },

  addGeoNode: (position) => {
    get().deployNode('geoNode', position);
  },

  addTextNode: (position) => {
    get().deployNode('textNode', position);
  },

  addReportNode: (position) => {
    get().deployNode('reportNode', position);
  },

  addSocialNode: (position) => {
    get().deployNode('socialNode', position);
  },

  addBlueskyNode: (position) => {
    get().deployNode('blueskyNode', position);
  },

  addEmailNode: (position) => {
    get().deployNode('emailNode', position);
  },

  addSearchNode: (position) => {
    get().deployNode('searchNode', position);
  },

  addWhoisNode: (position) => {
    get().deployNode('whoisNode', position);
  },

  addThreatIntelNode: (position) => {
    get().deployNode('threatIntelNode', position);
  },

  addDocMetaNode: (position) => {
    get().deployNode('docMetaNode', position);
  },

  addUrlTraceNode: (position) => {
    get().deployNode('urlTraceNode', position);
  },

  addPasteNode: (position) => {
    get().deployNode('pasteNode', position);
  },

  addFaviconNode: (position) => {
    get().deployNode('faviconNode', position);
  },

  addTakeoverNode: (position) => {
    get().deployNode('takeoverNode', position);
  },

  addCveNode: (position) => {
    get().deployNode('cveNode', position);
  },

  addS3Node: (position) => {
    get().deployNode('s3Node', position);
  },

  addTwitterNode: (position) => {
    get().deployNode('twitterNode', position);
  },

  addUrlhausNode: (position) => {
    get().deployNode('urlhausNode', position);
  },

  addVtRepNode: (position) => {
    get().deployNode('vtRepNode', position);
  },

  addMapperNode: (position) => {
    get().deployNode('mapperNode', position);
  },

  addCaseMetaNode: (position) => {
    get().deployNode('caseMetaNode', position);
  },

  addBikroyNode: (position) => {
    get().deployNode('bikroyNode', position);
  },

  addBdjobsNode: (position) => {
    get().deployNode('bdjobsNode', position);
  },

  addTelegramGlobalNode: (position) => {
    get().deployNode('telegramGlobalNode', position);
  },

  addOverpassNode: (position) => {
    get().deployNode('overpassNode', position);
  },

  updateImageNodeTitle: (nodeId, title) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'image') return node;
        return {
          ...node,
          data: {
            ...node.data,
            title,
          } satisfies ImageNodeData,
        };
      }),
    }));
  },

  updateImageNodeImage: (nodeId, imageUrl, sourceLabel) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'image') return node;
        return {
          ...node,
          data: {
            ...node.data,
            imageUrl,
            sourceLabel: sourceLabel ?? node.data.sourceLabel,
            metadata: null,
            metaSignature: null,
            reverseSearchResults: [],
            aiAnalysis: null,
            aiModelUsed: null,
          } satisfies ImageNodeData,
        };
      }),
    }));
  },

  updateImageNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'image') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ImageNodeData,
        };
      }),
    }));
  },

  updateCropNodeTitle: (nodeId, title) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'crop') return node;
        return {
          ...node,
          data: {
            ...node.data,
            title,
          } satisfies CropNodeData,
        };
      }),
    }));
  },

  updateChatNodeTitle: (nodeId, title) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'chat') return node;
        return {
          ...node,
          data: {
            ...node.data,
            title,
          } satisfies ChatNodeData,
        };
      }),
    }));
  },

  updateChatNodeDraftPrompt: (nodeId, draftPrompt) => {
    set((state) => ({
      chatNodeErrors: state.chatNodeErrors[nodeId]
        ? { ...state.chatNodeErrors, [nodeId]: null }
        : state.chatNodeErrors,
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'chat') return node;
        return {
          ...node,
          data: {
            ...node.data,
            draftPrompt,
          } satisfies ChatNodeData,
        };
      }),
    }));
  },

  updateOcrNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'ocr') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies OcrNodeData,
        };
      }),
    }));
  },

  updateExifNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'exif') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ExifNodeData,
        };
      }),
    }));
  },

  updateEnhanceNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'enhance') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies EnhanceNodeData,
        };
      }),
    }));
  },

  updateFaceNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'face') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies FaceNodeData,
        };
      }),
    }));
  },

  updateVideoNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'video') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies VideoNodeData,
        };
      }),
    }));
  },

  updateDorkNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'dork') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies DorkNodeData,
        };
      }),
    }));
  },

  updateForensicsNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'forensics') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ForensicsNodeData,
        };
      }),
    }));
  },

  setForensicsNodeViewMode: (nodeId, viewMode) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'forensics') return node;
        return {
          ...node,
          data: {
            ...node.data,
            viewMode,
          } satisfies ForensicsNodeData,
        };
      }),
    }));
  },

  updateGeoSpyNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'geoSpy') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies GeoSpyNodeData,
        };
      }),
    }));
  },

  setGeoSpyApiKey: (nodeId, apiKey) => {
    set((state) => ({
      geoSpyApiKeys: {
        ...state.geoSpyApiKeys,
        [nodeId]: apiKey,
      },
    }));
  },

  updateGeoIntelNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'geoIntel') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies GeoIntelNodeData,
        };
      }),
    }));
  },

  updatePivotNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'pivot') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies PivotNodeData,
        };
      }),
    }));
  },

  updateDopplerNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'doppler') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies DopplerNodeData,
        };
      }),
    }));
  },

  updateSuspectNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'suspect') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies SuspectNodeData,
        };
      }),
      ...(patch.suspectImageUrl !== undefined
        ? {
            suspectImageUrls: {
              ...state.suspectImageUrls,
              [nodeId]: patch.suspectImageUrl,
            },
          }
        : {}),
    }));
  },

  updateShodanNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'shodan') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ShodanNodeData,
        };
      }),
    }));
  },

  updateArchiveNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'archive') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ArchiveNodeData,
        };
      }),
    }));
  },

  updateIdentityNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'identity') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies IdentityNodeData,
        };
      }),
    }));
  },

  updateDomainNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'domain') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies DomainNodeData,
        };
      }),
    }));
  },

  updateBreachNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'breach') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies BreachNodeData,
        };
      }),
    }));
  },

  updateCryptoNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'crypto') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies CryptoNodeData,
        };
      }),
    }));
  },

  updateWebNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'web') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies WebNodeData,
        };
      }),
    }));
  },

  updateIpIntelNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'ipIntel') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies IpIntelNodeData,
        };
      }),
    }));
  },

  updatePhoneNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'phone') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies PhoneNodeData,
        };
      }),
    }));
  },

  updateCodeNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'code') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies CodeNodeData,
        };
      }),
    }));
  },

  updateGeoNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'geo') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies GeoNodeData,
        };
      }),
    }));
  },

  updateTextNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'text') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies TextNodeData,
        };
      }),
    }));
  },

  updateReportNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'report') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ReportNodeData,
        };
      }),
    }));
  },

  updateSocialNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'social') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies SocialNodeData,
        };
      }),
    }));
  },

  updateBlueskyNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'bluesky') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies BlueskyNodeData,
        };
      }),
    }));
  },

  updateEmailNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'email') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies EmailNodeData,
        };
      }),
    }));
  },

  updateSearchNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'search') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies SearchNodeData,
        };
      }),
    }));
  },

  updateWhoisNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'whois') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies WhoisNodeData,
        };
      }),
    }));
  },

  updateThreatIntelNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'threatIntel') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies ThreatIntelNodeData,
        };
      }),
    }));
  },

  updateDocMetaNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'docMeta') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies DocMetaNodeData,
        };
      }),
    }));
  },

  updateUrlTraceNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'urlTrace') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies UrlTraceNodeData,
        };
      }),
    }));
  },

  updatePasteNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'paste') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies PasteNodeData,
        };
      }),
    }));
  },

  updateFaviconNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'favicon') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies FaviconNodeData,
        };
      }),
    }));
  },

  updateTakeoverNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'takeover') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies TakeoverNodeData,
        };
      }),
    }));
  },

  updateCveNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'cve') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies CveNodeData,
        };
      }),
    }));
  },

  updateS3NodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 's3') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies S3NodeData,
        };
      }),
    }));
  },

  updateTwitterNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'twitter') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies TwitterNodeData,
        };
      }),
    }));
  },

  updateUrlhausNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'urlhaus') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies UrlhausNodeData,
        };
      }),
    }));
  },

  updateVtRepNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'vtRep') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies VtRepNodeData,
        };
      }),
    }));
  },

  updateMapperNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'mapper') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies MapperNodeData,
        };
      }),
    }));
  },

  updateCaseMetaNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'caseMeta') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies CaseMetaNodeData,
        };
      }),
    }));
  },

  updateBikroyNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'bikroy') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies BikroyNodeData,
        };
      }),
    }));
  },

  updateBdjobsNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'bdjobs') return node;
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies BdjobsNodeData,
        };
      }),
    }));
  },

  updateTelegramGlobalNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'telegramGlobal') {
          return node;
        }
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies TelegramGlobalNodeData,
        };
      }),
    }));
  },

  updateOverpassNodeData: (nodeId, patch) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'overpass') {
          return node;
        }
        return {
          ...node,
          data: {
            ...node.data,
            ...patch,
          } satisfies OverpassNodeData,
        };
      }),
    }));
  },

  setSuspectImageUrl: (nodeId, suspectImageUrl) => {
    set((state) => {
      const suspectNode = state.nodes.find((n) => n.id === nodeId);
      const suspectTitle =
        suspectNode && suspectNode.data.kind === 'suspect'
          ? suspectNode.data.title
          : 'Suspect Composite';
      const downstreamTargetIds = new Set(
        state.edges
          .filter((e) => e.source === nodeId)
          .map((e) => e.target),
      );
      const nowTime = formatNowTime();

      const nextNodes = state.nodes.map((node) => {
        if (node.id === nodeId && node.data.kind === 'suspect') {
          return {
            ...node,
            data: {
              ...node.data,
              suspectImageUrl,
            } satisfies SuspectNodeData,
          };
        }
        if (downstreamTargetIds.has(node.id) && suspectImageUrl) {
          if (node.data.kind === 'image') {
            return {
              ...node,
              data: {
                ...node.data,
                imageUrl: suspectImageUrl,
                sourceLabel: `From ${suspectTitle}`,
              } satisfies ImageNodeData,
            };
          }
          if (node.data.kind === 'result') {
            return {
              ...node,
              data: {
                ...node.data,
                enhancedImageUrl: suspectImageUrl,
                enhancedCaption: `Composite output from ${suspectTitle}`,
                updatedAt: nowTime,
                isError: false,
              } satisfies ResultNodeData,
            };
          }
        }
        return node;
      });

      return {
        nodes: nextNodes,
        suspectImageUrls: {
          ...state.suspectImageUrls,
          [nodeId]: suspectImageUrl,
        },
        chatContextMap: computeChatContextMap(nextNodes, state.edges),
      };
    });
  },

  spawnImageNodeFromVideoFrame: (videoNodeId, frame) => {
    let createdId: string | null = null;
    set((state) => {
      const videoNode = state.nodes.find((n) => n.id === videoNodeId);
      const index = state.nodeCounter;
      const newImageId = `img-${index}`;
      createdId = newImageId;

      const position = videoNode
        ? computeSpawnedImageFromVideoPosition(videoNode, state.nodes)
        : { x: 460, y: 200 };

      const videoFileName =
        videoNode && videoNode.data.kind === 'video' ? videoNode.data.fileName : null;

      const spawnedImageNode: OsintNode = {
        id: newImageId,
        type: 'imageNode',
        position,
        data: {
          kind: 'image',
          title: buildVideoFrameTitle(videoFileName, frame.timestamp),
          imageUrl: frame.dataUrl,
          sourceLabel: `Video Frame · ${frame.label}`,
          dimensions: `${frame.width} × ${frame.height}`,
        } satisfies ImageNodeData,
      };

      const nextNodes = [...state.nodes, spawnedImageNode];
      return {
        nodes: nextNodes,
        nodeCounter: index + 1,
        chatContextMap: computeChatContextMap(nextNodes, state.edges),
      };
    });
    return createdId;
  },

  spawnCropNode: ({ parentNodeId, croppedImageUrl }) => {
    let createdId: string | null = null;
    set((state) => {
      const parentNode = state.nodes.find((n) => n.id === parentNodeId);
      if (!parentNode || parentNode.data.kind !== 'image') return state;

      const index = state.nodeCounter;
      const newCropId = `crop-${index}`;
      createdId = newCropId;

      const position = computeSpawnedCropNodePosition(
        parentNode,
        state.nodes,
      );

      const cropNode: OsintNode = {
        id: newCropId,
        type: 'cropNode',
        position,
        data: {
          kind: 'crop',
          title: '',
          imageUrl: croppedImageUrl,
        } satisfies CropNodeData,
      };

      const cropEdge: Edge = {
        id: `edge-crop-${parentNodeId}-${newCropId}-${Date.now()}`,
        source: parentNodeId,
        target: newCropId,
        sourceHandle: HANDLE_IDS.IMAGE_RIGHT_OUT,
        targetHandle: HANDLE_IDS.CROP_IN,
        type: 'redBezier',
        label: 'EXTRACTED FROM',
      };

      const nextNodes = [...state.nodes, cropNode];
      const nextEdges = [...state.edges, cropEdge];
      return {
        nodes: nextNodes,
        edges: nextEdges,
        nodeCounter: index + 1,
        chatContextMap: computeChatContextMap(nextNodes, nextEdges),
      };
    });
    return createdId;
  },

  spawnCroppedImageNode: ({ parentNodeId, croppedImageUrl }) => {
    return get().spawnCropNode({ parentNodeId, croppedImageUrl });
  },

  injectMobileImage: ({ targetId, imageBase64, position, title }) => {
    let outcome: { action: 'created' | 'updated'; nodeId: string } = {
      action: 'created',
      nodeId: '',
    };

    set((state) => {
      const normalizedTargetId =
        typeof targetId === 'string' ? targetId.trim() : '';
      const existingTarget =
        normalizedTargetId && normalizedTargetId !== 'new'
          ? state.nodes.find(
              (node) =>
                node.id === normalizedTargetId && node.data.kind === 'image',
            )
          : undefined;

      if (existingTarget) {
        const nextNodes = state.nodes.map((node) => {
          if (node.id !== existingTarget.id || node.data.kind !== 'image') {
            return node;
          }
          return {
            ...node,
            data: {
              ...node.data,
              imageUrl: imageBase64,
              sourceLabel: 'Mobile Sync',
              dimensions: undefined,
            } satisfies ImageNodeData,
          };
        });
        outcome = { action: 'updated', nodeId: existingTarget.id };
        return {
          nodes: nextNodes,
          chatContextMap: computeChatContextMap(nextNodes, state.edges),
        };
      }

      const index = state.nodeCounter;
      const newImageId = `img-${index}`;
      const fallbackPosition = {
        x: 240 + Math.round((Math.random() - 0.5) * 160),
        y: 180 + Math.round((Math.random() - 0.5) * 140),
      };

      const mobileNode: OsintNode = {
        id: newImageId,
        type: 'imageNode',
        position: position ?? fallbackPosition,
        data: {
          kind: 'image',
          title: title?.trim() || 'Mobile Upload',
          imageUrl: imageBase64,
          sourceLabel: 'Mobile Sync',
        } satisfies ImageNodeData,
      };

      const nextNodes = [...state.nodes, mobileNode];
      outcome = { action: 'created', nodeId: newImageId };
      return {
        nodes: nextNodes,
        nodeCounter: index + 1,
        chatContextMap: computeChatContextMap(nextNodes, state.edges),
      };
    });

    return outcome;
  },

  setEnhanceNodeScale: (nodeId, scale) => {
    set((state) => ({
      nodes: state.nodes.map((node) => {
        if (node.id !== nodeId || node.data.kind !== 'enhance') return node;
        return {
          ...node,
          data: {
            ...node.data,
            scale,
          } satisfies EnhanceNodeData,
        };
      }),
    }));
  },

  analyzeChatNode: async (chatNodeId, prompt) => {
    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);

    const trimmedPrompt = prompt.trim();
    if (!trimmedPrompt) {
      const msg = 'Enter an analysis prompt before clicking Analyze.';
      set((state) => ({
        alertMessage: msg,
        chatNodeErrors: { ...state.chatNodeErrors, [chatNodeId]: msg },
      }));
      return false;
    }

    const initialState = get();
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    const contextEntry = initialState.chatContextMap[chatNodeId];
    const hasImages = Boolean(contextEntry && contextEntry.allConnectedImageIds.length > 0);
    const hasEnhanced = Boolean(contextEntry && contextEntry.connectedEnhanceIds.length > 0);
    const hasOcr = Boolean(contextEntry && contextEntry.connectedOcrIds.length > 0);
    const hasExif = Boolean(contextEntry && contextEntry.connectedExifIds.length > 0);

    if (!contextEntry || (!hasImages && !hasEnhanced && !hasOcr && !hasExif)) {
      const msg =
        'No ImageNodes or intelligence sources are connected to this ChatNode. Connect at least one ImageNode, OcrNode, or ExifNode.';
      set((state) => ({
        alertMessage: msg,
        chatNodeErrors: { ...state.chatNodeErrors, [chatNodeId]: msg },
      }));
      return false;
    }

    const imageNodesById = new Map<string, ImageNodeData>();
    const ocrNodesById = new Map<string, OcrNodeData>();
    const exifNodesById = new Map<string, ExifNodeData>();
    const enhanceNodesById = new Map<string, EnhanceNodeData>();
    for (const node of initialState.nodes) {
      if (node.data.kind === 'image') {
        imageNodesById.set(node.id, node.data);
      } else if (node.data.kind === 'crop') {
        imageNodesById.set(node.id, {
          kind: 'image',
          title: node.data.title || 'Extracted Target',
          imageUrl: node.data.imageUrl,
        });
      } else if (node.data.kind === 'ocr') {
        ocrNodesById.set(node.id, node.data);
      } else if (node.data.kind === 'exif') {
        exifNodesById.set(node.id, node.data);
      } else if (node.data.kind === 'enhance') {
        enhanceNodesById.set(node.id, node.data);
      }
    }

    const globalImages = contextEntry.globalImageIds
      .map((id) => {
        const data = imageNodesById.get(id);
        return data ? { id, data } : null;
      })
      .filter((item): item is { id: string; data: ImageNodeData } => item !== null);

    const specificImages = contextEntry.specificImageIds
      .map((id) => {
        const data = imageNodesById.get(id);
        return data ? { id, data } : null;
      })
      .filter((item): item is { id: string; data: ImageNodeData } => item !== null);

    const enhancedNodes = contextEntry.connectedEnhanceIds
      .map((id) => {
        const data = enhanceNodesById.get(id);
        return data ? { id, data } : null;
      })
      .filter((item): item is { id: string; data: EnhanceNodeData } => item !== null);

    const ocrContexts: ConnectedOcrPromptContext[] = contextEntry.connectedOcrIds
      .map((id): ConnectedOcrPromptContext | null => {
        const data = ocrNodesById.get(id);
        if (!data) return null;
        return {
          title: data.title,
          sourceTitle: data.sourceTitle ?? null,
          extractedText: data.extractedText ?? '',
          confidence: data.confidence ?? null,
          scope: contextEntry.specificOcrIds.includes(id) ? 'specific' : 'global',
        };
      })
      .filter((item): item is ConnectedOcrPromptContext => item !== null);

    const exifContexts: ConnectedExifPromptContext[] = contextEntry.connectedExifIds
      .map((id): ConnectedExifPromptContext | null => {
        const data = exifNodesById.get(id);
        if (!data) return null;
        return {
          title: data.title,
          sourceTitle: data.sourceTitle ?? null,
          summary: data.summary ?? null,
          scope: contextEntry.specificExifIds.includes(id) ? 'specific' : 'global',
        };
      })
      .filter((item): item is ConnectedExifPromptContext => item !== null);

    // Deduplicate ordered images for inlineData parts while preserving specific target first
    const orderedVisualInputs: Array<{ id: string; title: string; imageUrl: string | null }> = [];
    const seenIds = new Set<string>();
    for (const item of [...specificImages, ...globalImages]) {
      if (!seenIds.has(item.id)) {
        seenIds.add(item.id);
        orderedVisualInputs.push({
          id: item.id,
          title: item.data.title || 'Untitled Image',
          imageUrl: item.data.imageUrl,
        });
      }
    }
    for (const item of enhancedNodes) {
      if (!seenIds.has(item.id)) {
        seenIds.add(item.id);
        orderedVisualInputs.push({
          id: item.id,
          title: item.data.title || 'Enhanced Frame',
          imageUrl: item.data.enhancedImageUrl ?? null,
        });
      }
    }

    const imagesWithData = orderedVisualInputs.filter((item) => Boolean(item.imageUrl));
    if ((hasImages || hasEnhanced) && imagesWithData.length === 0 && !hasOcr && !hasExif) {
      const msg =
        'Connected ImageNode(s) do not contain an uploaded image yet. Click a placeholder to load an image first.';
      set((state) => ({
        alertMessage: msg,
        chatNodeErrors: { ...state.chatNodeErrors, [chatNodeId]: msg },
      }));
      return false;
    }

    if (
      (hasImages || hasEnhanced || imagesWithData.length > 0) &&
      !isVisionCapableModel(
        globalSettings.baseUrl ? 'openai' : activeProvider,
        resolvedModel,
      )
    ) {
      set((state) => ({
        alertMessage: NON_VISION_MODEL_WARNING,
        chatNodeErrors: {
          ...state.chatNodeErrors,
          [chatNodeId]: NON_VISION_MODEL_WARNING,
        },
      }));
      return false;
    }

    set((state) => ({
      alertMessage: null,
      chatNodeErrors: {
        ...state.chatNodeErrors,
        [chatNodeId]: null,
      },
      analyzingChatIds: {
        ...state.analyzingChatIds,
        [chatNodeId]: true,
      },
    }));

    const timestamp = formatNowTime();
    const contextNames = [
      ...orderedVisualInputs.map((img) => img.title),
      ...ocrContexts.map((ocr) => ocr.title),
      ...exifContexts.map((exif) => exif.title),
    ];
    const primaryImageUrl = imagesWithData[0]?.imageUrl ?? null;
    const primaryTitle = imagesWithData[0]?.title || 'Connected Frame';

    const summaryParts: string[] = [];
    if (imagesWithData.length > 0) {
      summaryParts.push(
        `${imagesWithData.length} image${imagesWithData.length === 1 ? '' : 's'}`,
      );
    }
    if (ocrContexts.length > 0) {
      summaryParts.push(`${ocrContexts.length} OCR`);
    }
    if (exifContexts.length > 0) {
      summaryParts.push(`${exifContexts.length} EXIF`);
    }
    const sourceSummary =
      summaryParts.length > 0
        ? summaryParts.join(' · ')
        : specificImages.length > 0
          ? 'Specific + Global'
          : 'Global Context';

    try {
      const resolvedParts = await Promise.all(
        imagesWithData.map(async (item) => {
          if (!item.imageUrl) return null;
          return resolveImageToInlinePart(item.imageUrl);
        }),
      );

      const inlineImageParts = resolvedParts.filter(
        (part): part is ParsedInlineImage => part !== null,
      );

      if (inlineImageParts.length === 0 && ocrContexts.length === 0 && exifContexts.length === 0) {
        throw new Error('Could not extract base64 image data from connected ImageNodes.');
      }

      const structuredPrompt = buildOsintPromptText({
        prompt: trimmedPrompt,
        globalTitles: globalImages.map((g) => g.data.title || 'Untitled Image'),
        specificTitles: specificImages.map((s) => s.data.title || 'Untitled Image'),
        enhancedTitles: enhancedNodes.map((e) => e.data.title || 'Enhanced Frame'),
        ocrContexts,
        exifContexts,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        promptText: structuredPrompt,
        images: inlineImageParts,
      });

      set((state) => {
        const chatNode = state.nodes.find((n) => n.id === chatNodeId);
        const newResultId = `res-${state.nodeCounter}`;
        const position = chatNode
          ? computeNextResultPosition(chatNode, state.edges, state.nodes)
          : { x: 1140, y: 110 };

        const userMessage: ChatMessage = {
          id: `msg-u-${Date.now()}`,
          role: 'user',
          content: trimmedPrompt,
          timestamp,
          contextSnapshot: contextNames,
        };

        const assistantMessage: ChatMessage = {
          id: `msg-a-${Date.now() + 1}`,
          role: 'assistant',
          content: analysisText,
          timestamp,
        };

        const newResultNode: OsintNode = {
          id: newResultId,
          type: 'resultNode',
          position,
          data: {
            kind: 'result',
            title: `Analysis Output ${state.nodeCounter}`,
            analysisText,
            enhancedImageUrl: primaryImageUrl,
            enhancedCaption: `Reference frame: ${primaryTitle}`,
            sourceSummary,
            updatedAt: timestamp,
            isError: false,
          } satisfies ResultNodeData,
        };

        const newEdge: Edge = {
          id: `edge-${chatNodeId}-${newResultId}-${Date.now()}`,
          source: chatNodeId,
          target: newResultId,
          sourceHandle: HANDLE_IDS.CHAT_RESULT_OUT,
          targetHandle: HANDLE_IDS.RESULT_IN,
          type: 'redBezier',
        };

        const nextNodes: OsintNode[] = [
          ...state.nodes.map((node) => {
            if (node.id === chatNodeId && node.data.kind === 'chat') {
              return {
                ...node,
                data: {
                  ...node.data,
                  draftPrompt: '',
                  messages: [...node.data.messages, userMessage, assistantMessage],
                } satisfies ChatNodeData,
              };
            }
            return node;
          }),
          newResultNode,
        ];

        const nextEdges = [...state.edges, newEdge];

        return {
          nodes: nextNodes,
          edges: nextEdges,
          nodeCounter: state.nodeCounter + 1,
          chatContextMap: computeChatContextMap(nextNodes, nextEdges),
        };
      });

      return true;
    } catch (error) {
      const errorMessage =
        error instanceof Error ? error.message : 'Unexpected error calling AI API.';

      if (isApiAuthError(error)) {
        const authMsg = errorMessage || MISSING_API_KEY_MESSAGE;
        set((state) => ({
          alertMessage: authMsg,
          chatNodeErrors: {
            ...state.chatNodeErrors,
            [chatNodeId]: authMsg,
          },
        }));
        return false;
      }

      set((state) => {
        const chatNode = state.nodes.find((n) => n.id === chatNodeId);
        const newResultId = `res-${state.nodeCounter}`;
        const position = chatNode
          ? computeNextResultPosition(chatNode, state.edges, state.nodes)
          : { x: 1140, y: 110 };

        const userMessage: ChatMessage = {
          id: `msg-u-${Date.now()}`,
          role: 'user',
          content: trimmedPrompt,
          timestamp,
          contextSnapshot: contextNames,
        };

        const errorChatMessage: ChatMessage = {
          id: `msg-e-${Date.now() + 1}`,
          role: 'assistant',
          content: `Analysis failed: ${errorMessage}`,
          timestamp,
        };

        const errorResultNode: OsintNode = {
          id: newResultId,
          type: 'resultNode',
          position,
          data: {
            kind: 'result',
            title: `Analysis Error ${state.nodeCounter}`,
            analysisText: `${providerMeta.name} (${resolvedModel}) Error\n\n${errorMessage}`,
            enhancedImageUrl: primaryImageUrl,
            enhancedCaption: `Reference frame: ${primaryTitle}`,
            sourceSummary: `Error · ${sourceSummary}`,
            updatedAt: timestamp,
            isError: true,
          } satisfies ResultNodeData,
        };

        const newEdge: Edge = {
          id: `edge-${chatNodeId}-${newResultId}-${Date.now()}`,
          source: chatNodeId,
          target: newResultId,
          sourceHandle: HANDLE_IDS.CHAT_RESULT_OUT,
          targetHandle: HANDLE_IDS.RESULT_IN,
          type: 'redBezier',
        };

        const nextNodes: OsintNode[] = [
          ...state.nodes.map((node) => {
            if (node.id === chatNodeId && node.data.kind === 'chat') {
              return {
                ...node,
                data: {
                  ...node.data,
                  messages: [...node.data.messages, userMessage, errorChatMessage],
                } satisfies ChatNodeData,
              };
            }
            return node;
          }),
          errorResultNode,
        ];

        const nextEdges = [...state.edges, newEdge];

        return {
          nodes: nextNodes,
          edges: nextEdges,
          nodeCounter: state.nodeCounter + 1,
          chatContextMap: computeChatContextMap(nextNodes, nextEdges),
          chatNodeErrors: {
            ...state.chatNodeErrors,
            [chatNodeId]: errorMessage,
          },
        };
      });

      return false;
    } finally {
      set((state) => ({
        analyzingChatIds: {
          ...state.analyzingChatIds,
          [chatNodeId]: false,
        },
      }));
    }
  },

  analyzeImageOsintForNode: async (imageNodeId) => {
    const initialState = get();
    const imageNode = initialState.nodes.find((n) => n.id === imageNodeId);
    if (!imageNode || imageNode.data.kind !== 'image') {
      return { ok: false, error: 'ImageNode not found.' };
    }
    if (!imageNode.data.imageUrl) {
      const msg = 'Load or paste an image before running OSINT analysis.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;
    const canAttachVision = isVisionCapableModel(
      globalSettings.baseUrl ? 'openai' : activeProvider,
      resolvedModel,
    );

    set((state) => ({
      alertMessage: null,
      analyzingImageOsintIds: {
        ...state.analyzingImageOsintIds,
        [imageNodeId]: true,
      },
    }));

    try {
      const inlineImages: ParsedInlineImage[] = [];
      if (canAttachVision && imageNode.data.imageUrl) {
        try {
          const part = await resolveImageToInlinePart(imageNode.data.imageUrl);
          if (part) {
            inlineImages.push(part);
          }
        } catch {
          // If an external URL blocks browser CORS fetch, fall back gracefully to metadata + URL prompt
        }
      }

      const promptText = buildImageOsintAnalysisPrompt({
        title: imageNode.data.title,
        imageUrl: imageNode.data.imageUrl,
        metadata: imageNode.data.metadata ?? null,
        includesVisualImage: inlineImages.length > 0,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT geolocation and digital forensics analyst. Analyze the supplied EXIF metadata and visual evidence objectively to infer likely location, activity, and context without fabricating certainty.',
        promptText,
        images: inlineImages,
      });

      get().updateImageNodeData(imageNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze image OSINT metadata.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingImageOsintIds: {
          ...state.analyzingImageOsintIds,
          [imageNodeId]: false,
        },
      }));
    }
  },

  synthesizeReverseSearchForNode: async (imageNodeId) => {
    const initialState = get();
    const imageNode = initialState.nodes.find((n) => n.id === imageNodeId);
    if (!imageNode || imageNode.data.kind !== 'image') {
      return { ok: false, error: 'ImageNode not found.' };
    }

    const results = imageNode.data.reverseSearchResults ?? [];
    if (results.length === 0) {
      const msg = 'Run Reverse Search first before analyzing search results.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((state) => ({
      alertMessage: null,
      synthesizingReverseSearchIds: {
        ...state.synthesizingReverseSearchIds,
        [imageNodeId]: true,
      },
    }));

    try {
      const promptText = buildReverseSearchSynthesisPrompt(
        results.slice(0, 10),
        imageNode.data.title,
      );

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT analyst specializing in image provenance, open-source verification, and entity extraction. Synthesize reverse image search findings clearly and objectively.',
        promptText,
        images: [],
      });

      get().updateImageNodeData(imageNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze reverse search results.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        synthesizingReverseSearchIds: {
          ...state.synthesizingReverseSearchIds,
          [imageNodeId]: false,
        },
      }));
    }
  },

  runIdentitySearchForNode: async (identityNodeId) => {
    const initialState = get();
    const identityNode = initialState.nodes.find((n) => n.id === identityNodeId);
    if (!identityNode || identityNode.data.kind !== 'identity') {
      return { ok: false, error: 'IdentityNode not found.' };
    }

    const sanitized = sanitizeIdentityQuery(
      identityNode.data.query,
      identityNode.data.queryType,
    );
    if (!sanitized.valid) {
      const msg = sanitized.error || 'Enter a valid username or email address.';
      return { ok: false, error: msg };
    }

    set((state) => ({
      alertMessage: null,
      enumeratingIdentityIds: {
        ...state.enumeratingIdentityIds,
        [identityNodeId]: true,
      },
    }));

    try {
      const scanResponse = await runBackendIdentitySearch({
        query: sanitized.normalized,
        type: identityNode.data.queryType,
      });

      get().updateIdentityNodeData(identityNodeId, {
        query: sanitized.normalized,
        lastCheckedQuery: sanitized.normalized,
        summary: scanResponse.summary,
        durationMs: scanResponse.durationMs ?? null,
        correlation: scanResponse.correlation ?? null,
        avatarFetchFailures: scanResponse.avatarFetchFailures ?? [],
        results: scanResponse.results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: scanResponse.metadata ?? {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'Sherlock (400+ sites)',
        },
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Identity enumeration failed.';
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        enumeratingIdentityIds: {
          ...state.enumeratingIdentityIds,
          [identityNodeId]: false,
        },
      }));
    }
  },

  analyzeIdentityFootprintForNode: async (identityNodeId) => {
    const initialState = get();
    const identityNode = initialState.nodes.find((n) => n.id === identityNodeId);
    if (!identityNode || identityNode.data.kind !== 'identity') {
      return { ok: false, error: 'IdentityNode not found.' };
    }

    const actionableHits = identityNode.data.results.filter(
      (item) => isIdentityResultFound(item) || isIdentityResultBlocked(item),
    );
    if (actionableHits.length === 0) {
      const msg =
        'No found or blocked platform hits to analyze. Run enumeration first.';
      return { ok: false, error: msg };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingIdentityFootprintIds: {
        ...state.analyzingIdentityFootprintIds,
        [identityNodeId]: true,
      },
    }));

    try {
      const promptText = buildIdentityFootprintPrompt({
        query: identityNode.data.lastCheckedQuery || identityNode.data.query,
        type: identityNode.data.queryType,
        results: identityNode.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT identity resolution and digital footprint analyst. Infer persona traits, interests, profession, and regional indicators objectively based strictly on FOUND platform registrations (remembering username matches are low-confidence attribution) and note any high-value BLOCKED (WAF/rate-limited) sites that merit manual verification without treating them as confirmed or negative.',
        promptText,
        images: [],
      });

      get().updateIdentityNodeData(identityNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze identity footprint.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingIdentityFootprintIds: {
          ...state.analyzingIdentityFootprintIds,
          [identityNodeId]: false,
        },
      }));
    }
  },

  runDomainReconForNode: async (domainNodeId) => {
    const initialState = get();
    const domainNode = initialState.nodes.find((n) => n.id === domainNodeId);
    if (!domainNode || domainNode.data.kind !== 'domain') {
      return { ok: false, error: 'DomainNode not found.' };
    }

    const sanitized = sanitizeDomainInput(domainNode.data.domainInput);
    if (!sanitized.valid) {
      const msg = sanitized.error || 'Enter a valid domain name.';
      return { ok: false, error: msg };
    }

    set((state) => ({
      alertMessage: null,
      runningDomainReconIds: {
        ...state.runningDomainReconIds,
        [domainNodeId]: true,
      },
    }));

    try {
      const recon = await runBackendDomainRecon({
        domain: sanitized.normalized,
      });

      get().updateDomainNodeData(domainNodeId, {
        domainInput: recon.domain,
        lastCheckedDomain: recon.domain,
        dns: recon.dns,
        subdomains: recon.subdomains,
        warnings: recon.warnings,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'DNS Resolver & crt.sh',
        },
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Domain reconnaissance failed.';
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        runningDomainReconIds: {
          ...state.runningDomainReconIds,
          [domainNodeId]: false,
        },
      }));
    }
  },

  analyzeDomainInfrastructureForNode: async (domainNodeId) => {
    const initialState = get();
    const domainNode = initialState.nodes.find((n) => n.id === domainNodeId);
    if (!domainNode || domainNode.data.kind !== 'domain') {
      return { ok: false, error: 'DomainNode not found.' };
    }

    if (!domainNode.data.dns && domainNode.data.subdomains.length === 0) {
      return {
        ok: false,
        error: 'Run domain recon first before analyzing infrastructure.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingDomainInfraIds: {
        ...state.analyzingDomainInfraIds,
        [domainNodeId]: true,
      },
    }));

    try {
      const promptText = buildDomainInfrastructurePrompt({
        domain:
          domainNode.data.lastCheckedDomain || domainNode.data.domainInput,
        dns: domainNode.data.dns ?? {
          A: [],
          AAAA: [],
          MX: [],
          TXT: [],
          NS: [],
        },
        subdomains: domainNode.data.subdomains,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT network and infrastructure reconnaissance analyst. Analyze DNS records and Certificate Transparency subdomains objectively to identify hosting, email, CDN, third-party services, and mail/DNS security posture.',
        promptText,
        images: [],
      });

      get().updateDomainNodeData(domainNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze domain infrastructure.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingDomainInfraIds: {
          ...state.analyzingDomainInfraIds,
          [domainNodeId]: false,
        },
      }));
    }
  },

  runBreachCheckForNode: async (breachNodeId) => {
    const breachNode = get().nodes.find((n) => n.id === breachNodeId);
    if (!breachNode || breachNode.data.kind !== 'breach') {
      return { ok: false, error: 'BreachNode not found.' };
    }

    const { query, queryType } = breachNode.data;
    const sanitized = sanitizeBreachQuery(query, queryType);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error || 'Enter a valid query.' };
    }
    // Fail fast client-side: free keyless breach APIs only support emails.
    if (queryType === 'username') {
      return { ok: false, error: USERNAME_BREACH_UNSUPPORTED_MESSAGE };
    }

    set((state) => ({
      alertMessage: null,
      checkingBreachIds: { ...state.checkingBreachIds, [breachNodeId]: true },
    }));

    try {
      const breaches = await runBackendBreachCheck({
        query: sanitized.normalized,
        type: queryType,
      });
      get().updateBreachNodeData(breachNodeId, {
        query: sanitized.normalized,
        lastCheckedQuery: sanitized.normalized,
        hasChecked: true,
        breaches,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'XposedOrNot Breach Registry',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error: error instanceof Error ? error.message : 'Breach check failed.',
      };
    } finally {
      set((state) => ({
        checkingBreachIds: { ...state.checkingBreachIds, [breachNodeId]: false },
      }));
    }
  },

  analyzeBreachExposureForNode: async (breachNodeId) => {
    const breachNode = get().nodes.find((n) => n.id === breachNodeId);
    if (!breachNode || breachNode.data.kind !== 'breach') {
      return { ok: false, error: 'BreachNode not found.' };
    }
    if (breachNode.data.breaches.length === 0) {
      return {
        ok: false,
        error: 'No breach history to analyze. Run a breach check first.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingBreachExposureIds: {
        ...state.analyzingBreachExposureIds,
        [breachNodeId]: true,
      },
    }));

    try {
      const promptText = buildBreachExposurePrompt({
        query: breachNode.data.lastCheckedQuery || breachNode.data.query,
        type: breachNode.data.queryType,
        breaches: breachNode.data.breaches,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT breach-intelligence analyst. Infer digital footprint, service usage, credential risk, and activity timelines strictly from the supplied breach history. Do not speculate beyond the evidence.',
        promptText,
        images: [],
      });

      get().updateBreachNodeData(breachNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });
      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Failed to analyze breach exposure.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingBreachExposureIds: {
          ...state.analyzingBreachExposureIds,
          [breachNodeId]: false,
        },
      }));
    }
  },

  runCryptoReconForNode: async (cryptoNodeId) => {
    const cryptoNode = get().nodes.find((n) => n.id === cryptoNodeId);
    if (!cryptoNode || cryptoNode.data.kind !== 'crypto') {
      return { ok: false, error: 'CryptoNode not found.' };
    }

    const { address, network } = cryptoNode.data;
    const validation = validateCryptoAddress(address, network);
    if (!validation.valid) {
      return {
        ok: false,
        error: validation.error || 'Enter a valid wallet address.',
      };
    }

    set((state) => ({
      alertMessage: null,
      tracingCryptoIds: { ...state.tracingCryptoIds, [cryptoNodeId]: true },
    }));

    try {
      const recon = await runBackendCryptoRecon({
        address: validation.normalized,
        network,
      });

      get().updateCryptoNodeData(cryptoNodeId, {
        address: recon.address,
        lastResult: recon,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source:
            network === 'bitcoin' ? 'Bitcoin Mempool Explorer' : 'Ethereum RPC / Blockscout',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Crypto wallet trace failed.',
      };
    } finally {
      set((state) => ({
        tracingCryptoIds: { ...state.tracingCryptoIds, [cryptoNodeId]: false },
      }));
    }
  },

  analyzeCryptoWalletForNode: async (cryptoNodeId) => {
    const cryptoNode = get().nodes.find((n) => n.id === cryptoNodeId);
    if (!cryptoNode || cryptoNode.data.kind !== 'crypto') {
      return { ok: false, error: 'CryptoNode not found.' };
    }

    if (!cryptoNode.data.lastResult) {
      return {
        ok: false,
        error: 'Trace a wallet first before analyzing on-chain activity.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingCryptoWalletIds: {
        ...state.analyzingCryptoWalletIds,
        [cryptoNodeId]: true,
      },
    }));

    try {
      const promptText = buildCryptoWalletAnalysisPrompt(
        cryptoNode.data.lastResult,
      );

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a blockchain forensics and cryptocurrency intelligence analyst. Profile wallet behavior, classification, and transaction anomalies objectively using only the supplied on-chain metrics.',
        promptText,
        images: [],
      });

      get().updateCryptoNodeData(cryptoNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze wallet activity.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingCryptoWalletIds: {
          ...state.analyzingCryptoWalletIds,
          [cryptoNodeId]: false,
        },
      }));
    }
  },

  runWebReconForNode: async (webNodeId) => {
    const webNode = get().nodes.find((n) => n.id === webNodeId);
    if (!webNode || webNode.data.kind !== 'web') {
      return { ok: false, error: 'WebNode not found.' };
    }

    const sanitized = sanitizeWebReconUrl(webNode.data.urlInput);
    if (!sanitized.valid) {
      return {
        ok: false,
        error: sanitized.error || 'Enter a valid public website URL.',
      };
    }

    set((state) => ({
      alertMessage: null,
      scanningWebIds: { ...state.scanningWebIds, [webNodeId]: true },
    }));

    try {
      const recon = await runBackendWebRecon({
        url: sanitized.normalized,
      });

      get().updateWebNodeData(webNodeId, {
        urlInput: recon.url,
        lastResult: recon,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'HTTP Headers & Stack Probe',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Web tech stack scan failed.',
      };
    } finally {
      set((state) => ({
        scanningWebIds: { ...state.scanningWebIds, [webNodeId]: false },
      }));
    }
  },

  analyzeWebArchitectureForNode: async (webNodeId) => {
    const webNode = get().nodes.find((n) => n.id === webNodeId);
    if (!webNode || webNode.data.kind !== 'web') {
      return { ok: false, error: 'WebNode not found.' };
    }

    if (!webNode.data.lastResult) {
      return {
        ok: false,
        error: 'Scan a website first before analyzing its architecture.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingWebArchIds: {
        ...state.analyzingWebArchIds,
        [webNodeId]: true,
      },
    }));

    try {
      const promptText = buildWebArchitecturePrompt(webNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an application security and web architecture OSINT analyst. Assess technical maturity, hosting infrastructure, and HTTP header security posture objectively from the supplied scan output.',
        promptText,
        images: [],
      });

      get().updateWebNodeData(webNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze web architecture.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingWebArchIds: {
          ...state.analyzingWebArchIds,
          [webNodeId]: false,
        },
      }));
    }
  },

  runIpIntelForNode: async (ipIntelNodeId) => {
    const ipNode = get().nodes.find((n) => n.id === ipIntelNodeId);
    if (!ipNode || ipNode.data.kind !== 'ipIntel') {
      return { ok: false, error: 'IpIntelNode not found.' };
    }

    const validation = validatePublicIp(ipNode.data.ipInput);
    if (!validation.valid) {
      return {
        ok: false,
        error: validation.error || 'Enter a valid public IPv4 or IPv6 address.',
      };
    }

    set((state) => ({
      alertMessage: null,
      analyzingIpIds: { ...state.analyzingIpIds, [ipIntelNodeId]: true },
    }));

    try {
      const intel = await runBackendIpIntel({
        ip: validation.normalized,
      });

      get().updateIpIntelNodeData(ipIntelNodeId, {
        ipInput: intel.ip,
        lastResult: intel,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'RDAP & IP-API',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'IP intelligence lookup failed.',
      };
    } finally {
      set((state) => ({
        analyzingIpIds: { ...state.analyzingIpIds, [ipIntelNodeId]: false },
      }));
    }
  },

  analyzeIpContextForNode: async (ipIntelNodeId) => {
    const ipNode = get().nodes.find((n) => n.id === ipIntelNodeId);
    if (!ipNode || ipNode.data.kind !== 'ipIntel') {
      return { ok: false, error: 'IpIntelNode not found.' };
    }

    if (!ipNode.data.lastResult) {
      return {
        ok: false,
        error: 'Analyze an IP address first before running LLM context analysis.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingIpContextIds: {
        ...state.analyzingIpContextIds,
        [ipIntelNodeId]: true,
      },
    }));

    try {
      const promptText = buildIpContextPrompt(ipNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT network infrastructure analyst. Infer IP classification, hosting/proxy nature, and geolocation vs. registration block discrepancies objectively from the provided telemetry.',
        promptText,
        images: [],
      });

      get().updateIpIntelNodeData(ipIntelNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze IP context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingIpContextIds: {
          ...state.analyzingIpContextIds,
          [ipIntelNodeId]: false,
        },
      }));
    }
  },

  runPhoneIntelForNode: async (phoneNodeId) => {
    const phoneNode = get().nodes.find((n) => n.id === phoneNodeId);
    if (!phoneNode || phoneNode.data.kind !== 'phone') {
      return { ok: false, error: 'PhoneNode not found.' };
    }

    const rawPhone = phoneNode.data.phoneInput.trim();
    if (!rawPhone) {
      return {
        ok: false,
        error: 'Enter a phone number to analyze (e.g., +1 415 555 2671).',
      };
    }

    const defaultCountry =
      phoneNode.data.defaultCountry.trim().toUpperCase() || 'US';

    set((state) => ({
      alertMessage: null,
      analyzingPhoneIds: { ...state.analyzingPhoneIds, [phoneNodeId]: true },
    }));

    try {
      const intel = await runBackendPhoneIntel({
        phone: rawPhone,
        defaultCountry,
      });

      get().updatePhoneNodeData(phoneNodeId, {
        phoneInput: intel.international || intel.e164,
        defaultCountry: intel.countryCode ?? defaultCountry,
        lastResult: intel,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'libphonenumber Registry',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Phone number analysis failed.',
      };
    } finally {
      set((state) => ({
        analyzingPhoneIds: { ...state.analyzingPhoneIds, [phoneNodeId]: false },
      }));
    }
  },

  analyzePhoneContextForNode: async (phoneNodeId) => {
    const phoneNode = get().nodes.find((n) => n.id === phoneNodeId);
    if (!phoneNode || phoneNode.data.kind !== 'phone') {
      return { ok: false, error: 'PhoneNode not found.' };
    }

    if (!phoneNode.data.lastResult) {
      return {
        ok: false,
        error: 'Analyze a phone number first before running telecom context analysis.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingPhoneContextIds: {
        ...state.analyzingPhoneContextIds,
        [phoneNodeId]: true,
      },
    }));

    try {
      const promptText = buildPhoneContextPrompt(phoneNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a telecommunications OSINT analyst. Assess geographic presence, numbering plan context, and operational security implications objectively from the provided phone telemetry.',
        promptText,
        images: [],
      });

      get().updatePhoneNodeData(phoneNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze telecom context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingPhoneContextIds: {
          ...state.analyzingPhoneContextIds,
          [phoneNodeId]: false,
        },
      }));
    }
  },

  runCodeReconForNode: async (codeNodeId) => {
    const codeNode = get().nodes.find((n) => n.id === codeNodeId);
    if (!codeNode || codeNode.data.kind !== 'code') {
      return { ok: false, error: 'CodeNode not found.' };
    }

    const sanitized = sanitizeCodeReconQuery(
      codeNode.data.query,
      codeNode.data.searchType,
    );
    if (!sanitized.valid) {
      return {
        ok: false,
        error: sanitized.error || 'Enter a valid GitHub search query.',
      };
    }

    set((state) => ({
      alertMessage: null,
      searchingCodeIds: { ...state.searchingCodeIds, [codeNodeId]: true },
    }));

    try {
      const results = await runBackendCodeRecon({
        query: sanitized.query,
        type: sanitized.type,
      });

      get().updateCodeNodeData(codeNodeId, {
        query: sanitized.query,
        lastCheckedQuery: sanitized.query,
        lastSearchType: sanitized.type,
        hasSearched: true,
        results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'GitHub Code Search',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error ? error.message : 'GitHub search failed.',
      };
    } finally {
      set((state) => ({
        searchingCodeIds: { ...state.searchingCodeIds, [codeNodeId]: false },
      }));
    }
  },

  analyzeCodeFootprintForNode: async (codeNodeId) => {
    const codeNode = get().nodes.find((n) => n.id === codeNodeId);
    if (!codeNode || codeNode.data.kind !== 'code') {
      return { ok: false, error: 'CodeNode not found.' };
    }

    if (codeNode.data.results.length === 0) {
      return {
        ok: false,
        error: 'Run a GitHub search with results first before analyzing footprint.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingCodeFootprintIds: {
        ...state.analyzingCodeFootprintIds,
        [codeNodeId]: true,
      },
    }));

    try {
      const promptText = buildCodeFootprintPrompt({
        query: codeNode.data.lastCheckedQuery || codeNode.data.query,
        type: codeNode.data.lastSearchType || codeNode.data.searchType,
        results: codeNode.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a developer intelligence and code-repository OSINT analyst. Infer technical focus, primary languages, and operational security posture strictly from the supplied GitHub search results.',
        promptText,
        images: [],
      });

      get().updateCodeNodeData(codeNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze developer footprint.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingCodeFootprintIds: {
          ...state.analyzingCodeFootprintIds,
          [codeNodeId]: false,
        },
      }));
    }
  },

  runGeoLocateForNode: async (geoNodeId) => {
    const geoNode = get().nodes.find((n) => n.id === geoNodeId);
    if (!geoNode || geoNode.data.kind !== 'geo') {
      return { ok: false, error: 'GeoNode not found.' };
    }

    const validated = validateCoordinates(
      geoNode.data.latInput,
      geoNode.data.lonInput,
    );
    if (!validated.valid) {
      return { ok: false, error: validated.error };
    }

    set((state) => ({
      alertMessage: null,
      geocodingGeoIds: { ...state.geocodingGeoIds, [geoNodeId]: true },
    }));

    try {
      const result = await runBackendGeoIntel({
        lat: validated.lat,
        lon: validated.lon,
      });

      get().updateGeoNodeData(geoNodeId, {
        latInput: String(result.lat),
        lonInput: String(result.lon),
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'OpenStreetMap Nominatim',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Reverse geocoding failed.',
      };
    } finally {
      set((state) => ({
        geocodingGeoIds: { ...state.geocodingGeoIds, [geoNodeId]: false },
      }));
    }
  },

  analyzeGeoTerrainForNode: async (geoNodeId) => {
    const geoNode = get().nodes.find((n) => n.id === geoNodeId);
    if (!geoNode || geoNode.data.kind !== 'geo') {
      return { ok: false, error: 'GeoNode not found.' };
    }

    if (!geoNode.data.lastResult) {
      return {
        ok: false,
        error: 'Analyze a coordinate location first before running terrain analysis.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingGeoTerrainIds: {
        ...state.analyzingGeoTerrainIds,
        [geoNodeId]: true,
      },
    }));

    try {
      const promptText = buildGeoTerrainPrompt(geoNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a geospatial intelligence (GEOINT) analyst. Infer land use, surroundings, and strategic or geographic significance objectively from the provided address and coordinates.',
        promptText,
        images: [],
      });

      get().updateGeoNodeData(geoNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze terrain context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingGeoTerrainIds: {
          ...state.analyzingGeoTerrainIds,
          [geoNodeId]: false,
        },
      }));
    }
  },

  runTextExtractForNode: async (textNodeId) => {
    const textNode = get().nodes.find((n) => n.id === textNodeId);
    if (!textNode || textNode.data.kind !== 'text') {
      return { ok: false, error: 'TextNode not found.' };
    }

    const rawText = textNode.data.rawText;
    if (!rawText.trim()) {
      return { ok: false, error: 'Paste text to extract entities from.' };
    }

    if (getUtf8ByteLength(rawText) > MAX_TEXT_EXTRACT_BYTES) {
      return {
        ok: false,
        error: 'Input text exceeds the 50KB size limit.',
      };
    }

    set((state) => ({
      alertMessage: null,
      extractingTextIds: { ...state.extractingTextIds, [textNodeId]: true },
    }));

    try {
      const extracted = await runBackendTextExtract({ text: rawText });

      get().updateTextNodeData(textNodeId, {
        hasExtracted: true,
        extracted,
        selectedByCategory: {
          ...(extracted.emails[0] ? { emails: extracted.emails[0] } : {}),
          ...(extracted.ips[0] ? { ips: extracted.ips[0] } : {}),
          ...(extracted.domains[0] ? { domains: extracted.domains[0] } : {}),
          ...(extracted.urls[0] ? { urls: extracted.urls[0] } : {}),
          ...(extracted.cryptos[0] ? { cryptos: extracted.cryptos[0] } : {}),
          ...(extracted.phones[0] ? { phones: extracted.phones[0] } : {}),
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Entity extraction failed.',
      };
    } finally {
      set((state) => ({
        extractingTextIds: { ...state.extractingTextIds, [textNodeId]: false },
      }));
    }
  },

  selectTextEntityForNode: (textNodeId, category, value) => {
    const state = get();
    const textNode = state.nodes.find((n) => n.id === textNodeId);
    if (!textNode || textNode.data.kind !== 'text') return;

    const nextSelected = {
      ...(textNode.data.selectedByCategory ?? {}),
      [category]: value,
    };

    const targetKindForCategory: TextPipeTargetKind | null =
      category === 'emails'
        ? 'identity'
        : category === 'domains' || category === 'urls'
          ? 'domain'
          : category === 'ips'
            ? 'ipIntel'
            : category === 'cryptos'
              ? 'crypto'
              : category === 'phones'
                ? 'phone'
                : null;

    const outgoingTargetIds = new Set(
      state.edges
        .filter((e) => e.source === textNodeId)
        .map((e) => e.target),
    );

    const triggeredTargets: Array<{ targetId: string; kind: TextPipeTargetKind }> = [];
    const resolved =
      targetKindForCategory && textNode.data.extracted
        ? resolveEntityForTargetKind({
            extracted: textNode.data.extracted,
            selectedByCategory: nextSelected,
            targetKind: targetKindForCategory,
          })
        : null;

    const nextNodes = state.nodes.map((node) => {
      if (node.id === textNodeId && node.data.kind === 'text') {
        return {
          ...node,
          data: {
            ...node.data,
            selectedByCategory: nextSelected,
          } satisfies TextNodeData,
        };
      }

      if (!resolved || !outgoingTargetIds.has(node.id)) return node;

      if (node.data.kind === 'identity' && resolved.kind === 'identity') {
        triggeredTargets.push({ targetId: node.id, kind: 'identity' });
        return {
          ...node,
          data: {
            ...node.data,
            query: resolved.value,
            queryType: resolved.identityType ?? 'email',
          } satisfies IdentityNodeData,
        };
      }
      if (node.data.kind === 'domain' && resolved.kind === 'domain') {
        triggeredTargets.push({ targetId: node.id, kind: 'domain' });
        return {
          ...node,
          data: {
            ...node.data,
            domainInput: resolved.value,
          } satisfies DomainNodeData,
        };
      }
      if (node.data.kind === 'ipIntel' && resolved.kind === 'ipIntel') {
        triggeredTargets.push({ targetId: node.id, kind: 'ipIntel' });
        return {
          ...node,
          data: {
            ...node.data,
            ipInput: resolved.value,
          } satisfies IpIntelNodeData,
        };
      }
      if (node.data.kind === 'crypto' && resolved.kind === 'crypto') {
        triggeredTargets.push({ targetId: node.id, kind: 'crypto' });
        return {
          ...node,
          data: {
            ...node.data,
            address: resolved.value,
            network: resolved.cryptoNetwork ?? node.data.network,
          } satisfies CryptoNodeData,
        };
      }
      if (node.data.kind === 'phone' && resolved.kind === 'phone') {
        triggeredTargets.push({ targetId: node.id, kind: 'phone' });
        return {
          ...node,
          data: {
            ...node.data,
            phoneInput: resolved.value,
          } satisfies PhoneNodeData,
        };
      }

      return node;
    });

    set({ nodes: nextNodes });

    for (const { targetId, kind } of triggeredTargets) {
      if (kind === 'identity') {
        void get().runIdentitySearchForNode(targetId);
      } else if (kind === 'domain') {
        void get().runDomainReconForNode(targetId);
      } else if (kind === 'ipIntel') {
        void get().runIpIntelForNode(targetId);
      } else if (kind === 'crypto') {
        void get().runCryptoReconForNode(targetId);
      } else if (kind === 'phone') {
        void get().runPhoneIntelForNode(targetId);
      }
    }
  },

  generateReportDossierForNode: async (reportNodeId) => {
    const state = get();
    const reportNode = state.nodes.find((n) => n.id === reportNodeId);
    if (!reportNode || reportNode.data.kind !== 'report') {
      return { ok: false, error: 'ReportNode not found.' };
    }

    const baseDossier = compileReportDossier({
      reportNodeId,
      reportTitle: reportNode.data.title || 'Intelligence Dossier',
      nodes: state.nodes,
      edges: state.edges,
    });

    if (baseDossier.sources.length === 0) {
      return {
        ok: false,
        error:
          'Connect at least one upstream intel node before generating a dossier.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((s) => ({
      alertMessage: null,
      generatingReportIds: { ...s.generatingReportIds, [reportNodeId]: true },
    }));

    try {
      const promptText = buildReportExecutiveSummaryPrompt(baseDossier);
      const executiveSummary = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a senior all-source OSINT intelligence analyst. Produce an objective, concise Executive Summary and actionable next investigative steps grounded strictly in the provided dossier JSON.',
        promptText,
        images: [],
      });

      const finalDossier = {
        ...baseDossier,
        executiveSummary,
        aiModelUsed: resolvedModel,
      };
      const markdownReport = renderDossierMarkdown(finalDossier);

      get().updateReportNodeData(reportNodeId, {
        compiledDossier: finalDossier,
        markdownReport,
        aiModelUsed: resolvedModel,
        generatedAt: finalDossier.generatedAt,
      });

      return { ok: true };
    } catch (error) {
      const fallbackMarkdown = renderDossierMarkdown(baseDossier);
      get().updateReportNodeData(reportNodeId, {
        compiledDossier: baseDossier,
        markdownReport: fallbackMarkdown,
        aiModelUsed: null,
        generatedAt: baseDossier.generatedAt,
      });

      const message =
        error instanceof Error
          ? error.message
          : 'Failed to synthesize Executive Summary via LLM.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return {
        ok: false,
        error: `Dossier compiled without AI summary: ${message}`,
      };
    } finally {
      set((s) => ({
        generatingReportIds: { ...s.generatingReportIds, [reportNodeId]: false },
      }));
    }
  },

  runRedditIntelForNode: async (socialNodeId) => {
    const socialNode = get().nodes.find((n) => n.id === socialNodeId);
    if (!socialNode || socialNode.data.kind !== 'social') {
      return { ok: false, error: 'SocialNode not found.' };
    }

    const sanitized = sanitizeRedditUsername(socialNode.data.usernameInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      analyzingSocialIds: { ...s.analyzingSocialIds, [socialNodeId]: true },
    }));

    try {
      const intel = await runBackendRedditIntel({
        username: sanitized.username,
      });

      get().updateSocialNodeData(socialNodeId, {
        usernameInput: intel.profile.username,
        lastResult: intel,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'Reddit Public Profile',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Reddit profile lookup failed.',
      };
    } finally {
      set((s) => ({
        analyzingSocialIds: { ...s.analyzingSocialIds, [socialNodeId]: false },
      }));
    }
  },

  analyzeSocialBehaviorForNode: async (socialNodeId) => {
    const socialNode = get().nodes.find((n) => n.id === socialNodeId);
    if (!socialNode || socialNode.data.kind !== 'social') {
      return { ok: false, error: 'SocialNode not found.' };
    }

    if (!socialNode.data.lastResult) {
      return {
        ok: false,
        error: 'Analyze a Reddit profile first before running behavioral profiling.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingSocialBehaviorIds: {
        ...s.analyzingSocialBehaviorIds,
        [socialNodeId]: true,
      },
    }));

    try {
      const promptText = buildRedditBehaviorPrompt(socialNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a social media OSINT and behavioral intelligence analyst. Build an objective behavioral profile and highlight potential OPSEC leaks strictly from the supplied Reddit activity.',
        promptText,
        images: [],
      });

      get().updateSocialNodeData(socialNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze Reddit behavior.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingSocialBehaviorIds: {
          ...s.analyzingSocialBehaviorIds,
          [socialNodeId]: false,
        },
      }));
    }
  },

  runBlueskyIntelForNode: async (blueskyNodeId) => {
    const blueskyNode = get().nodes.find((n) => n.id === blueskyNodeId);
    if (!blueskyNode || blueskyNode.data.kind !== 'bluesky') {
      return { ok: false, error: 'BlueskyNode not found.' };
    }

    const sanitized = sanitizeBlueskyHandle(blueskyNode.data.handleInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      analyzingBlueskyIds: { ...s.analyzingBlueskyIds, [blueskyNodeId]: true },
    }));

    try {
      const intel = await runBackendBlueskyIntel({
        handle: sanitized.handle,
      });

      get().updateBlueskyNodeData(blueskyNodeId, {
        handleInput: intel.profile.handle,
        lastResult: intel,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'Bluesky AT Protocol',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Bluesky profile lookup failed.',
      };
    } finally {
      set((s) => ({
        analyzingBlueskyIds: {
          ...s.analyzingBlueskyIds,
          [blueskyNodeId]: false,
        },
      }));
    }
  },

  analyzeBlueskyBehaviorForNode: async (blueskyNodeId) => {
    const blueskyNode = get().nodes.find((n) => n.id === blueskyNodeId);
    if (!blueskyNode || blueskyNode.data.kind !== 'bluesky') {
      return { ok: false, error: 'BlueskyNode not found.' };
    }

    if (!blueskyNode.data.lastResult) {
      return {
        ok: false,
        error:
          'Analyze a Bluesky profile first before running behavioral profiling.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingBlueskyBehaviorIds: {
        ...s.analyzingBlueskyBehaviorIds,
        [blueskyNodeId]: true,
      },
    }));

    try {
      const promptText = buildBlueskyBehaviorPrompt(
        blueskyNode.data.lastResult,
      );

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a social media OSINT and behavioral intelligence analyst. Build an objective behavioral profile and highlight potential OPSEC leaks strictly from the supplied Bluesky activity.',
        promptText,
        images: [],
      });

      get().updateBlueskyNodeData(blueskyNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze Bluesky behavior.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingBlueskyBehaviorIds: {
          ...s.analyzingBlueskyBehaviorIds,
          [blueskyNodeId]: false,
        },
      }));
    }
  },

  runWebSearchForNode: async (searchNodeId) => {
    const searchNode = get().nodes.find((n) => n.id === searchNodeId);
    if (!searchNode || searchNode.data.kind !== 'search') {
      return { ok: false, error: 'SearchNode not found.' };
    }

    const sanitized = sanitizeWebSearchQuery(searchNode.data.query);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingWebIds: { ...s.searchingWebIds, [searchNodeId]: true },
    }));

    try {
      const results = await runBackendWebSearch({ query: sanitized.query });
      get().updateSearchNodeData(searchNodeId, {
        query: sanitized.query,
        lastCheckedQuery: sanitized.query,
        hasSearched: true,
        results,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'DuckDuckGo Web Search',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error ? error.message : 'Web search failed.',
      };
    } finally {
      set((s) => ({
        searchingWebIds: { ...s.searchingWebIds, [searchNodeId]: false },
      }));
    }
  },

  runWhoisLookupForNode: async (whoisNodeId) => {
    const whoisNode = get().nodes.find((n) => n.id === whoisNodeId);
    if (!whoisNode || whoisNode.data.kind !== 'whois') {
      return { ok: false, error: 'WhoisNode not found.' };
    }

    const sanitized = sanitizeWhoisDomain(whoisNode.data.domainInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      lookingUpWhoisIds: { ...s.lookingUpWhoisIds, [whoisNodeId]: true },
    }));

    try {
      const result = await runBackendWhoisLookup({ domain: sanitized.domain });
      get().updateWhoisNodeData(whoisNodeId, {
        domainInput: result.domain,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          ...(result.lastChangedDate || result.creationDate
            ? { sourceTime: (result.lastChangedDate || result.creationDate)! }
            : {}),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'RDAP Registry',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'WHOIS / RDAP lookup failed.',
      };
    } finally {
      set((s) => ({
        lookingUpWhoisIds: { ...s.lookingUpWhoisIds, [whoisNodeId]: false },
      }));
    }
  },

  analyzeWhoisRegistrationForNode: async (whoisNodeId) => {
    const whoisNode = get().nodes.find((n) => n.id === whoisNodeId);
    if (!whoisNode || whoisNode.data.kind !== 'whois') {
      return { ok: false, error: 'WhoisNode not found.' };
    }

    if (!whoisNode.data.lastResult) {
      return {
        ok: false,
        error: 'Run a WHOIS / RDAP lookup first before analyzing registration risk.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingWhoisRiskIds: {
        ...s.analyzingWhoisRiskIds,
        [whoisNodeId]: true,
      },
    }));

    try {
      const promptText = buildWhoisRiskPrompt(whoisNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT domain intelligence and cyber threat analyst. Evaluate RDAP / WHOIS domain registration records objectively to assess domain age, privacy protection, registrar reputation, lifecycle risk, and potential phishing or disposable infrastructure indicators.',
        promptText,
        images: [],
      });

      get().updateWhoisNodeData(whoisNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze domain registration risk.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingWhoisRiskIds: {
          ...s.analyzingWhoisRiskIds,
          [whoisNodeId]: false,
        },
      }));
    }
  },

  runThreatIntelForNode: async (threatIntelNodeId) => {
    const threatNode = get().nodes.find((n) => n.id === threatIntelNodeId);
    if (!threatNode || threatNode.data.kind !== 'threatIntel') {
      return { ok: false, error: 'ThreatIntelNode not found.' };
    }

    const sanitized = sanitizeThreatIndicator(
      threatNode.data.indicatorInput,
      threatNode.data.indicatorType,
    );
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      checkingThreatIntelIds: {
        ...s.checkingThreatIntelIds,
        [threatIntelNodeId]: true,
      },
    }));

    try {
      const result = await runBackendThreatIntel({
        indicator: sanitized.indicator,
        type: sanitized.type,
      });

      get().updateThreatIntelNodeData(threatIntelNodeId, {
        indicatorInput: result.indicator,
        indicatorType: result.type,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'AlienVault OTX',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'AlienVault OTX reputation check failed.',
      };
    } finally {
      set((s) => ({
        checkingThreatIntelIds: {
          ...s.checkingThreatIntelIds,
          [threatIntelNodeId]: false,
        },
      }));
    }
  },

  analyzeThreatContextForNode: async (threatIntelNodeId) => {
    const threatNode = get().nodes.find((n) => n.id === threatIntelNodeId);
    if (!threatNode || threatNode.data.kind !== 'threatIntel') {
      return { ok: false, error: 'ThreatIntelNode not found.' };
    }

    if (!threatNode.data.lastResult) {
      return {
        ok: false,
        error: 'Check indicator reputation first before analyzing threat context.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingThreatContextIds: {
        ...s.analyzingThreatContextIds,
        [threatIntelNodeId]: true,
      },
    }));

    try {
      const promptText = buildThreatContextPrompt(threatNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a cyber threat intelligence (CTI) analyst specializing in indicator reputation, malware families, botnets, C2 infrastructure, and phishing campaigns. Provide an objective, concise risk assessment based strictly on the provided AlienVault OTX data.',
        promptText,
        images: [],
      });

      get().updateThreatIntelNodeData(threatIntelNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze threat context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingThreatContextIds: {
          ...s.analyzingThreatContextIds,
          [threatIntelNodeId]: false,
        },
      }));
    }
  },

  runDocMetaForNode: async (docMetaNodeId) => {
    const docNode = get().nodes.find((n) => n.id === docMetaNodeId);
    if (!docNode || docNode.data.kind !== 'docMeta') {
      return { ok: false, error: 'DocMetaNode not found.' };
    }

    const sanitized = sanitizeDocMetaUrl(docNode.data.urlInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      extractingDocMetaIds: {
        ...s.extractingDocMetaIds,
        [docMetaNodeId]: true,
      },
    }));

    try {
      const result = await runBackendDocMeta({ url: sanitized.url });
      get().updateDocMetaNodeData(docMetaNodeId, {
        urlInput: result.url,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          ...(result.modDate || result.creationDate
            ? { sourceTime: (result.modDate || result.creationDate)! }
            : {}),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: result.isScanned
            ? 'PDF OCR & XMP Parser'
            : 'PDF Metadata & XMP Parser',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Document metadata extraction failed.',
      };
    } finally {
      set((s) => ({
        extractingDocMetaIds: {
          ...s.extractingDocMetaIds,
          [docMetaNodeId]: false,
        },
      }));
    }
  },

  runDocMetaUploadForNode: async (docMetaNodeId, upload) => {
    const docNode = get().nodes.find((n) => n.id === docMetaNodeId);
    if (!docNode || docNode.data.kind !== 'docMeta') {
      return { ok: false, error: 'DocMetaNode not found.' };
    }

    set((s) => ({
      alertMessage: null,
      extractingDocMetaIds: {
        ...s.extractingDocMetaIds,
        [docMetaNodeId]: true,
      },
    }));

    try {
      const result = await runBackendDocMeta({
        fileBase64: upload.fileBase64,
        fileName: upload.fileName,
      });
      get().updateDocMetaNodeData(docMetaNodeId, {
        urlInput: '',
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          ...(result.modDate || result.creationDate
            ? { sourceTime: (result.modDate || result.creationDate)! }
            : {}),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: result.isScanned
            ? 'PDF OCR & XMP Parser'
            : 'PDF Metadata & XMP Parser',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Document metadata extraction failed.',
      };
    } finally {
      set((s) => ({
        extractingDocMetaIds: {
          ...s.extractingDocMetaIds,
          [docMetaNodeId]: false,
        },
      }));
    }
  },

  analyzeDocContextForNode: async (docMetaNodeId) => {
    const docNode = get().nodes.find((n) => n.id === docMetaNodeId);
    if (!docNode || docNode.data.kind !== 'docMeta') {
      return { ok: false, error: 'DocMetaNode not found.' };
    }

    if (!docNode.data.lastResult) {
      return {
        ok: false,
        error: 'Extract document metadata first before analyzing OPSEC context.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingDocContextIds: {
        ...s.analyzingDocContextIds,
        [docMetaNodeId]: true,
      },
    }));

    try {
      const promptText = buildDocOpsecPrompt(docNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT document forensics and OPSEC analyst. Examine PDF/XMP metadata and any extracted OCR text objectively to surface author/software leaks, timeline anomalies, and structured entities (names, dates, ID/NID/license numbers) visible in scanned documents.',
        promptText,
        images: [],
      });

      get().updateDocMetaNodeData(docMetaNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze document context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingDocContextIds: {
          ...s.analyzingDocContextIds,
          [docMetaNodeId]: false,
        },
      }));
    }
  },

  runUrlTraceForNode: async (urlTraceNodeId) => {
    const traceNode = get().nodes.find((n) => n.id === urlTraceNodeId);
    if (!traceNode || traceNode.data.kind !== 'urlTrace') {
      return { ok: false, error: 'UrlTraceNode not found.' };
    }

    const sanitized = sanitizeTraceUrl(traceNode.data.urlInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      tracingUrlIds: {
        ...s.tracingUrlIds,
        [urlTraceNodeId]: true,
      },
    }));

    try {
      const result = await runBackendUrlTrace({ url: sanitized.url });
      get().updateUrlTraceNodeData(urlTraceNodeId, {
        urlInput: result.originalUrl,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'HTTP Redirect Tracer',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'URL redirect trace failed.',
      };
    } finally {
      set((s) => ({
        tracingUrlIds: {
          ...s.tracingUrlIds,
          [urlTraceNodeId]: false,
        },
      }));
    }
  },

  analyzeUrlContextForNode: async (urlTraceNodeId) => {
    const traceNode = get().nodes.find((n) => n.id === urlTraceNodeId);
    if (!traceNode || traceNode.data.kind !== 'urlTrace') {
      return { ok: false, error: 'UrlTraceNode not found.' };
    }

    if (!traceNode.data.lastResult) {
      return {
        ok: false,
        error: 'Trace a URL first before analyzing link context.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingUrlContextIds: {
        ...s.analyzingUrlContextIds,
        [urlTraceNodeId]: true,
      },
    }));

    try {
      const promptText = buildUrlTraceContextPrompt(traceNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an OSINT link analysis and OPSEC specialist. Inspect HTTP redirect chains, intermediate hosts, shorteners, and marketing/tracking parameters objectively to infer link origin, attribution trackers, cloaking proxies, or malicious redirect indicators.',
        promptText,
        images: [],
      });

      get().updateUrlTraceNodeData(urlTraceNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze link context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingUrlContextIds: {
          ...s.analyzingUrlContextIds,
          [urlTraceNodeId]: false,
        },
      }));
    }
  },

  runPasteSearchForNode: async (pasteNodeId) => {
    const pasteNode = get().nodes.find((n) => n.id === pasteNodeId);
    if (!pasteNode || pasteNode.data.kind !== 'paste') {
      return { ok: false, error: 'PasteNode not found.' };
    }

    const sanitized = sanitizePasteQuery(pasteNode.data.queryInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingPasteIds: {
        ...s.searchingPasteIds,
        [pasteNodeId]: true,
      },
    }));

    try {
      const result = await runBackendPasteSearch({ query: sanitized.query });
      get().updatePasteNodeData(pasteNodeId, {
        queryInput: result.query,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'psbdmp Pastebin Search',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Pastebin archive search failed.',
      };
    } finally {
      set((s) => ({
        searchingPasteIds: {
          ...s.searchingPasteIds,
          [pasteNodeId]: false,
        },
      }));
    }
  },

  analyzePasteLeakForNode: async (pasteNodeId) => {
    const pasteNode = get().nodes.find((n) => n.id === pasteNodeId);
    if (!pasteNode || pasteNode.data.kind !== 'paste') {
      return { ok: false, error: 'PasteNode not found.' };
    }

    if (!pasteNode.data.lastResult) {
      return {
        ok: false,
        error: 'Search Pastebin archives first before analyzing leaks.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingPasteLeakIds: {
        ...s.analyzingPasteLeakIds,
        [pasteNodeId]: true,
      },
    }));

    try {
      const promptText = buildPasteLeakPrompt(pasteNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a threat intelligence and data-leak OSINT analyst. Inspect raw Pastebin dump snippets objectively to classify leaked data (credential stuffing lists, SQL database dumps, password hashes, API keys, source code) and evaluate exposure severity for the target query.',
        promptText,
        images: [],
      });

      get().updatePasteNodeData(pasteNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze Pastebin leak context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingPasteLeakIds: {
          ...s.analyzingPasteLeakIds,
          [pasteNodeId]: false,
        },
      }));
    }
  },

  runFaviconHashForNode: async (faviconNodeId) => {
    const faviconNode = get().nodes.find((n) => n.id === faviconNodeId);
    if (!faviconNode || faviconNode.data.kind !== 'favicon') {
      return { ok: false, error: 'FaviconNode not found.' };
    }

    const sanitized = sanitizeFaviconDomain(faviconNode.data.domainInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      hashingFaviconIds: {
        ...s.hashingFaviconIds,
        [faviconNodeId]: true,
      },
    }));

    try {
      const result = await runBackendFaviconHash({ domain: sanitized.domain });
      get().updateFaviconNodeData(faviconNodeId, {
        domainInput: result.domain,
        lastResult: result,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'Favicon MurmurHash3 / MD5',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Favicon hash calculation failed.',
      };
    } finally {
      set((s) => ({
        hashingFaviconIds: {
          ...s.hashingFaviconIds,
          [faviconNodeId]: false,
        },
      }));
    }
  },

  runTakeoverCheckForNode: async (takeoverNodeId) => {
    const takeoverNode = get().nodes.find((n) => n.id === takeoverNodeId);
    if (!takeoverNode || takeoverNode.data.kind !== 'takeover') {
      return { ok: false, error: 'TakeoverNode not found.' };
    }

    const sanitized = sanitizeSubdomainInput(takeoverNode.data.subdomainInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      checkingTakeoverIds: {
        ...s.checkingTakeoverIds,
        [takeoverNodeId]: true,
      },
    }));

    try {
      const result = await runBackendTakeoverCheck({
        subdomain: sanitized.subdomain,
      });
      get().updateTakeoverNodeData(takeoverNodeId, {
        subdomainInput: result.subdomain,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'DNS CNAME & HTTP Fingerprint',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Subdomain takeover check failed.',
      };
    } finally {
      set((s) => ({
        checkingTakeoverIds: {
          ...s.checkingTakeoverIds,
          [takeoverNodeId]: false,
        },
      }));
    }
  },

  analyzeTakeoverImpactForNode: async (takeoverNodeId) => {
    const takeoverNode = get().nodes.find((n) => n.id === takeoverNodeId);
    if (!takeoverNode || takeoverNode.data.kind !== 'takeover') {
      return { ok: false, error: 'TakeoverNode not found.' };
    }

    if (!takeoverNode.data.lastResult) {
      return {
        ok: false,
        error: 'Run a subdomain takeover check first before analyzing impact.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingTakeoverImpactIds: {
        ...s.analyzingTakeoverImpactIds,
        [takeoverNodeId]: true,
      },
    }));

    try {
      const promptText = buildTakeoverImpactPrompt(takeoverNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a defensive application security and DNS risk assessment analyst. Explain the security impact, organizational severity, and remediation priority (such as removing dangling DNS CNAME records) of subdomain takeover vulnerabilities objectively.',
        promptText,
        images: [],
      });

      get().updateTakeoverNodeData(takeoverNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze subdomain takeover impact.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingTakeoverImpactIds: {
          ...s.analyzingTakeoverImpactIds,
          [takeoverNodeId]: false,
        },
      }));
    }
  },

  runCveSearchForNode: async (cveNodeId) => {
    const cveNode = get().nodes.find((n) => n.id === cveNodeId);
    if (!cveNode || cveNode.data.kind !== 'cve') {
      return { ok: false, error: 'CveNode not found.' };
    }

    const sanitized = sanitizeCveQuery(cveNode.data.queryInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingCveIds: {
        ...s.searchingCveIds,
        [cveNodeId]: true,
      },
    }));

    try {
      const results = await runBackendCveSearch({ query: sanitized.query });
      get().updateCveNodeData(cveNodeId, {
        queryInput: sanitized.query,
        lastCheckedQuery: sanitized.query,
        hasSearched: true,
        results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'NIST NVD API',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'NIST NVD CVE search failed.',
      };
    } finally {
      set((s) => ({
        searchingCveIds: {
          ...s.searchingCveIds,
          [cveNodeId]: false,
        },
      }));
    }
  },

  analyzeCveRiskForNode: async (cveNodeId) => {
    const cveNode = get().nodes.find((n) => n.id === cveNodeId);
    if (!cveNode || cveNode.data.kind !== 'cve') {
      return { ok: false, error: 'CveNode not found.' };
    }

    if (cveNode.data.results.length === 0) {
      return {
        ok: false,
        error: 'Search for CVEs first before analyzing vulnerabilities.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingCveIds: {
        ...s.analyzingCveIds,
        [cveNodeId]: true,
      },
    }));

    try {
      const promptText = buildCveRiskPrompt({
        query: cveNode.data.lastCheckedQuery || cveNode.data.queryInput,
        cves: cveNode.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a defensive vulnerability intelligence and security risk analyst. Assess CVE severity, remote exploitability, known-exploited status, and prioritized remediation/patching guidance objectively.',
        promptText,
        images: [],
      });

      get().updateCveNodeData(cveNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze vulnerability risk.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingCveIds: {
          ...s.analyzingCveIds,
          [cveNodeId]: false,
        },
      }));
    }
  },

  runS3ScanForNode: async (s3NodeId) => {
    const s3Node = get().nodes.find((n) => n.id === s3NodeId);
    if (!s3Node || s3Node.data.kind !== 's3') {
      return { ok: false, error: 'S3Node not found.' };
    }

    const sanitized = sanitizeS3Target(s3Node.data.targetInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      scanningS3Ids: {
        ...s.scanningS3Ids,
        [s3NodeId]: true,
      },
    }));

    try {
      const results = await runBackendS3Scan({ target: sanitized.target });
      get().updateS3NodeData(s3NodeId, {
        sanitizedTarget: sanitized.target,
        hasScanned: true,
        results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'AWS S3 HTTP Probe',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error ? error.message : 'S3 bucket scan failed.',
      };
    } finally {
      set((s) => ({
        scanningS3Ids: {
          ...s.scanningS3Ids,
          [s3NodeId]: false,
        },
      }));
    }
  },

  analyzeS3PostureForNode: async (s3NodeId) => {
    const s3Node = get().nodes.find((n) => n.id === s3NodeId);
    if (!s3Node || s3Node.data.kind !== 's3') {
      return { ok: false, error: 'S3Node not found.' };
    }

    if (!s3Node.data.hasScanned) {
      return {
        ok: false,
        error: 'Scan S3 buckets first before analyzing cloud security posture.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingS3PostureIds: {
        ...s.analyzingS3PostureIds,
        [s3NodeId]: true,
      },
    }));

    try {
      const promptText = buildS3PosturePrompt({
        target: s3Node.data.sanitizedTarget || s3Node.data.targetInput,
        buckets: s3Node.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a defensive cloud security architect specializing in AWS S3 configuration, public exposure remediation, and infrastructure naming OPSEC. Assess cloud security posture objectively and provide clear remediation steps.',
        promptText,
        images: [],
      });

      get().updateS3NodeData(s3NodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze cloud security posture.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingS3PostureIds: {
          ...s.analyzingS3PostureIds,
          [s3NodeId]: false,
        },
      }));
    }
  },

  runTwitterIntelForNode: async (twitterNodeId) => {
    const twitterNode = get().nodes.find((n) => n.id === twitterNodeId);
    if (!twitterNode || twitterNode.data.kind !== 'twitter') {
      return { ok: false, error: 'TwitterNode not found.' };
    }

    const sanitized = sanitizeTwitterUsername(twitterNode.data.usernameInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      analyzingTwitterIds: {
        ...s.analyzingTwitterIds,
        [twitterNodeId]: true,
      },
    }));

    try {
      const result = await runBackendTwitterIntel({
        username: sanitized.username,
      });
      get().updateTwitterNodeData(twitterNodeId, {
        usernameInput: result.profile.username,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'X/Twitter Syndication API',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'X / Twitter intelligence lookup failed.',
      };
    } finally {
      set((s) => ({
        analyzingTwitterIds: {
          ...s.analyzingTwitterIds,
          [twitterNodeId]: false,
        },
      }));
    }
  },

  analyzeTwitterBehaviorForNode: async (twitterNodeId) => {
    const twitterNode = get().nodes.find((n) => n.id === twitterNodeId);
    if (!twitterNode || twitterNode.data.kind !== 'twitter') {
      return { ok: false, error: 'TwitterNode not found.' };
    }

    if (!twitterNode.data.lastResult) {
      return {
        ok: false,
        error: 'Analyze a Twitter/X profile first before running behavioral profiling.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingTwitterBehaviorIds: {
        ...s.analyzingTwitterBehaviorIds,
        [twitterNodeId]: true,
      },
    }));

    try {
      const promptText = buildTwitterBehaviorPrompt(twitterNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a SOCMINT (social media intelligence) behavioral analyst. Derive objective insights on interests, technical proficiency, posting-time patterns, and potential OPSEC exposures strictly from the provided public profile bio and tweets.',
        promptText,
        images: [],
      });

      get().updateTwitterNodeData(twitterNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze behavioral profile.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingTwitterBehaviorIds: {
          ...s.analyzingTwitterBehaviorIds,
          [twitterNodeId]: false,
        },
      }));
    }
  },

  runUrlhausIntelForNode: async (urlhausNodeId) => {
    const urlhausNode = get().nodes.find((n) => n.id === urlhausNodeId);
    if (!urlhausNode || urlhausNode.data.kind !== 'urlhaus') {
      return { ok: false, error: 'UrlhausNode not found.' };
    }

    const sanitized = sanitizeUrlhausQuery(
      urlhausNode.data.queryInput,
      urlhausNode.data.queryType,
    );
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      checkingUrlhausIds: {
        ...s.checkingUrlhausIds,
        [urlhausNodeId]: true,
      },
    }));

    try {
      const result = await runBackendUrlhausIntel({
        query: sanitized.query,
        type: sanitized.type,
      });
      get().updateUrlhausNodeData(urlhausNodeId, {
        queryInput: result.query,
        queryType: result.type,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          ...(result.dateAdded ? { sourceTime: result.dateAdded } : {}),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'abuse.ch URLhaus',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'URLhaus intelligence lookup failed.',
      };
    } finally {
      set((s) => ({
        checkingUrlhausIds: {
          ...s.checkingUrlhausIds,
          [urlhausNodeId]: false,
        },
      }));
    }
  },

  analyzeUrlhausThreatForNode: async (urlhausNodeId) => {
    const urlhausNode = get().nodes.find((n) => n.id === urlhausNodeId);
    if (!urlhausNode || urlhausNode.data.kind !== 'urlhaus') {
      return { ok: false, error: 'UrlhausNode not found.' };
    }

    if (!urlhausNode.data.lastResult) {
      return {
        ok: false,
        error: 'Run a URLhaus lookup first before analyzing the threat.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingUrlhausThreatIds: {
        ...s.analyzingUrlhausThreatIds,
        [urlhausNodeId]: true,
      },
    }));

    try {
      const promptText = buildUrlhausThreatPrompt(urlhausNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a malware threat intelligence analyst. Evaluate URLhaus distribution records, identify associated malware families, assess active payload delivery risk, and enumerate actionable defensive IOCs and remediation guidance.',
        promptText,
        images: [],
      });

      get().updateUrlhausNodeData(urlhausNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze URLhaus threat data.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingUrlhausThreatIds: {
          ...s.analyzingUrlhausThreatIds,
          [urlhausNodeId]: false,
        },
      }));
    }
  },

  runVtRepForNode: async (vtRepNodeId) => {
    const vtNode = get().nodes.find((n) => n.id === vtRepNodeId);
    if (!vtNode || vtNode.data.kind !== 'vtRep') {
      return { ok: false, error: 'VtRepNode not found.' };
    }

    const sanitized = sanitizeVtTarget(
      vtNode.data.targetInput,
      vtNode.data.targetType,
    );
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      checkingVtRepIds: {
        ...s.checkingVtRepIds,
        [vtRepNodeId]: true,
      },
    }));

    try {
      const result = await runBackendVtReputation({
        target: sanitized.target,
        type: sanitized.type,
      });
      get().updateVtRepNodeData(vtRepNodeId, {
        targetInput: result.target,
        targetType: result.type,
        lastResult: result,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'VirusTotal v3',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'VirusTotal reputation lookup failed.',
      };
    } finally {
      set((s) => ({
        checkingVtRepIds: {
          ...s.checkingVtRepIds,
          [vtRepNodeId]: false,
        },
      }));
    }
  },

  analyzeVtHistoryForNode: async (vtRepNodeId) => {
    const vtNode = get().nodes.find((n) => n.id === vtRepNodeId);
    if (!vtNode || vtNode.data.kind !== 'vtRep') {
      return { ok: false, error: 'VtRepNode not found.' };
    }

    if (!vtNode.data.lastResult) {
      return {
        ok: false,
        error:
          'Check VirusTotal reputation first before analyzing passive DNS history.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingVtHistoryIds: {
        ...s.analyzingVtHistoryIds,
        [vtRepNodeId]: true,
      },
    }));

    try {
      const promptText = buildVtHistoryPrompt(vtNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a threat intelligence and passive DNS infrastructure analyst. Evaluate VirusTotal reputation scores, AV engine detections, AS ownership, and historical DNS resolutions for fast-flux, botnet/C2 patterns, or bulletproof hosting.',
        promptText,
        images: [],
      });

      get().updateVtRepNodeData(vtRepNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze passive DNS history.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingVtHistoryIds: {
          ...s.analyzingVtHistoryIds,
          [vtRepNodeId]: false,
        },
      }));
    }
  },

  runBikroySearchForNode: async (bikroyNodeId) => {
    const bikroyNode = get().nodes.find((n) => n.id === bikroyNodeId);
    if (!bikroyNode || bikroyNode.data.kind !== 'bikroy') {
      return { ok: false, error: 'BikroyNode not found.' };
    }

    const sanitized = sanitizeBikroyQuery(bikroyNode.data.queryInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingBikroyIds: {
        ...s.searchingBikroyIds,
        [bikroyNodeId]: true,
      },
    }));

    try {
      const results = await runBackendBikroySearch({ query: sanitized.query });
      get().updateBikroyNodeData(bikroyNodeId, {
        queryInput: sanitized.query,
        lastCheckedQuery: sanitized.query,
        hasSearched: true,
        results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'Bikroy Scraper',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error ? error.message : 'Bikroy search failed.',
      };
    } finally {
      set((s) => ({
        searchingBikroyIds: {
          ...s.searchingBikroyIds,
          [bikroyNodeId]: false,
        },
      }));
    }
  },

  analyzeBikroySellerForNode: async (bikroyNodeId) => {
    const bikroyNode = get().nodes.find((n) => n.id === bikroyNodeId);
    if (!bikroyNode || bikroyNode.data.kind !== 'bikroy') {
      return { ok: false, error: 'BikroyNode not found.' };
    }

    if (bikroyNode.data.results.length === 0) {
      return {
        ok: false,
        error:
          'Search Bikroy with active listings first before analyzing the seller.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingBikroySellerIds: {
        ...s.analyzingBikroySellerIds,
        [bikroyNodeId]: true,
      },
    }));

    try {
      const promptText = buildBikroySellerPrompt({
        query: bikroyNode.data.lastCheckedQuery || bikroyNode.data.queryInput,
        listings: bikroyNode.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a regional OSINT analyst specializing in South Asian online marketplaces and classifieds. Infer seller type (individual vs commercial reseller), geographic operating footprint, and behavioral patterns strictly from the provided Bikroy listings.',
        promptText,
        images: [],
      });

      get().updateBikroyNodeData(bikroyNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze Bikroy seller listings.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingBikroySellerIds: {
          ...s.analyzingBikroySellerIds,
          [bikroyNodeId]: false,
        },
      }));
    }
  },

  runBdjobsSearchForNode: async (bdjobsNodeId) => {
    const bdjobsNode = get().nodes.find((n) => n.id === bdjobsNodeId);
    if (!bdjobsNode || bdjobsNode.data.kind !== 'bdjobs') {
      return { ok: false, error: 'BdjobsNode not found.' };
    }

    const sanitized = sanitizeBdjobsQuery(bdjobsNode.data.queryInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingBdjobsIds: {
        ...s.searchingBdjobsIds,
        [bdjobsNodeId]: true,
      },
    }));

    try {
      const results = await runBackendBdjobsSearch({ query: sanitized.query });
      get().updateBdjobsNodeData(bdjobsNodeId, {
        queryInput: sanitized.query,
        lastCheckedQuery: sanitized.query,
        hasSearched: true,
        results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'BDJobs Scraper',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error ? error.message : 'BDJobs search failed.',
      };
    } finally {
      set((s) => ({
        searchingBdjobsIds: {
          ...s.searchingBdjobsIds,
          [bdjobsNodeId]: false,
        },
      }));
    }
  },

  analyzeBdjobsEmploymentForNode: async (bdjobsNodeId) => {
    const bdjobsNode = get().nodes.find((n) => n.id === bdjobsNodeId);
    if (!bdjobsNode || bdjobsNode.data.kind !== 'bdjobs') {
      return { ok: false, error: 'BdjobsNode not found.' };
    }

    if (bdjobsNode.data.results.length === 0) {
      return {
        ok: false,
        error:
          'Search BDJobs with active listings first before analyzing employment.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingBdjobsEmploymentIds: {
        ...s.analyzingBdjobsEmploymentIds,
        [bdjobsNodeId]: true,
      },
    }));

    try {
      const promptText = buildBdjobsEmploymentPrompt({
        query: bdjobsNode.data.lastCheckedQuery || bdjobsNode.data.queryInput,
        listings: bdjobsNode.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a regional OSINT analyst specializing in Bangladeshi corporate, recruitment, and employment intelligence. Analyze BDJobs search results strictly from the provided job titles, companies, locations, and deadlines.',
        promptText,
        images: [],
      });

      get().updateBdjobsNodeData(bdjobsNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze BDJobs employment listings.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingBdjobsEmploymentIds: {
          ...s.analyzingBdjobsEmploymentIds,
          [bdjobsNodeId]: false,
        },
      }));
    }
  },

  runTelegramGlobalSearchForNode: async (telegramGlobalNodeId) => {
    const tgNode = get().nodes.find((n) => n.id === telegramGlobalNodeId);
    if (!tgNode || tgNode.data.kind !== 'telegramGlobal') {
      return { ok: false, error: 'TelegramGlobalNode not found.' };
    }

    const sanitized = sanitizeTelegramGlobalQuery(tgNode.data.queryInput);
    if (!sanitized.valid) {
      return { ok: false, error: sanitized.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingTelegramGlobalIds: {
        ...s.searchingTelegramGlobalIds,
        [telegramGlobalNodeId]: true,
      },
    }));

    try {
      const results = await runBackendTelegramGlobalSearch({
        query: sanitized.query,
      });
      get().updateTelegramGlobalNodeData(telegramGlobalNodeId, {
        queryInput: sanitized.query,
        lastCheckedQuery: sanitized.query,
        hasSearched: true,
        results,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          ...(results[0]?.date ? { sourceTime: results[0].date } : {}),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'Telegram MTProto Global Search',
        },
      });
      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Telegram global search failed.',
      };
    } finally {
      set((s) => ({
        searchingTelegramGlobalIds: {
          ...s.searchingTelegramGlobalIds,
          [telegramGlobalNodeId]: false,
        },
      }));
    }
  },

  analyzeTelegramLeaksForNode: async (telegramGlobalNodeId) => {
    const tgNode = get().nodes.find((n) => n.id === telegramGlobalNodeId);
    if (!tgNode || tgNode.data.kind !== 'telegramGlobal') {
      return { ok: false, error: 'TelegramGlobalNode not found.' };
    }

    if (tgNode.data.results.length === 0) {
      return {
        ok: false,
        error:
          'Search Global Telegram with matching messages first before analyzing leaks.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const providerMeta = getProviderMeta(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || providerMeta.defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingTelegramLeaksIds: {
        ...s.analyzingTelegramLeaksIds,
        [telegramGlobalNodeId]: true,
      },
    }));

    try {
      const promptText = buildTelegramLeakAnalysisPrompt({
        query: tgNode.data.lastCheckedQuery || tgNode.data.queryInput,
        results: tgNode.data.results,
      });

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a threat intelligence and data-leak OSINT analyst. Assess Telegram public channel leak snippets strictly from the provided messages, identifying database dumps, combolists, or doxxing threads and grading exposure severity.',
        promptText,
        images: [],
      });

      get().updateTelegramGlobalNodeData(telegramGlobalNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze Telegram leak results.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingTelegramLeaksIds: {
          ...s.analyzingTelegramLeaksIds,
          [telegramGlobalNodeId]: false,
        },
      }));
    }
  },

  runOverpassSearchForNode: async (overpassNodeId) => {
    const overpassNode = get().nodes.find((n) => n.id === overpassNodeId);
    if (!overpassNode || overpassNode.data.kind !== 'overpass') {
      return { ok: false, error: 'OverpassNode not found.' };
    }

    const parsedFeatures = parseOverpassFeaturesInput(
      overpassNode.data.featuresInput,
    );
    if (parsedFeatures.features.length === 0) {
      return {
        ok: false,
        error:
          'Connect a GeoIntelNode or enter features JSON (e.g., { "features": ["arched bridge", "river"] }).',
      };
    }

    const bboxCheck = parseBoundingBoxInput(overpassNode.data.bboxInput);
    if (!bboxCheck.valid) {
      return { ok: false, error: bboxCheck.error };
    }

    set((s) => ({
      alertMessage: null,
      searchingOverpassIds: {
        ...s.searchingOverpassIds,
        [overpassNodeId]: true,
      },
    }));

    try {
      const results = await runBackendOverpassSearch({
        features: parsedFeatures.features,
        bbox: bboxCheck.bbox,
        countryHint:
          parsedFeatures.countryHint ?? overpassNode.data.countryHint ?? null,
      });

      get().updateOverpassNodeData(overpassNodeId, {
        bboxInput: formatBoundingBoxText(bboxCheck.bbox),
        ...(parsedFeatures.countryHint
          ? { countryHint: parsedFeatures.countryHint }
          : {}),
        hasSearched: true,
        results,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'OpenStreetMap Overpass QL',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Overpass spatial search failed.',
      };
    } finally {
      set((s) => ({
        searchingOverpassIds: {
          ...s.searchingOverpassIds,
          [overpassNodeId]: false,
        },
      }));
    }
  },

  runEmailIntelForNode: async (emailNodeId) => {
    const emailNode = get().nodes.find((n) => n.id === emailNodeId);
    if (!emailNode || emailNode.data.kind !== 'email') {
      return { ok: false, error: 'EmailNode not found.' };
    }

    const mode = emailNode.data.mode;
    let payload: { email?: string; headers?: string };

    if (mode === 'email') {
      const validated = validateEmailInput(emailNode.data.emailInput);
      if (!validated.valid) {
        return { ok: false, error: validated.error };
      }
      payload = { email: validated.email };
    } else {
      const trimmedHeaders = emailNode.data.headersInput.trim();
      if (!trimmedHeaders) {
        return {
          ok: false,
          error: 'Paste raw email headers to analyze routing hops.',
        };
      }
      payload = { headers: trimmedHeaders };
    }

    set((s) => ({
      alertMessage: null,
      analyzingEmailIds: { ...s.analyzingEmailIds, [emailNodeId]: true },
    }));

    try {
      const intel = await runBackendEmailIntel(payload);

      get().updateEmailNodeData(emailNodeId, {
        ...(payload.email ? { emailInput: payload.email } : {}),
        lastResult: intel,
        aiAnalysis: null,
        aiModelUsed: null,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'DNS MX/SPF/DMARC & SMTP Headers',
        },
      });

      return { ok: true };
    } catch (error) {
      return {
        ok: false,
        error:
          error instanceof Error
            ? error.message
            : 'Email intelligence lookup failed.',
      };
    } finally {
      set((s) => ({
        analyzingEmailIds: {
          ...s.analyzingEmailIds,
          [emailNodeId]: false,
        },
      }));
    }
  },

  analyzeEmailContextForNode: async (emailNodeId) => {
    const emailNode = get().nodes.find((n) => n.id === emailNodeId);
    if (!emailNode || emailNode.data.kind !== 'email') {
      return { ok: false, error: 'EmailNode not found.' };
    }

    if (!emailNode.data.lastResult) {
      return {
        ok: false,
        error:
          'Analyze an email address or raw headers first before running email context analysis.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((s) => ({
      alertMessage: null,
      analyzingEmailContextIds: {
        ...s.analyzingEmailContextIds,
        [emailNodeId]: true,
      },
    }));

    try {
      const promptText = buildEmailContextPrompt(emailNode.data.lastResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are an email security and OSINT infrastructure analyst. Evaluate DNS authentication posture (MX, SPF, DMARC) and SMTP Received routing hops strictly from the supplied telemetry.',
        promptText,
        images: [],
      });

      get().updateEmailNodeData(emailNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze email context.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((s) => ({
        analyzingEmailContextIds: {
          ...s.analyzingEmailContextIds,
          [emailNodeId]: false,
        },
      }));
    }
  },

  generateDorksForNode: async (dorkNodeId) => {
    const initialState = get();
    const dorkNode = initialState.nodes.find((n) => n.id === dorkNodeId);
    if (!dorkNode || dorkNode.data.kind !== 'dork') {
      return { ok: false, error: 'DorkNode not found.' };
    }

    const globalSettings = readGlobalSettings();
    const activeApiKey = getGlobalApiKey(globalSettings.provider);

    const resolvedSource = resolveDorkSourceForNode(
      dorkNodeId,
      initialState.nodes,
      initialState.edges,
    );
    if (!resolvedSource) {
      const msg =
        'Connect an OcrNode, ExifNode, or ChatNode to generate targeted Google Dorks.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }
    if (!resolvedSource.hasText) {
      const msg =
        'Connected source has no extracted text yet. Run OCR, EXIF, or Chat analysis first.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    set((state) => ({
      alertMessage: null,
      generatingDorkIds: {
        ...state.generatingDorkIds,
        [dorkNodeId]: true,
      },
    }));

    try {
      const parsedDorks = await generateGoogleDorks({
        targetType: dorkNode.data.targetType,
        extractedSourceText: resolvedSource.combinedText,
        provider: globalSettings.provider,
        model: globalSettings.model,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
      });

      get().updateDorkNodeData(dorkNodeId, {
        dorks: parsedDorks,
        lastSourceSummary: resolvedSource.summaryLabel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to generate Google Dorks.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        generatingDorkIds: {
          ...state.generatingDorkIds,
          [dorkNodeId]: false,
        },
      }));
    }
  },

  extractGeoIntelCluesForNode: async (geoIntelNodeId) => {
    const initialState = get();
    const geoIntelNode = initialState.nodes.find((n) => n.id === geoIntelNodeId);
    if (!geoIntelNode || geoIntelNode.data.kind !== 'geoIntel') {
      return { ok: false, error: 'GeoIntelNode not found.' };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);

    const connectedImage = getConnectedSourceImageForNode(
      geoIntelNodeId,
      initialState.nodes,
      initialState.edges,
    );
    if (!connectedImage) {
      const msg = 'Connect an ImageNode before extracting geolocation clues.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }
    if (!connectedImage.imageUrl) {
      const msg = 'Connected ImageNode has no image loaded yet.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    if (
      !isVisionCapableModel(
        globalSettings.baseUrl ? 'openai' : activeProvider,
        globalSettings.model,
      )
    ) {
      set({ alertMessage: NON_VISION_MODEL_WARNING });
      return { ok: false, error: NON_VISION_MODEL_WARNING };
    }

    set((state) => ({
      alertMessage: null,
      extractingGeoIntelIds: {
        ...state.extractingGeoIntelIds,
        [geoIntelNodeId]: true,
      },
    }));

    try {
      const inlinePart = await resolveImageToInlinePart(connectedImage.imageUrl);
      if (!inlinePart) {
        throw new Error('Could not read base64 image data from connected ImageNode.');
      }

      const rawOutput = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: globalSettings.model,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt: GEOINTEL_SYSTEM_PROMPT,
        promptText: buildGeoIntelUserPrompt(connectedImage.title),
        images: [inlinePart],
      });

      const structured = parseGeoIntelStructuredResponse(rawOutput);
      if (structured.features.length === 0 && structured.clues.length === 0) {
        throw new Error('Model returned an empty GEOINT features list.');
      }

      get().updateGeoIntelNodeData(geoIntelNodeId, {
        clues: structured.clues,
        features: structured.features,
        countryHint: structured.country_hint,
        rawGeoJson: structured.normalizedJson,
        sourceTitle: connectedImage.title,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'Multimodal GEOINT Vision',
        },
      });

      // Automatically forward fresh GEOINT JSON to any downstream OverpassNode already wired
      const currentState = get();
      const connectedOverpassTargets = currentState.edges
        .filter((e) => e.source === geoIntelNodeId)
        .map((e) => e.target);
      for (const targetId of connectedOverpassTargets) {
        const targetNode = currentState.nodes.find((n) => n.id === targetId);
        if (targetNode && targetNode.data.kind === 'overpass') {
          const preset = resolveCountryPresetBbox(structured.country_hint);
          const defaultBboxStr = formatBoundingBoxText(DEFAULT_DHAKA_BBOX);
          const shouldSetPreset =
            preset &&
            (!targetNode.data.bboxInput.trim() ||
              targetNode.data.bboxInput.trim() === defaultBboxStr);
          get().updateOverpassNodeData(targetId, {
            featuresInput: structured.normalizedJson,
            countryHint: structured.country_hint,
            ...(shouldSetPreset
              ? { bboxInput: formatBoundingBoxText(preset) }
              : {}),
          });
        }
      }

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to extract physical geolocation clues.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        extractingGeoIntelIds: {
          ...state.extractingGeoIntelIds,
          [geoIntelNodeId]: false,
        },
      }));
    }
  },

  runPivotForNode: async (pivotNodeId) => {
    const initialState = get();
    const pivotNode = initialState.nodes.find((n) => n.id === pivotNodeId);
    if (!pivotNode || pivotNode.data.kind !== 'pivot') {
      return { ok: false, error: 'PivotNode not found.' };
    }

    const resolvedSource = resolvePivotSourceForNode(
      pivotNodeId,
      initialState.nodes,
      initialState.edges,
    );

    const manualCandidate = sanitizeUsernameInput(pivotNode.data.usernameInput);
    const targetUsername =
      manualCandidate || resolvedSource?.suggestedUsername || '';

    if (!targetUsername) {
      const msg = !resolvedSource
        ? 'Enter a target username above or connect an OcrNode / ChatNode.'
        : resolvedSource.hasText
          ? 'Could not isolate a username from connected text. Enter a handle manually above.'
          : 'Connected OcrNode or ChatNode has no text yet. Run extraction or analysis first.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    set((state) => ({
      alertMessage: null,
      pivotingNodeIds: {
        ...state.pivotingNodeIds,
        [pivotNodeId]: true,
      },
    }));

    try {
      const response = await runBackendPivotCheck(targetUsername);
      get().updatePivotNodeData(pivotNodeId, {
        usernameInput: response.username,
        lastCheckedUsername: response.username,
        lastSourceSummary: resolvedSource?.summaryLabel ?? 'Manual input',
        source: response.source,
        results: response.results,
      });
      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Username pivot lookup failed.';
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        pivotingNodeIds: {
          ...state.pivotingNodeIds,
          [pivotNodeId]: false,
        },
      }));
    }
  },

  runShodanForNode: async (shodanNodeId, overrideApiKey) => {
    const initialState = get();
    const shodanNode = initialState.nodes.find((n) => n.id === shodanNodeId);
    if (!shodanNode || shodanNode.data.kind !== 'shodan') {
      return { ok: false, error: 'ShodanNode not found.' };
    }

    const query = shodanNode.data.queryInput.trim();
    if (!query) {
      const msg = 'Enter an IP address or Shodan search query first.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    const effectiveKey =
      overrideApiKey?.trim() ||
      initialState.shodanApiKey.trim() ||
      getGlobalShodanApiKey();
    if (!effectiveKey) {
      set({ alertMessage: MISSING_SHODAN_KEY_MESSAGE });
      return { ok: false, error: MISSING_SHODAN_KEY_MESSAGE };
    }

    set((state) => ({
      alertMessage: null,
      searchingShodanIds: {
        ...state.searchingShodanIds,
        [shodanNodeId]: true,
      },
    }));

    try {
      const response = await runShodanSearch({
        query,
        apiKey: effectiveKey,
      });
      get().updateShodanNodeData(shodanNodeId, {
        lastQuery: response.query,
        mode: response.mode,
        total: response.total,
        results: response.results,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'Shodan API',
        },
      });
      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Shodan host lookup failed.';
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        searchingShodanIds: {
          ...state.searchingShodanIds,
          [shodanNodeId]: false,
        },
      }));
    }
  },

  runArchiveForNode: async (archiveNodeId) => {
    const initialState = get();
    const archiveNode = initialState.nodes.find((n) => n.id === archiveNodeId);
    if (!archiveNode || archiveNode.data.kind !== 'archive') {
      return { ok: false, error: 'ArchiveNode not found.' };
    }

    const resolvedSource = resolveArchiveSourceForNode(
      archiveNodeId,
      initialState.nodes,
      initialState.edges,
    );
    const manualUrl = archiveNode.data.urlInput.trim();
    const targetUrl = manualUrl || resolvedSource?.suggestedUrl || '';

    if (!targetUrl) {
      const msg = !resolvedSource
        ? 'Enter a domain or URL above or connect a ChatNode / OcrNode.'
        : resolvedSource.hasText
          ? 'Could not isolate a URL or domain from connected text. Enter one manually above.'
          : 'Connected ChatNode or OcrNode has no text yet. Run extraction or analysis first.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    set((state) => ({
      alertMessage: null,
      checkingArchiveIds: {
        ...state.checkingArchiveIds,
        [archiveNodeId]: true,
      },
    }));

    try {
      const reconResult = await runBackendArchiveRecon({ target: targetUrl });
      get().updateArchiveNodeData(archiveNodeId, {
        urlInput: reconResult.target,
        lastCheckedUrl: reconResult.target,
        lastSourceSummary: resolvedSource?.summaryLabel ?? 'Direct input',
        hasQueried: true,
        reconResult,
        metadata: {
          collectionTime: new Date().toISOString(),
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'Wayback Machine CDX',
        },
        snapshots: reconResult.urls.map((u) => ({
          timestamp: u.timestamp,
          formattedDate: u.formattedDate,
          originalUrl: u.originalUrl,
          snapshotUrl: u.archiveUrl,
          statusCode: u.statusCode,
          mimeType: u.mimeType,
        })),
        aiAnalysis: null,
        aiModelUsed: null,
      });
      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Wayback Machine archive recon failed.';
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        checkingArchiveIds: {
          ...state.checkingArchiveIds,
          [archiveNodeId]: false,
        },
      }));
    }
  },

  analyzeArchiveHistoryForNode: async (archiveNodeId) => {
    const archiveNode = get().nodes.find((n) => n.id === archiveNodeId);
    if (!archiveNode || archiveNode.data.kind !== 'archive') {
      return { ok: false, error: 'ArchiveNode not found.' };
    }

    const reconResult =
      archiveNode.data.reconResult ??
      (archiveNode.data.snapshots.length > 0
        ? {
            target:
              archiveNode.data.lastCheckedUrl || archiveNode.data.urlInput,
            totalUniqueUrls: archiveNode.data.snapshots.length,
            firstCaptureDate: archiveNode.data.snapshots[0]?.formattedDate ?? null,
            latestCaptureDate:
              archiveNode.data.snapshots[archiveNode.data.snapshots.length - 1]
                ?.formattedDate ?? null,
            firstTimestamp: archiveNode.data.snapshots[0]?.timestamp ?? null,
            latestTimestamp:
              archiveNode.data.snapshots[archiveNode.data.snapshots.length - 1]
                ?.timestamp ?? null,
            urls: archiveNode.data.snapshots.map((s) => ({
              timestamp: s.timestamp,
              formattedDate: s.formattedDate,
              originalUrl: s.originalUrl,
              archiveUrl: s.snapshotUrl,
              statusCode: s.statusCode,
              mimeType: s.mimeType,
            })),
          }
        : null);

    if (!reconResult || reconResult.urls.length === 0) {
      return {
        ok: false,
        error:
          'Query Wayback Machine with archived URLs first before running historical analysis.',
      };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);
    const resolvedModel =
      globalSettings.model.trim() || getProviderMeta(activeProvider).defaultModel;

    set((state) => ({
      alertMessage: null,
      analyzingArchiveHistoryIds: {
        ...state.analyzingArchiveHistoryIds,
        [archiveNodeId]: true,
      },
    }));

    try {
      const promptText = buildArchiveHistoryPrompt(reconResult);

      const analysisText = await runMultiProviderAnalysis({
        provider: activeProvider,
        model: resolvedModel,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        systemPrompt:
          'You are a web infrastructure and historical OSINT analyst. Infer past architecture, deprecated assets, and potential legacy exposure strictly from the provided Wayback Machine URLs.',
        promptText,
        images: [],
      });

      get().updateArchiveNodeData(archiveNodeId, {
        aiAnalysis: analysisText,
        aiModelUsed: resolvedModel,
      });

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to analyze archive history.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        analyzingArchiveHistoryIds: {
          ...state.analyzingArchiveHistoryIds,
          [archiveNodeId]: false,
        },
      }));
    }
  },

  generateSuspectImageForNode: async (suspectNodeId) => {
    const initialState = get();
    const suspectNode = initialState.nodes.find((n) => n.id === suspectNodeId);
    if (!suspectNode || suspectNode.data.kind !== 'suspect') {
      return { ok: false, error: 'SuspectNode not found.' };
    }

    const globalSettings = readGlobalSettings();
    const activeProvider = globalSettings.provider;
    const activeApiKey = getGlobalApiKey(activeProvider);

    const resolvedContext = resolveSuspectContextForNode(
      suspectNodeId,
      initialState.nodes,
      initialState.edges,
    );
    const description = suspectNode.data.descriptionPrompt.trim();

    if (!description && resolvedContext.items.length === 0) {
      const msg =
        'Enter a Suspect / Target Description or connect an ImageNode, OcrNode, or ChatNode before generating.';
      set({ alertMessage: msg });
      return { ok: false, error: msg };
    }

    set((state) => ({
      alertMessage: null,
      generatingSuspectIds: {
        ...state.generatingSuspectIds,
        [suspectNodeId]: true,
      },
    }));

    try {
      const inlineImages: ParsedInlineImage[] = [];
      for (const imgRef of resolvedContext.imageUrls) {
        const part = await resolveImageToInlinePart(imgRef.imageUrl);
        if (part) inlineImages.push(part);
      }

      const compiledPrompt = buildSuspectCompositePrompt({
        description,
        contextText: resolvedContext.combinedContextText,
      });

      const { imageUrl, modelUsed } = await requestTargetImageGeneration({
        provider: activeProvider,
        apiKey: activeApiKey || undefined,
        baseUrl: globalSettings.baseUrl || undefined,
        providerType: globalSettings.baseUrl
          ? globalSettings.providerType
          : undefined,
        model: globalSettings.model || undefined,
        prompt: compiledPrompt,
        images: inlineImages,
      });

      const activeCustom = globalSettings.customProviders.find(
        (p) => p.id === globalSettings.activeCustomProviderId,
      );
      const providerMeta = getProviderMeta(activeProvider);
      const providerLabel = `${activeCustom?.name || providerMeta.name} · ${modelUsed}`;

      get().updateSuspectNodeData(suspectNodeId, {
        suspectImageUrl: imageUrl,
        lastCompiledPrompt: compiledPrompt,
        lastSourceSummary: resolvedContext.summaryLabel,
        lastProviderLabel: providerLabel,
        metadata: buildConceptualMockupMetadata(),
      });
      get().setSuspectImageUrl(suspectNodeId, imageUrl);

      return { ok: true };
    } catch (error) {
      const message =
        error instanceof Error
          ? error.message
          : 'Failed to generate target composite image.';
      if (isApiAuthError(error)) {
        set({ alertMessage: message || MISSING_API_KEY_MESSAGE });
      }
      return { ok: false, error: message };
    } finally {
      set((state) => ({
        generatingSuspectIds: {
          ...state.generatingSuspectIds,
          [suspectNodeId]: false,
        },
      }));
    }
  },
}));

// Synchronize active project nodes/edges into state.projects and debounce IndexedDB + local filesystem saves
useCanvasStore.subscribe((state, prevState) => {
  const graphChanged =
    state.nodes !== prevState.nodes ||
    state.edges !== prevState.edges ||
    state.nodeCounter !== prevState.nodeCounter;

  let latestProjects = state.projects;

  if (graphChanged && state.currentProjectId) {
    const synced = syncActiveProjectInList(
      state.projects,
      state.currentProjectId,
      state.nodes,
      state.edges,
      state.nodeCounter,
    );
    if (synced !== state.projects) {
      latestProjects = synced;
      useCanvasStore.setState({ projects: synced });
    }
  }

  if (!state.isHydrated || suppressAutoSave) return;

  if (
    graphChanged ||
    latestProjects !== prevState.projects ||
    state.currentProjectId !== prevState.currentProjectId
  ) {
    debouncedProjectsSaver.schedule(
      serializeProjectsState({
        projects: latestProjects,
        currentProjectId: state.currentProjectId,
      }),
    );

    if (graphChanged && state.currentProjectId) {
      const activeProject = latestProjects.find(
        (p) => p.id === state.currentProjectId,
      );
      if (activeProject && !activeProject.isSummaryOnly) {
        debouncedServerProjectSaver.schedule(activeProject);
      }
    }
  }
});

