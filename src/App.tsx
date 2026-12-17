import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
} from 'react';
import ReactFlow, {
  Background,
  BackgroundVariant,
  ConnectionLineType,
  Controls,
  MiniMap,
  Panel,
  ReactFlowProvider,
  useReactFlow,
  type Connection,
  type EdgeTypes,
  type NodeTypes,
} from 'reactflow';
import 'reactflow/dist/style.css';
import {
  Activity,
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  ArrowLeft,
  AtSign,
  Briefcase,
  Bug,
  Camera,
  Clipboard,
  Cloud,
  Code,
  Compass,
  Download,
  FileDown,
  FileScan,
  FileSearch,
  FileText,
  Film,
  Fingerprint,
  FolderOpen,
  GitBranch,
  Globe,
  History,
  Image as ImageIcon,
  Mail,
  MapPin,
  Maximize2,
  MessageCircle,
  MessageSquarePlus,
  Network,
  Phone,
  Plus,
  Radar,
  Route,
  ScanFace,
  ScanSearch,
  ScanText,
  Search,
  Send,
  Server,
  Settings,
  Share2,
  Shield,
  ShieldAlert,
  ShieldX,
  ShoppingBag,
  Sparkles,
  Terminal,
  Trash2,
  Upload,
  UserRoundSearch,
  UserSearch,
  Users,
  Wallet,
  Workflow,
  X,
} from 'lucide-react';
import { ImageNode } from './components/nodes/ImageNode';
import { CropNode } from './components/nodes/CropNode';
import { ChatNode } from './components/nodes/ChatNode';
import { ResultNode } from './components/nodes/ResultNode';
import { OcrNode } from './components/nodes/OcrNode';
import { ExifNode } from './components/nodes/ExifNode';
import { EnhanceNode } from './components/nodes/EnhanceNode';
import { MapNode } from './components/nodes/MapNode';
import { ReverseSearchNode } from './components/nodes/ReverseSearchNode';
import { FaceNode } from './components/nodes/FaceNode';
import { VideoNode } from './components/nodes/VideoNode';
import { DorkNode } from './components/nodes/DorkNode';
import { ForensicsNode } from './components/nodes/ForensicsNode';
import { GeoSpyNode } from './components/nodes/GeoSpyNode';
import { GeoIntelNode } from './components/nodes/GeoIntelNode';
import { PivotNode } from './components/nodes/PivotNode';
import { DopplerNode } from './components/nodes/DopplerNode';
import { SuspectNode } from './components/nodes/SuspectNode';
import { ShodanNode } from './components/nodes/ShodanNode';
import { ArchiveNode } from './components/nodes/ArchiveNode';
import { IdentityNode } from './components/nodes/IdentityNode';
import { DomainNode } from './components/nodes/DomainNode';
import { BreachNode } from './components/nodes/BreachNode';
import { CryptoNode } from './components/nodes/CryptoNode';
import { WebNode } from './components/nodes/WebNode';
import { IpIntelNode } from './components/nodes/IpIntelNode';
import { PhoneNode } from './components/nodes/PhoneNode';
import { CodeNode } from './components/nodes/CodeNode';
import { GeoNode } from './components/nodes/GeoNode';
import { TextNode } from './components/nodes/TextNode';
import { ReportNode } from './components/nodes/ReportNode';
import { SocialNode } from './components/nodes/SocialNode';
import { BlueskyNode } from './components/nodes/BlueskyNode';
import { EmailNode } from './components/nodes/EmailNode';
import { SearchNode } from './components/nodes/SearchNode';
import { WhoisNode } from './components/nodes/WhoisNode';
import { ThreatIntelNode } from './components/nodes/ThreatIntelNode';
import { DocMetaNode } from './components/nodes/DocMetaNode';
import { UrlTraceNode } from './components/nodes/UrlTraceNode';
import { PasteNode } from './components/nodes/PasteNode';
import { FaviconNode } from './components/nodes/FaviconNode';
import { TakeoverNode } from './components/nodes/TakeoverNode';
import { CveNode } from './components/nodes/CveNode';
import { S3Node } from './components/nodes/S3Node';
import { TwitterNode } from './components/nodes/TwitterNode';
import { UrlhausNode } from './components/nodes/UrlhausNode';
import { VtRepNode } from './components/nodes/VtRepNode';
import { MapperNode } from './components/nodes/MapperNode';
import { CaseMetaNode } from './components/nodes/CaseMetaNode';
import { BikroyNode } from './components/nodes/BikroyNode';
import { BdjobsNode } from './components/nodes/BdjobsNode';
import { TelegramGlobalNode } from './components/nodes/TelegramGlobalNode';
import { OverpassNode } from './components/nodes/OverpassNode';
import { Dashboard } from './components/Dashboard';
import { GlobalSettingsModal } from './components/GlobalSettingsModal';
import { ToastContainer } from './components/ToastContainer';
import { RedBezierEdge } from './components/edges/RedBezierEdge';
import {
  flushCanvasOnVisibilityHidden,
  flushPendingCanvasSave,
  useCanvasStore,
} from './store/useCanvasStore';
import {
  useMobileSync,
  type MobileSyncImagePayload,
} from './hooks/useMobileSync';
import type { DeployableOsintNodeType } from './types/osint';
import {
  buildCaseExportPayload,
  computeDroppedNodePosition,
  hasDraggedNodeType,
  isValidOsintConnection,
  NODE_DRAG_MIME_TYPE,
  readDraggedNodeType,
} from './utils/osintGraph';

const nodeTypes: NodeTypes = {
  imageNode: ImageNode,
  cropNode: CropNode,
  chatNode: ChatNode,
  resultNode: ResultNode,
  ocrNode: OcrNode,
  exifNode: ExifNode,
  enhanceNode: EnhanceNode,
  mapNode: MapNode,
  reverseSearchNode: ReverseSearchNode,
  faceNode: FaceNode,
  videoNode: VideoNode,
  dorkNode: DorkNode,
  forensicsNode: ForensicsNode,
  geoSpyNode: GeoSpyNode,
  geoIntelNode: GeoIntelNode,
  pivotNode: PivotNode,
  dopplerNode: DopplerNode,
  suspectNode: SuspectNode,
  shodanNode: ShodanNode,
  archiveNode: ArchiveNode,
  identityNode: IdentityNode,
  domainNode: DomainNode,
  breachNode: BreachNode,
  cryptoNode: CryptoNode,
  webNode: WebNode,
  ipIntelNode: IpIntelNode,
  phoneNode: PhoneNode,
  codeNode: CodeNode,
  geoNode: GeoNode,
  textNode: TextNode,
  reportNode: ReportNode,
  socialNode: SocialNode,
  blueskyNode: BlueskyNode,
  emailNode: EmailNode,
  searchNode: SearchNode,
  whoisNode: WhoisNode,
  threatIntelNode: ThreatIntelNode,
  docMetaNode: DocMetaNode,
  urlTraceNode: UrlTraceNode,
  pasteNode: PasteNode,
  faviconNode: FaviconNode,
  takeoverNode: TakeoverNode,
  cveNode: CveNode,
  s3Node: S3Node,
  twitterNode: TwitterNode,
  urlhausNode: UrlhausNode,
  vtRepNode: VtRepNode,
  mapperNode: MapperNode,
  caseMetaNode: CaseMetaNode,
  bikroyNode: BikroyNode,
  bdjobsNode: BdjobsNode,
  telegramGlobalNode: TelegramGlobalNode,
  overpassNode: OverpassNode,
};

const edgeTypes: EdgeTypes = {
  redBezier: RedBezierEdge,
};

const defaultEdgeOptions = {
  type: 'redBezier',
};

const connectionLineStyle = {
  stroke: '#ff4d4d',
  strokeWidth: 2,
};

interface OsintCanvasProps {
  projectId: string | null;
  onBackToDashboard: () => void;
}

function OsintCanvas({ projectId, onBackToDashboard }: OsintCanvasProps) {
  const [draggedNodeType, setDraggedNodeType] = useState<DeployableOsintNodeType | null>(null);
  const [isDropActive, setIsDropActive] = useState(false);
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);

  const projects = useCanvasStore((state) => state.projects);
  const currentProjectId = useCanvasStore((state) => state.currentProjectId);
  const loadProject = useCanvasStore((state) => state.loadProject);
  const nodes = useCanvasStore((state) => state.nodes);
  const edges = useCanvasStore((state) => state.edges);
  const alertMessage = useCanvasStore((state) => state.alertMessage);
  const clearAlert = useCanvasStore((state) => state.clearAlert);
  const onNodesChange = useCanvasStore((state) => state.onNodesChange);
  const onEdgesChange = useCanvasStore((state) => state.onEdgesChange);
  const onConnect = useCanvasStore((state) => state.onConnect);
  const deployNode = useCanvasStore((state) => state.deployNode);
  const isHydrated = useCanvasStore((state) => state.isHydrated);
  const clearCanvas = useCanvasStore((state) => state.clearCanvas);
  const resetToSampleCanvas = useCanvasStore((state) => state.resetToSampleCanvas);
  const autoLayoutNodes = useCanvasStore((state) => state.autoLayoutNodes);
  const injectMobileImage = useCanvasStore((state) => state.injectMobileImage);
  const setViewportState = useCanvasStore((state) => state.setViewportState);
  const exportProject = useCanvasStore((state) => state.exportProject);
  const importProject = useCanvasStore((state) => state.importProject);
  const setAlertMessage = useCanvasStore((state) => state.setAlertMessage);

  const projectFileInputRef = useRef<HTMLInputElement | null>(null);
  const { fitView, screenToFlowPosition, getViewport, setViewport } = useReactFlow();

  const handleMobileImageReceived = useCallback(
    ({ targetId, imageBase64 }: MobileSyncImagePayload) => {
      const viewportCenter = screenToFlowPosition({
        x: window.innerWidth / 2,
        y: window.innerHeight / 2,
      });
      const offsetX = Math.round((Math.random() - 0.5) * 180);
      const offsetY = Math.round((Math.random() - 0.5) * 140);

      injectMobileImage({
        targetId,
        imageBase64,
        position: {
          x: Math.round(viewportCenter.x - 128 + offsetX),
          y: Math.round(viewportCenter.y - 110 + offsetY),
        },
        title: 'Mobile Upload',
      });
    },
    [injectMobileImage, screenToFlowPosition],
  );

  const { isConnected: isMobileSyncConnected, syncPin } = useMobileSync({
    onImageReceived: handleMobileImageReceived,
  });

  useEffect(() => {
    if (projectId && projectId !== currentProjectId) {
      loadProject(projectId);
    }
  }, [currentProjectId, loadProject, projectId]);

  const activeProject = useMemo(
    () =>
      projects.find((p) => p.id === (projectId ?? currentProjectId)) ?? null,
    [currentProjectId, projectId, projects],
  );

  const handleIsValidConnection = useCallback(
    (connection: Connection) => isValidOsintConnection(connection, nodes),
    [nodes],
  );

  const handleToolbarNodeDragStart = useCallback(
    (event: DragEvent<HTMLButtonElement>, nodeType: DeployableOsintNodeType) => {
      setDraggedNodeType(nodeType);
      event.dataTransfer.setData(NODE_DRAG_MIME_TYPE, nodeType);
      event.dataTransfer.setData('text/plain', nodeType);
      event.dataTransfer.effectAllowed = 'move';
    },
    [],
  );

  const handleToolbarNodeDragEnd = useCallback(() => {
    setDraggedNodeType(null);
    setIsDropActive(false);
  }, []);

  const handleCanvasDragOver = useCallback(
    (event: DragEvent<HTMLDivElement>) => {
      if (draggedNodeType === null && !hasDraggedNodeType(event.dataTransfer)) {
        return;
      }
      event.preventDefault();
      event.dataTransfer.dropEffect = 'move';
      if (!isDropActive) {
        setIsDropActive(true);
      }
    },
    [draggedNodeType, isDropActive],
  );

  const handleCanvasDragLeave = useCallback((event: DragEvent<HTMLDivElement>) => {
    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
      setIsDropActive(false);
    }
  }, []);

  const handleCanvasDrop = useCallback(
    (event: DragEvent<HTMLDivElement>) => {
      const nodeType = readDraggedNodeType(event.dataTransfer) ?? draggedNodeType;
      setDraggedNodeType(null);
      setIsDropActive(false);
      if (!nodeType) return;

      event.preventDefault();
      const flowPosition = screenToFlowPosition({
        x: event.clientX,
        y: event.clientY,
      });
      deployNode(nodeType, computeDroppedNodePosition(flowPosition));
    },
    [deployNode, draggedNodeType, screenToFlowPosition],
  );

  const handleExportCase = useCallback(() => {
    const payload = buildCaseExportPayload(nodes, edges);
    const json = JSON.stringify(payload, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'osint_case.json';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, [edges, nodes]);

  const handleSaveProject = useCallback(() => {
    exportProject(getViewport());
  }, [exportProject, getViewport]);

  const handleLoadProjectClick = useCallback(() => {
    projectFileInputRef.current?.click();
  }, []);

  const handleImportProjectFile = useCallback(
    async (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0];
      event.target.value = '';
      if (!file) return;
      try {
        const text = await file.text();
        const result = importProject(text);
        if (result.ok && result.viewport) {
          window.requestAnimationFrame(() => {
            setViewport(result.viewport!, { duration: 200 });
          });
        }
      } catch {
        setAlertMessage('Failed to read the selected project JSON file.');
      }
    },
    [importProject, setAlertMessage, setViewport],
  );

  const handleClearCanvas = useCallback(() => {
    void clearCanvas();
  }, [clearCanvas]);

  const handleAutoLayout = useCallback(() => {
    autoLayoutNodes('LR');
    window.requestAnimationFrame(() => {
      fitView({ padding: 0.22, duration: 280 });
    });
  }, [autoLayoutNodes, fitView]);

  const proOptions = useMemo(() => ({ hideAttribution: true }), []);

  return (
    <main
      className={`relative h-screen w-screen bg-[#f5f5f5] transition-shadow ${
        isDropActive ? 'ring-2 ring-inset ring-[#ff4d4d]/40' : ''
      }`}
      data-testid="osint-canvas-root"
      data-hydrated={isHydrated ? 'true' : 'false'}
      data-drop-active={isDropActive ? 'true' : 'false'}
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onConnect={onConnect}
        onMoveEnd={(_event, viewport) => setViewportState(viewport)}
        onDragOver={handleCanvasDragOver}
        onDragLeave={handleCanvasDragLeave}
        onDrop={handleCanvasDrop}
        isValidConnection={handleIsValidConnection}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        defaultEdgeOptions={defaultEdgeOptions}
        connectionLineType={ConnectionLineType.Bezier}
        connectionLineStyle={connectionLineStyle}
        fitView
        fitViewOptions={{ padding: 0.22, maxZoom: 0.94 }}
        minZoom={0.25}
        maxZoom={2}
        proOptions={proOptions}
        deleteKeyCode={['Backspace', 'Delete']}
      >
        <Background
          variant={BackgroundVariant.Dots}
          gap={22}
          size={1.25}
          color="#d4d4d4"
        />

        {/* Top-left floating toolbar with Back to Dashboard, Add Image Node, OSINT tools, and Models button */}
        <Panel position="top-left" className="!m-4 flex flex-col items-start gap-2.5">
          <div
            data-testid="main-toolbar"
            className="flex flex-wrap items-center gap-0.5 rounded-xl border border-neutral-200/90 bg-white/95 p-1 shadow-sm backdrop-blur-xs"
          >
            <button
              type="button"
              onClick={onBackToDashboard}
              aria-label="Back to Projects Dashboard"
              data-testid="back-to-dashboard-btn"
              title="Return to Projects Dashboard"
              className="inline-flex items-center gap-1 rounded-lg border border-neutral-200 bg-white px-2 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ArrowLeft className="h-3 w-3" />
              <span>Projects</span>
            </button>

            {activeProject && (
              <span
                data-testid="active-project-badge"
                title={activeProject.name}
                className="max-w-[140px] truncate rounded-md bg-neutral-100 px-2 py-1 text-[11px] font-semibold text-neutral-800 shrink-0"
              >
                {activeProject.name}
              </span>
            )}

            <div className="mx-0.5 h-5 w-px bg-neutral-200 hidden sm:block" aria-hidden="true" />

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'imageNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('imageNode')}
              aria-label="Add Image Node"
              data-testid="add-image-node-btn"
              data-node-type="imageNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg bg-neutral-900 px-2 py-1.5 text-[11px] font-medium text-white transition-colors hover:bg-neutral-800 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Plus className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">Image</span>
            </button>

            <div className="mx-0.5 h-5 w-px bg-neutral-200 hidden sm:block" aria-hidden="true" />

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'chatNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('chatNode')}
              aria-label="Add Chat Node"
              data-testid="add-chat-node-btn"
              data-node-type="chatNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <MessageSquarePlus className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">Chat</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'resultNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('resultNode')}
              aria-label="Add Result Node"
              data-testid="add-result-node-btn"
              data-node-type="resultNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <FileText className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">Result</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'ocrNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('ocrNode')}
              aria-label="Add OCR Node"
              data-testid="add-ocr-node-btn"
              data-node-type="ocrNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ScanText className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">OCR</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'exifNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('exifNode')}
              aria-label="Add EXIF Node"
              data-testid="add-exif-node-btn"
              data-node-type="exifNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Camera className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">EXIF</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'enhanceNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('enhanceNode')}
              aria-label="Add Enhance Node"
              data-testid="add-enhance-node-btn"
              data-node-type="enhanceNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Sparkles className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">Enhance</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'mapNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('mapNode')}
              aria-label="Add Map Node"
              data-testid="add-map-node-btn"
              data-node-type="mapNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <MapPin className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Map</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'reverseSearchNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('reverseSearchNode')}
              aria-label="Add Reverse Search Node"
              data-testid="add-reverse-search-node-btn"
              data-node-type="reverseSearchNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Globe className="h-3 w-3 pointer-events-none" />
              <span className="pointer-events-none">RevSearch</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'faceNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('faceNode')}
              aria-label="Add Face Node"
              data-testid="add-face-node-btn"
              data-node-type="faceNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ScanFace className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Face</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'videoNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('videoNode')}
              aria-label="Add Video Node"
              data-testid="add-video-node-btn"
              data-node-type="videoNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Film className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Video</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'dorkNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('dorkNode')}
              aria-label="Add Dork Node"
              data-testid="add-dork-node-btn"
              data-node-type="dorkNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Terminal className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Dork</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'forensicsNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('forensicsNode')}
              aria-label="Add Forensics Node"
              data-testid="add-forensics-node-btn"
              data-node-type="forensicsNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ScanSearch className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Forensics</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'geoSpyNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('geoSpyNode')}
              aria-label="Add GeoSpy Node"
              data-testid="add-geospy-node-btn"
              data-node-type="geoSpyNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Compass className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">GeoSpy</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'geoIntelNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('geoIntelNode')}
              aria-label="Add GeoIntel Node"
              data-testid="add-geointel-node-btn"
              data-node-type="geoIntelNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Radar className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">GeoIntel</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'pivotNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('pivotNode')}
              aria-label="Add Pivot Node"
              data-testid="add-pivot-node-btn"
              data-node-type="pivotNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <UserSearch className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Pivot</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'dopplerNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('dopplerNode')}
              aria-label="Add Doppler Node"
              data-testid="add-doppler-node-btn"
              data-node-type="dopplerNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Activity className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Doppler</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'suspectNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('suspectNode')}
              aria-label="Add Mockup Node"
              data-testid="add-suspect-node-btn"
              data-node-type="suspectNode"
              title="Mockup — Conceptual Face Mockup (NOT forensic)"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <UserRoundSearch className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Mockup</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'shodanNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('shodanNode')}
              aria-label="Add Shodan Node"
              data-testid="add-shodan-node-btn"
              data-node-type="shodanNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Server className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Shodan</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'archiveNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('archiveNode')}
              aria-label="Add Archive Node"
              data-testid="add-archive-node-btn"
              data-node-type="archiveNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <History className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Archive</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'identityNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('identityNode')}
              aria-label="Add Identity Node"
              data-testid="add-identity-node-btn"
              data-node-type="identityNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Fingerprint className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Identity</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'domainNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('domainNode')}
              aria-label="Add Domain Recon Node"
              data-testid="add-domain-node-btn"
              data-node-type="domainNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Network className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Domain</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'breachNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('breachNode')}
              aria-label="Add Breach Intel Node"
              data-testid="add-breach-node-btn"
              data-node-type="breachNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ShieldAlert className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Breach</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'cryptoNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('cryptoNode')}
              aria-label="Add Crypto Recon Node"
              data-testid="add-crypto-node-btn"
              data-node-type="cryptoNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Wallet className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Crypto</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'webNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('webNode')}
              aria-label="Add Web Stack Node"
              data-testid="add-web-node-btn"
              data-node-type="webNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Code className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Web</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'ipIntelNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('ipIntelNode')}
              aria-label="Add IP Intel Node"
              data-testid="add-ip-intel-node-btn"
              data-node-type="ipIntelNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <MapPin className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">IP Intel</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'phoneNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('phoneNode')}
              aria-label="Add Phone Intel Node"
              data-testid="add-phone-node-btn"
              data-node-type="phoneNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Phone className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Phone</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'codeNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('codeNode')}
              aria-label="Add Code Recon Node"
              data-testid="add-code-node-btn"
              data-node-type="codeNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <GitBranch className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Code</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'geoNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('geoNode')}
              aria-label="Add Geo Locate Node"
              data-testid="add-geo-node-btn"
              data-node-type="geoNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Compass className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Geo</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'textNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('textNode')}
              aria-label="Add Text Extraction Node"
              data-testid="add-text-node-btn"
              data-node-type="textNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <FileText className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Text</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'reportNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('reportNode')}
              aria-label="Add Intelligence Report Node"
              data-testid="add-report-node-btn"
              data-node-type="reportNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <FileDown className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Report</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'socialNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('socialNode')}
              aria-label="Add Social Intel Node"
              data-testid="add-social-node-btn"
              data-node-type="socialNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Users className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Social</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'blueskyNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('blueskyNode')}
              aria-label="Add Bluesky Intel Node"
              data-testid="add-bluesky-node-btn"
              data-node-type="blueskyNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <AtSign className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Bluesky</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'emailNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('emailNode')}
              aria-label="Add Email Intel Node"
              data-testid="add-email-node-btn"
              data-node-type="emailNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Mail className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Email</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'searchNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('searchNode')}
              aria-label="Add Web Search Node"
              data-testid="add-search-node-btn"
              data-node-type="searchNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Search className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Search</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'whoisNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('whoisNode')}
              aria-label="Add WHOIS / RDAP Node"
              data-testid="add-whois-node-btn"
              data-node-type="whoisNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <FileSearch className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">WHOIS</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'threatIntelNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('threatIntelNode')}
              aria-label="Add Threat Intel Node"
              data-testid="add-threat-intel-node-btn"
              data-node-type="threatIntelNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Bug className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Threat</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'docMetaNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('docMetaNode')}
              aria-label="Add Document Metadata Node"
              data-testid="add-doc-meta-node-btn"
              data-node-type="docMetaNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <FileScan className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">DocMeta</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'urlTraceNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('urlTraceNode')}
              aria-label="Add URL Tracer Node"
              data-testid="add-url-trace-node-btn"
              data-node-type="urlTraceNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Route className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">URL Trace</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'pasteNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('pasteNode')}
              aria-label="Add Paste Intel Node"
              data-testid="add-paste-node-btn"
              data-node-type="pasteNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Clipboard className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Paste</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'faviconNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('faviconNode')}
              aria-label="Add Favicon Hash Node"
              data-testid="add-favicon-node-btn"
              data-node-type="faviconNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ImageIcon className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Favicon</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'takeoverNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('takeoverNode')}
              aria-label="Add Subdomain Takeover Node"
              data-testid="add-takeover-node-btn"
              data-node-type="takeoverNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <AlertTriangle className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Takeover</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'cveNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('cveNode')}
              aria-label="Add CVE Search Node"
              data-testid="add-cve-node-btn"
              data-node-type="cveNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ShieldX className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">CVE</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 's3Node')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('s3Node')}
              aria-label="Add S3 Bucket Scanner Node"
              data-testid="add-s3-node-btn"
              data-node-type="s3Node"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Cloud className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">S3 Scan</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'twitterNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('twitterNode')}
              aria-label="Add X / Twitter Intel Node"
              data-testid="add-twitter-node-btn"
              data-node-type="twitterNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <MessageCircle className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Twitter</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'urlhausNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('urlhausNode')}
              aria-label="Add URLhaus Malware Intel Node"
              data-testid="add-urlhaus-node-btn"
              data-node-type="urlhausNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <AlertOctagon className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">URLhaus</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'vtRepNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('vtRepNode')}
              aria-label="Add VirusTotal Passive DNS & Reputation Node"
              data-testid="add-vtrep-node-btn"
              data-node-type="vtRepNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Shield className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">VT pDNS</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'mapperNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('mapperNode')}
              aria-label="Add Entity Mapper Node"
              data-testid="add-mapper-node-btn"
              data-node-type="mapperNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Share2 className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Mapper</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'caseMetaNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('caseMetaNode')}
              aria-label="Add Case Metadata Node"
              data-testid="add-case-meta-node-btn"
              data-node-type="caseMetaNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <FolderOpen className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Case Meta</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'bikroyNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('bikroyNode')}
              aria-label="Add Bikroy BD Intel Node"
              data-testid="add-bikroy-node-btn"
              data-node-type="bikroyNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <ShoppingBag className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Bikroy</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) => handleToolbarNodeDragStart(e, 'bdjobsNode')}
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('bdjobsNode')}
              aria-label="Add BDJobs Intel Node"
              data-testid="add-bdjobs-node-btn"
              data-node-type="bdjobsNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Briefcase className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">BDJobs</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) =>
                handleToolbarNodeDragStart(e, 'telegramGlobalNode')
              }
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('telegramGlobalNode')}
              aria-label="Add Telegram Global Search Node"
              data-testid="add-telegram-global-node-btn"
              data-node-type="telegramGlobalNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Send className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Telegram</span>
            </button>

            <button
              type="button"
              draggable
              onDragStart={(e) =>
                handleToolbarNodeDragStart(e, 'overpassNode')
              }
              onDragEnd={handleToolbarNodeDragEnd}
              onClick={() => deployNode('overpassNode')}
              aria-label="Add Overpass Geolocation Node"
              data-testid="add-overpass-node-btn"
              data-node-type="overpassNode"
              title="Click to add or drag onto canvas"
              className="inline-flex cursor-grab select-none items-center gap-1 rounded-lg px-1 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100 hover:text-neutral-900 active:cursor-grabbing focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Compass className="h-3 w-3 text-[#ff4d4d] pointer-events-none" />
              <span className="pointer-events-none">Overpass</span>
            </button>

            <button
              type="button"
              onClick={() => fitView({ padding: 0.22, duration: 280 })}
              aria-label="Fit canvas to nodes"
              title="Fit canvas to nodes"
              className="inline-flex items-center gap-1 rounded-lg px-1.5 py-1.5 text-[11px] font-medium text-neutral-500 transition-colors hover:bg-neutral-100 hover:text-neutral-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Maximize2 className="h-3 w-3" />
            </button>

            <div className="mx-0.5 h-5 w-px bg-neutral-200 hidden sm:block" aria-hidden="true" />

            <button
              type="button"
              onClick={handleAutoLayout}
              aria-label="Auto-Layout"
              data-testid="auto-layout-btn"
              title="Organize canvas nodes by connection hierarchy (DAG)"
              className="inline-flex items-center gap-1 rounded-lg border border-neutral-200 bg-white px-2 py-1.5 text-[11px] font-medium text-neutral-800 transition-colors hover:bg-neutral-50 hover:border-neutral-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Workflow className="h-3 w-3 text-[#ff4d4d]" />
              <span>Auto-Layout</span>
            </button>

            <button
              type="button"
              onClick={handleSaveProject}
              aria-label="Save Project JSON"
              data-testid="save-project-btn"
              title="Export canvas investigation (nodes, edges, viewport) to JSON"
              className="inline-flex items-center gap-1 rounded-lg border border-gray-700 bg-gray-900 px-2 py-1.5 text-[11px] font-medium text-gray-100 transition-colors hover:border-gray-600 hover:bg-gray-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gray-500 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="h-3 w-3 text-gray-300" />
              <span>Save</span>
            </button>

            <button
              type="button"
              onClick={handleLoadProjectClick}
              aria-label="Load Project JSON"
              data-testid="load-project-btn"
              title="Import canvas investigation from a saved JSON file"
              className="inline-flex items-center gap-1 rounded-lg border border-gray-700 bg-gray-900 px-2 py-1.5 text-[11px] font-medium text-gray-100 transition-colors hover:border-gray-600 hover:bg-gray-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-gray-500 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Upload className="h-3 w-3 text-gray-300" />
              <span>Load</span>
            </button>

            <input
              ref={projectFileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={(e) => void handleImportProjectFile(e)}
              data-testid="load-project-file-input"
              aria-hidden="true"
              tabIndex={-1}
              className="hidden"
            />

            <button
              type="button"
              onClick={handleExportCase}
              aria-label="Export Case"
              className="inline-flex items-center gap-1 rounded-lg border border-neutral-200 bg-white px-2 py-1.5 text-[11px] font-medium text-neutral-800 transition-colors hover:bg-neutral-50 hover:border-neutral-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 whitespace-nowrap shrink-0"
            >
              <Download className="h-3 w-3" />
              <span>Export</span>
            </button>

            <button
              type="button"
              onClick={handleClearCanvas}
              aria-label="Clear Canvas"
              className="inline-flex items-center gap-1 rounded-lg border border-neutral-200 bg-white px-2 py-1.5 text-[11px] font-medium text-neutral-700 transition-colors hover:border-red-200 hover:bg-red-50/70 hover:text-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3 w-3" />
              <span>Clear</span>
            </button>

            <div className="mx-0.5 h-5 w-px bg-neutral-200 hidden sm:block" aria-hidden="true" />

            {/* Mobile Companion WebSocket Sync Status Indicator */}
            <div
              data-testid="ws-sync-indicator"
              data-status={isMobileSyncConnected ? 'connected' : 'disconnected'}
              title={
                isMobileSyncConnected
                  ? `Mobile sync connected (/sync${syncPin ? ` · PIN: ${syncPin}` : ''})`
                  : 'Mobile sync disconnected (/sync)'
              }
              aria-label={
                isMobileSyncConnected
                  ? 'Mobile sync connected'
                  : 'Mobile sync disconnected'
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-neutral-200 bg-white px-2 py-1.5 text-[11px] font-medium text-neutral-600 whitespace-nowrap shrink-0"
            >
              <span
                data-testid="ws-sync-dot"
                className={`h-2 w-2 rounded-full transition-colors ${
                  isMobileSyncConnected ? 'bg-emerald-500' : 'bg-red-500'
                }`}
                aria-hidden="true"
              />
              <span>Sync</span>
            </div>
          </div>

          {/* Non-blocking accessible alert banner */}
          {alertMessage && (
            <div
              role="alert"
              data-testid="canvas-alert"
              className="flex max-w-xl items-center justify-between gap-3 rounded-xl border border-red-200 bg-white px-3.5 py-2.5 text-xs text-red-700 shadow-sm"
            >
              <div className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-red-600" aria-hidden="true" />
                <span>{alertMessage}</span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                {(alertMessage.toLowerCase().includes('api key') ||
                  alertMessage.toLowerCase().includes('settings')) && (
                  <button
                    type="button"
                    data-testid="alert-open-settings-btn"
                    onClick={() => {
                      clearAlert();
                      setIsSettingsOpen(true);
                    }}
                    className="inline-flex items-center gap-1 rounded-md bg-neutral-900 px-2.5 py-1 text-[11px] font-medium text-white transition-colors hover:bg-neutral-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900 cursor-pointer"
                  >
                    <Settings className="h-3 w-3" aria-hidden="true" />
                    <span>Open Settings</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={clearAlert}
                  aria-label="Dismiss alert"
                  className="rounded p-1 text-red-400 transition-colors hover:bg-red-50 hover:text-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </Panel>

        <Controls position="bottom-left" showInteractive={false} />
        <MiniMap
          position="bottom-right"
          pannable
          zoomable
          nodeColor={(node) => {
            if (node.type === 'chatNode') return '#ff4d4d';
            if (node.type === 'cropNode') return '#fb7185';
            if (node.type === 'resultNode') return '#171717';
            if (node.type === 'reportNode') return '#171717';
            if (node.type === 'mapperNode') return '#171717';
            if (
              node.type === 'ocrNode' ||
              node.type === 'exifNode' ||
              node.type === 'enhanceNode' ||
              node.type === 'mapNode' ||
              node.type === 'reverseSearchNode' ||
              node.type === 'faceNode' ||
              node.type === 'videoNode' ||
              node.type === 'dorkNode' ||
              node.type === 'forensicsNode' ||
              node.type === 'geoSpyNode' ||
              node.type === 'geoIntelNode' ||
              node.type === 'pivotNode' ||
              node.type === 'dopplerNode' ||
              node.type === 'shodanNode' ||
              node.type === 'archiveNode' ||
              node.type === 'identityNode' ||
              node.type === 'domainNode' ||
              node.type === 'breachNode' ||
              node.type === 'cryptoNode' ||
              node.type === 'webNode' ||
              node.type === 'ipIntelNode' ||
              node.type === 'phoneNode' ||
              node.type === 'codeNode' ||
              node.type === 'geoNode' ||
              node.type === 'textNode' ||
              node.type === 'socialNode' ||
              node.type === 'blueskyNode' ||
              node.type === 'emailNode' ||
              node.type === 'searchNode' ||
              node.type === 'whoisNode' ||
              node.type === 'threatIntelNode' ||
              node.type === 'docMetaNode' ||
              node.type === 'urlTraceNode' ||
              node.type === 'pasteNode' ||
              node.type === 'faviconNode' ||
              node.type === 'takeoverNode' ||
              node.type === 'cveNode' ||
              node.type === 's3Node' ||
              node.type === 'twitterNode' ||
              node.type === 'urlhausNode' ||
              node.type === 'vtRepNode' ||
              node.type === 'caseMetaNode' ||
              node.type === 'bikroyNode' ||
              node.type === 'bdjobsNode' ||
              node.type === 'telegramGlobalNode' ||
              node.type === 'overpassNode'
            ) {
              return '#525252';
            }
            return '#a3a3a3';
          }}
          maskColor="rgba(245, 245, 245, 0.72)"
        />
      </ReactFlow>

      {isHydrated && nodes.length === 0 && (
        <div
          data-testid="empty-canvas-state"
          className="pointer-events-none absolute inset-0 flex items-center justify-center p-6"
        >
          <div className="pointer-events-auto flex flex-col items-center gap-2 rounded-xl border border-neutral-200/90 bg-white/95 px-5 py-4 text-center shadow-xs">
            <p className="text-xs font-medium text-neutral-700">
              Canvas cleared. Add an Image, Chat, or OSINT tool node from the toolbar.
            </p>
            <button
              type="button"
              onClick={resetToSampleCanvas}
              className="text-xs font-medium text-neutral-500 underline-offset-4 transition-colors hover:text-neutral-900 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-900"
            >
              Restore Sample Case
            </button>
          </div>
        </div>
      )}

      <GlobalSettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
      />
    </main>
  );
}

export default function App() {
  const [currentView, setCurrentView] = useState<'dashboard' | 'canvas'>('dashboard');
  const [projectId, setProjectId] = useState<string | null>(null);

  const currentProjectId = useCanvasStore((state) => state.currentProjectId);
  const hydrateFromIndexedDb = useCanvasStore((state) => state.hydrateFromIndexedDb);

  useEffect(() => {
    void hydrateFromIndexedDb();
  }, [hydrateFromIndexedDb]);

  useEffect(() => {
    const handleUnloadFlush = () => {
      flushPendingCanvasSave();
    };
    const handleVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        flushCanvasOnVisibilityHidden();
      }
    };
    window.addEventListener('beforeunload', handleUnloadFlush);
    window.addEventListener('pagehide', handleUnloadFlush);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    window.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      window.removeEventListener('beforeunload', handleUnloadFlush);
      window.removeEventListener('pagehide', handleUnloadFlush);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, []);

  const handleSelectProject = useCallback((selectedProjectId: string) => {
    setProjectId(selectedProjectId);
    setCurrentView('canvas');
  }, []);

  const handleBackToDashboard = useCallback(() => {
    flushCanvasOnVisibilityHidden();
    setCurrentView('dashboard');
  }, []);

  if (currentView === 'dashboard') {
    return (
      <>
        <Dashboard onSelectProject={handleSelectProject} />
        <ToastContainer />
      </>
    );
  }

  return (
    <ReactFlowProvider>
      <OsintCanvas
        projectId={projectId ?? currentProjectId}
        onBackToDashboard={handleBackToDashboard}
      />
      <ToastContainer />
    </ReactFlowProvider>
  );
}
