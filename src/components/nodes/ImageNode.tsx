import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type FormEvent,
  type MouseEvent,
  type TouchEvent,
} from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Crop,
  ExternalLink,
  Image as ImageIcon,
  Link2,
  Loader2,
  MapPin,
  ScanFace,
  Search,
  Sparkles,
  Upload,
} from 'lucide-react';
import type { ImageNodeData } from '../../types/osint';
import { useCanvasStore } from '../../store/useCanvasStore';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { buildSourceImageSignature } from '../../utils/canvasPersistence';
import { fetchImageOsintMetadata } from '../../utils/imageMeta';
import {
  REVERSE_IMAGE_ENGINES,
  runBackendReverseImageSearch,
  type ReverseImageEngineId,
  type ReverseImageSearchResult,
} from '../../utils/reverseSearch';
import {
  clientPointToContainerPoint,
  mapDisplaySelectionToSourceRect,
  normalizeSelectionRect,
  type DisplayRect,
} from '../../utils/imageCrop';

export function ImageNode({ id, data, selected }: NodeProps<ImageNodeData>) {
  const updateImageNodeTitle = useCanvasStore(
    (state) => state.updateImageNodeTitle,
  );
  const updateImageNodeImage = useCanvasStore(
    (state) => state.updateImageNodeImage,
  );
  const updateImageNodeData = useCanvasStore(
    (state) => state.updateImageNodeData,
  );
  const spawnCropNode = useCanvasStore((state) => state.spawnCropNode);
  const analyzeImageOsintForNode = useCanvasStore(
    (state) => state.analyzeImageOsintForNode,
  );
  const synthesizeReverseSearchForNode = useCanvasStore(
    (state) => state.synthesizeReverseSearchForNode,
  );
  const isAnalyzingAi = useCanvasStore((state) =>
    Boolean(state.analyzingImageOsintIds[id]),
  );
  const isSynthesizingReverse = useCanvasStore((state) =>
    Boolean(state.synthesizingReverseSearchIds[id]),
  );

  const fileInputRef = useRef<HTMLInputElement>(null);
  const imgRef = useRef<HTMLImageElement>(null);
  const overlayRef = useRef<SVGSVGElement>(null);
  const dragStartRef = useRef<{ x: number; y: number } | null>(null);

  const [imageError, setImageError] = useState(false);
  const [isDragOver, setIsDragOver] = useState(false);
  const [isCropping, setIsCropping] = useState(false);
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(
    null,
  );
  const [selectionRect, setSelectionRect] = useState<DisplayRect | null>(null);

  const [urlInput, setUrlInput] = useState('');
  const [isLoadingMeta, setIsLoadingMeta] = useState(false);
  const [metaError, setMetaError] = useState<string | null>(null);
  const [openMetaSections, setOpenMetaSections] = useState<{
    exif: boolean;
    xmp: boolean;
    iptc: boolean;
    raw: boolean;
    detailed: boolean;
    rawHex: boolean;
  }>({
    exif: true,
    xmp: true,
    iptc: true,
    raw: false,
    detailed: false,
    rawHex: false,
  });
  const [copiedDeepJson, setCopiedDeepJson] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const [selectedEngines, setSelectedEngines] = useState<ReverseImageEngineId[]>([
    'google-lens',
    'yandex',
    'bing',
    'tineye',
  ]);
  const [isRunningReverseSearch, setIsRunningReverseSearch] = useState(false);
  const [reverseSearchError, setReverseSearchError] = useState<string | null>(
    null,
  );
  const [showPimEyesPrompt, setShowPimEyesPrompt] = useState(false);

  const hasValidImage = Boolean(data.imageUrl) && !imageError;
  const metaSignature = useMemo(
    () => buildSourceImageSignature(id, data.imageUrl),
    [id, data.imageUrl],
  );

  useEffect(() => {
    setImageError(false);
    dragStartRef.current = null;
    setIsCropping(false);
    setDragStart(null);
    setSelectionRect(null);
    setMetaError(null);
    setReverseSearchError(null);
    setShowPimEyesPrompt(false);
    setAiError(null);
  }, [data.imageUrl]);

  // Automatically extract EXIF metadata via POST /api/osint/image-meta when an image is provided
  useEffect(() => {
    if (!data.imageUrl || !metaSignature) {
      setIsLoadingMeta(false);
      setMetaError(null);
      return;
    }

    if (data.metaSignature === metaSignature && data.metadata) {
      setIsLoadingMeta(false);
      setMetaError(null);
      return;
    }

    let cancelled = false;
    const runExtract = async () => {
      setIsLoadingMeta(true);
      setMetaError(null);
      try {
        const isDataUrl = data.imageUrl!.startsWith('data:');
        const labelCandidate = data.sourceLabel?.trim();
        const fileName =
          labelCandidate &&
          labelCandidate !== 'Unassigned' &&
          labelCandidate !== 'Image URL' &&
          !labelCandidate.startsWith('From ')
            ? labelCandidate
            : undefined;
        const metadata = await fetchImageOsintMetadata({
          ...(isDataUrl
            ? { imageBase64: data.imageUrl }
            : { imageUrl: data.imageUrl }),
          ...(fileName ? { fileName } : {}),
        });
        if (cancelled) return;
        updateImageNodeData(id, {
          metadata,
          metaSignature,
          ...(metadata.dimensions ? { dimensions: metadata.dimensions } : {}),
        });
      } catch (error) {
        if (cancelled) return;
        setMetaError(
          error instanceof Error
            ? error.message
            : 'Failed to extract EXIF metadata.',
        );
      } finally {
        if (!cancelled) {
          setIsLoadingMeta(false);
        }
      }
    };

    void runExtract();

    return () => {
      cancelled = true;
    };
  }, [
    data.imageUrl,
    data.metaSignature,
    data.metadata,
    id,
    metaSignature,
    updateImageNodeData,
  ]);

  useEffect(() => {
    if (!isCropping) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        dragStartRef.current = null;
        setIsCropping(false);
        setDragStart(null);
        setSelectionRect(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isCropping]);

  const loadImageFile = (file: File) => {
    if (!file.type.startsWith('image/')) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        dragStartRef.current = null;
        setImageError(false);
        setIsCropping(false);
        setDragStart(null);
        setSelectionRect(null);
        updateImageNodeImage(id, reader.result, file.name);
      }
    };
    reader.readAsDataURL(file);
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    loadImageFile(file);
    event.target.value = '';
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    setIsDragOver(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      loadImageFile(file);
      return;
    }
    const droppedUrl =
      event.dataTransfer.getData('text/uri-list') ||
      event.dataTransfer.getData('text/plain');
    if (droppedUrl && /^https?:\/\//i.test(droppedUrl.trim())) {
      const cleanUrl = droppedUrl.trim();
      updateImageNodeImage(id, cleanUrl, 'Image URL');
      setUrlInput('');
    }
  };

  const handleUrlSubmit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) return;
    if (!/^https?:\/\//i.test(trimmed) && !trimmed.startsWith('data:image/')) {
      setMetaError('Enter a valid http:// or https:// image URL.');
      return;
    }
    setMetaError(null);
    setImageError(false);
    updateImageNodeImage(id, trimmed, 'Image URL');
    setUrlInput('');
  };

  const handleRunAiAnalysis = async () => {
    setAiError(null);
    const result = await analyzeImageOsintForNode(id);
    if (!result.ok && result.error) {
      setAiError(result.error);
    }
  };

  const toggleReverseEngine = (engineId: ReverseImageEngineId) => {
    setSelectedEngines((prev) =>
      prev.includes(engineId)
        ? prev.filter((item) => item !== engineId)
        : [...prev, engineId],
    );
  };

  const handleRunReverseSearch = async () => {
    if (!data.imageUrl) return;
    if (selectedEngines.length === 0) {
      setReverseSearchError('Select at least one reverse search engine.');
      return;
    }
    setIsRunningReverseSearch(true);
    setReverseSearchError(null);
    try {
      const isDataUrl = data.imageUrl.startsWith('data:');
      const response = await runBackendReverseImageSearch({
        imageUrl: isDataUrl ? '' : data.imageUrl,
        base64: isDataUrl ? data.imageUrl : undefined,
        engines: selectedEngines,
      });
      updateImageNodeData(id, {
        reverseSearchResults: response.results,
      });
    } catch (error) {
      setReverseSearchError(
        error instanceof Error
          ? error.message
          : 'Failed to run reverse image search.',
      );
    } finally {
      setIsRunningReverseSearch(false);
    }
  };

  const handleOpenPimEyes = () => {
    setShowPimEyesPrompt(true);
    window.open('https://pimeyes.com/en', '_blank', 'noopener,noreferrer');
  };

  const handleAnalyzeReverseSearch = async () => {
    setAiError(null);
    const result = await synthesizeReverseSearchForNode(id);
    if (!result.ok && result.error) {
      setAiError(result.error);
    }
  };

  const openFilePicker = () => {
    fileInputRef.current?.click();
  };

  const toggleCropMode = () => {
    if (!hasValidImage) return;
    dragStartRef.current = null;
    setIsCropping((prev) => !prev);
    setDragStart(null);
    setSelectionRect(null);
  };

  const getOverlayPointFromClient = useCallback(
    (
      clientX: number,
      clientY: number,
    ): {
      point: { x: number; y: number };
      width: number;
      height: number;
    } | null => {
      const svg = overlayRef.current;
      if (!svg) return null;
      const bounds = svg.getBoundingClientRect();
      const parentEl = svg.parentElement;
      return clientPointToContainerPoint(clientX, clientY, {
        left: bounds.left,
        top: bounds.top,
        width: bounds.width,
        height: bounds.height,
        localWidth: svg.clientWidth || parentEl?.clientWidth || bounds.width,
        localHeight: svg.clientHeight || parentEl?.clientHeight || bounds.height,
      });
    },
    [],
  );

  const completeCropAtClientPoint = useCallback(
    (clientX: number, clientY: number) => {
      const activeStart = dragStartRef.current;
      if (!activeStart) return;
      dragStartRef.current = null;
      setDragStart(null);

      const info = getOverlayPointFromClient(clientX, clientY);
      const finalRect = info
        ? normalizeSelectionRect(
            activeStart,
            info.point,
            info.width,
            info.height,
          )
        : selectionRect;

      if (!finalRect || !info || !imgRef.current) {
        setSelectionRect(null);
        return;
      }

      if (finalRect.width < 4 || finalRect.height < 4) {
        setSelectionRect(null);
        return;
      }

      const imgEl = imgRef.current;
      const sourceRect = mapDisplaySelectionToSourceRect({
        selection: finalRect,
        containerWidth: info.width,
        containerHeight: info.height,
        naturalWidth: imgEl.naturalWidth || imgEl.width,
        naturalHeight: imgEl.naturalHeight || imgEl.height,
      });

      if (!sourceRect) {
        setSelectionRect(null);
        return;
      }

      try {
        const canvas = document.createElement('canvas');
        canvas.width = sourceRect.sWidth;
        canvas.height = sourceRect.sHeight;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;

        ctx.drawImage(
          imgEl,
          sourceRect.sx,
          sourceRect.sy,
          sourceRect.sWidth,
          sourceRect.sHeight,
          0,
          0,
          sourceRect.sWidth,
          sourceRect.sHeight,
        );

        const croppedDataUrl = canvas.toDataURL('image/png');
        spawnCropNode({
          parentNodeId: id,
          croppedImageUrl: croppedDataUrl,
        });
      } finally {
        setIsCropping(false);
        setSelectionRect(null);
      }
    },
    [getOverlayPointFromClient, id, selectionRect, spawnCropNode],
  );

  useEffect(() => {
    if (!dragStart) return;

    const handleWindowMouseMove = (event: globalThis.MouseEvent) => {
      const activeStart = dragStartRef.current;
      if (!activeStart) return;
      const info = getOverlayPointFromClient(event.clientX, event.clientY);
      if (!info) return;
      setSelectionRect(
        normalizeSelectionRect(
          activeStart,
          info.point,
          info.width,
          info.height,
        ),
      );
    };

    const handleWindowMouseUp = (event: globalThis.MouseEvent) => {
      completeCropAtClientPoint(event.clientX, event.clientY);
    };

    const handleWindowTouchMove = (event: globalThis.TouchEvent) => {
      const activeStart = dragStartRef.current;
      const touch = event.touches[0];
      if (!activeStart || !touch) return;
      const info = getOverlayPointFromClient(touch.clientX, touch.clientY);
      if (!info) return;
      setSelectionRect(
        normalizeSelectionRect(
          activeStart,
          info.point,
          info.width,
          info.height,
        ),
      );
    };

    const handleWindowTouchEnd = (event: globalThis.TouchEvent) => {
      const touch = event.changedTouches[0];
      if (!touch) return;
      completeCropAtClientPoint(touch.clientX, touch.clientY);
    };

    window.addEventListener('mousemove', handleWindowMouseMove);
    window.addEventListener('mouseup', handleWindowMouseUp);
    window.addEventListener('touchmove', handleWindowTouchMove, {
      passive: true,
    });
    window.addEventListener('touchend', handleWindowTouchEnd);
    return () => {
      window.removeEventListener('mousemove', handleWindowMouseMove);
      window.removeEventListener('mouseup', handleWindowMouseUp);
      window.removeEventListener('touchmove', handleWindowTouchMove);
      window.removeEventListener('touchend', handleWindowTouchEnd);
    };
  }, [completeCropAtClientPoint, dragStart, getOverlayPointFromClient]);

  const handleCropMouseDown = (event: MouseEvent<SVGSVGElement>) => {
    if (event.button !== 0) return;
    event.preventDefault();
    event.stopPropagation();
    const info = getOverlayPointFromClient(event.clientX, event.clientY);
    if (!info) return;
    dragStartRef.current = info.point;
    setDragStart(info.point);
    setSelectionRect({
      x: info.point.x,
      y: info.point.y,
      width: 0,
      height: 0,
    });
  };

  const handleCropMouseMove = (event: MouseEvent<SVGSVGElement>) => {
    const activeStart = dragStartRef.current;
    if (!activeStart) return;
    event.preventDefault();
    event.stopPropagation();
    const info = getOverlayPointFromClient(event.clientX, event.clientY);
    if (!info) return;
    setSelectionRect(
      normalizeSelectionRect(activeStart, info.point, info.width, info.height),
    );
  };

  const finalizeCrop = (event: MouseEvent<SVGSVGElement>) => {
    if (!dragStartRef.current) return;
    event.preventDefault();
    event.stopPropagation();
    completeCropAtClientPoint(event.clientX, event.clientY);
  };

  const handleCropTouchStart = (event: TouchEvent<SVGSVGElement>) => {
    const touch = event.touches[0];
    if (!touch) return;
    event.stopPropagation();
    const info = getOverlayPointFromClient(touch.clientX, touch.clientY);
    if (!info) return;
    dragStartRef.current = info.point;
    setDragStart(info.point);
    setSelectionRect({
      x: info.point.x,
      y: info.point.y,
      width: 0,
      height: 0,
    });
  };

  const handleCropTouchEnd = (event: TouchEvent<SVGSVGElement>) => {
    const touch = event.changedTouches[0];
    if (!dragStartRef.current || !touch) return;
    event.stopPropagation();
    completeCropAtClientPoint(touch.clientX, touch.clientY);
  };

  const metadata = data.metadata ?? null;
  const exifTagEntries = useMemo(
    () => (metadata?.categories?.EXIF ? Object.entries(metadata.categories.EXIF) : []),
    [metadata],
  );
  const xmpTagEntries = useMemo(
    () => (metadata?.categories?.XMP ? Object.entries(metadata.categories.XMP) : []),
    [metadata],
  );
  const iptcTagEntries = useMemo(
    () => (metadata?.categories?.IPTC ? Object.entries(metadata.categories.IPTC) : []),
    [metadata],
  );
  const rawTagEntries = useMemo(() => {
    if (!metadata) return [];
    return Object.entries(metadata.rawTags ?? {});
  }, [metadata]);

  const hasExifSection = Boolean(
    metadata &&
      (metadata.deviceLabel ||
        metadata.timestamp ||
        metadata.gps ||
        metadata.software ||
        exifTagEntries.length > 0),
  );
  const hasXmpSection = Boolean(
    metadata &&
      (metadata.xmp?.creator ||
        metadata.xmp?.creatorTool ||
        metadata.xmp?.history ||
        xmpTagEntries.length > 0),
  );
  const hasIptcSection = Boolean(
    metadata &&
      (metadata.iptc?.headline ||
        metadata.iptc?.copyright ||
        metadata.iptc?.creator ||
        metadata.iptc?.location ||
        iptcTagEntries.length > 0),
  );
  const deepMeta = metadata?.deep ?? null;
  const formatBadgeLabel =
    deepMeta?.format && deepMeta.format !== 'unknown'
      ? deepMeta.format.toUpperCase()
      : metadata?.fileType ?? null;
  const detailedFieldCount = useMemo(() => {
    if (!deepMeta?.fields) return 0;
    return deepMeta.fields.filter((entry) => entry.field !== 'RawHeaderHex')
      .length;
  }, [deepMeta]);
  const detailedFieldEntries = useMemo(() => {
    // Lazy-compute table rows only when the Detailed Metadata panel is expanded
    if (!openMetaSections.detailed || !deepMeta?.fields) return [];
    return deepMeta.fields.filter((entry) => entry.field !== 'RawHeaderHex');
  }, [deepMeta, openMetaSections.detailed]);

  const hasAnyMetaSection =
    hasExifSection ||
    hasXmpSection ||
    hasIptcSection ||
    rawTagEntries.length > 0 ||
    Boolean(deepMeta);

  const toggleMetaSection = (
    key: 'exif' | 'xmp' | 'iptc' | 'raw' | 'detailed' | 'rawHex',
  ) => {
    setOpenMetaSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleCopyDeepJson = async () => {
    if (!deepMeta) return;
    try {
      await navigator.clipboard?.writeText(JSON.stringify(deepMeta, null, 2));
      setCopiedDeepJson(true);
      setTimeout(() => setCopiedDeepJson(false), 1500);
    } catch {
      setCopiedDeepJson(false);
    }
  };
  const reverseResults = data.reverseSearchResults ?? [];
  const groupedReverseResults = useMemo(() => {
    const groups = new Map<
      ReverseImageEngineId,
      { engineName: string; items: ReverseImageSearchResult[] }
    >();
    for (const item of reverseResults) {
      const existing = groups.get(item.engine);
      if (existing) {
        existing.items.push(item);
      } else {
        groups.set(item.engine, {
          engineName: item.engineName,
          items: [item],
        });
      }
    }
    return Array.from(groups.entries());
  }, [reverseResults]);

  return (
    <div
      data-testid={`image-node-${id}`}
      data-crop-mode={isCropping ? 'true' : 'false'}
      className={`relative w-80 rounded-xl border bg-gray-900 text-gray-100 transition-colors duration-150 ${
        selected ? 'border-gray-400' : 'border-gray-700 hover:border-gray-600'
      }`}
    >
      {/* Left Handle for incoming parent connections */}
      <Handle
        type="target"
        position={Position.Left}
        id={HANDLE_IDS.IMAGE_LEFT_IN}
        aria-label={`Image input for ${data.title}`}
        className="!h-3 !w-3 !border-2 !border-gray-900 !bg-gray-400"
      />

      {/* Top Handle for grouped context */}
      <Handle
        type="target"
        position={Position.Top}
        id={HANDLE_IDS.IMAGE_GROUP_IN}
        aria-label={`Group input for ${data.title}`}
        className="!h-3 !w-3 !border-2 !border-gray-900 !bg-gray-400"
      />

      {/* Header strip */}
      <div className="flex items-center justify-between border-b border-gray-800 px-3 py-2">
        <span className="text-[11px] font-medium tracking-wide text-gray-400 uppercase">
          Image OSINT
        </span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            disabled={!hasValidImage}
            onClick={toggleCropMode}
            data-testid={`crop-btn-${id}`}
            title={
              isCropping
                ? 'Cancel crop selection (Esc)'
                : 'Extract target region into new CropNode'
            }
            aria-label={
              isCropping
                ? `Cancel crop for ${data.title || id}`
                : `Crop image for ${data.title || id}`
            }
            aria-pressed={isCropping}
            className={`nodrag nopan inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-gray-500 disabled:cursor-not-allowed disabled:opacity-40 cursor-pointer ${
              isCropping
                ? 'bg-gray-700 text-gray-100'
                : 'text-gray-400 hover:bg-gray-800 hover:text-gray-100'
            }`}
          >
            <Crop className="h-3 w-3" />
            <span>{isCropping ? 'Cancel' : 'Crop'}</span>
          </button>

          <button
            type="button"
            onClick={openFilePicker}
            aria-label={`Upload image for ${data.title || id}`}
            className="nodrag nopan inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium text-gray-400 transition-colors hover:bg-gray-800 hover:text-gray-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-gray-500 cursor-pointer"
          >
            <Upload className="h-3 w-3" />
            <span>Load</span>
          </button>
        </div>
        <input
          ref={fileInputRef}
          type="file"
          accept="image/*"
          onChange={handleFileChange}
          data-testid={`file-input-${id}`}
          className="hidden"
          aria-hidden="true"
        />
      </div>

      {/* Image Dropzone / Preview + Crop Overlay */}
      <div className="space-y-2.5 p-2.5">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setIsDragOver(true);
          }}
          onDragLeave={() => setIsDragOver(false)}
          onDrop={handleDrop}
          className={`nodrag nopan relative aspect-[4/3] w-full overflow-hidden rounded-lg border transition-colors ${
            isDragOver || isCropping
              ? 'border-gray-400 bg-gray-950'
              : 'border-gray-800 bg-gray-950'
          }`}
        >
          {hasValidImage && data.imageUrl ? (
            <>
              <button
                type="button"
                onClick={() => {
                  if (!isCropping) openFilePicker();
                }}
                title={
                  isCropping
                    ? 'Drag on image to crop'
                    : 'Click to replace image'
                }
                aria-label={`Replace image for ${data.title || id}`}
                className="nodrag nopan group relative block h-full w-full cursor-pointer focus-visible:outline-none"
              >
                <img
                  ref={imgRef}
                  src={data.imageUrl}
                  alt={data.title || 'OSINT evidence thumbnail'}
                  referrerPolicy="no-referrer"
                  decoding="async"
                  onLoad={() => setImageError(false)}
                  onError={() => setImageError(true)}
                  className="h-full w-full object-cover transition-opacity duration-150 group-hover:opacity-90"
                  draggable={false}
                />
              </button>

              {isCropping && (
                <>
                  <svg
                    ref={overlayRef}
                    data-testid={`crop-overlay-${id}`}
                    onPointerDown={(e) => e.stopPropagation()}
                    onMouseDown={handleCropMouseDown}
                    onMouseMove={handleCropMouseMove}
                    onMouseUp={finalizeCrop}
                    onTouchStart={handleCropTouchStart}
                    onTouchEnd={handleCropTouchEnd}
                    className="nodrag nopan touch-none absolute inset-0 z-10 h-full w-full cursor-crosshair select-none"
                  >
                    <defs>
                      <mask id={`crop-mask-${id}`}>
                        <rect width="100%" height="100%" fill="white" />
                        {selectionRect &&
                          selectionRect.width > 0 &&
                          selectionRect.height > 0 && (
                            <rect
                              x={selectionRect.x}
                              y={selectionRect.y}
                              width={selectionRect.width}
                              height={selectionRect.height}
                              fill="black"
                            />
                          )}
                      </mask>
                    </defs>
                    <rect
                      width="100%"
                      height="100%"
                      fill="rgba(0, 0, 0, 0.55)"
                      mask={`url(#crop-mask-${id})`}
                    />
                    {selectionRect &&
                      selectionRect.width > 1 &&
                      selectionRect.height > 1 && (
                        <rect
                          data-testid={`crop-selection-box-${id}`}
                          x={selectionRect.x}
                          y={selectionRect.y}
                          width={selectionRect.width}
                          height={selectionRect.height}
                          fill="transparent"
                          stroke="#ffffff"
                          strokeWidth={1.5}
                          strokeDasharray="5 3"
                        />
                      )}
                  </svg>

                  {(!selectionRect ||
                    selectionRect.width < 4 ||
                    selectionRect.height < 4) && (
                    <div className="pointer-events-none absolute inset-x-2 bottom-2 z-20 rounded-md bg-gray-950/85 px-2 py-1 text-center text-[10px] font-medium text-gray-200">
                      Drag across image to crop · Esc to cancel
                    </div>
                  )}
                </>
              )}
            </>
          ) : (
            <button
              type="button"
              onClick={openFilePicker}
              aria-label={`Select image file for ${data.title || id}`}
              className="nodrag nopan flex h-full w-full cursor-pointer flex-col items-center justify-center gap-1.5 text-gray-500 transition-colors hover:bg-gray-900 hover:text-gray-300 focus-visible:outline-none"
            >
              <ImageIcon className="h-6 w-6 stroke-[1.5]" />
              <span className="text-xs font-medium text-gray-400">
                Drop, upload, or paste URL
              </span>
            </button>
          )}
        </div>

        {/* Paste Image URL Form */}
        <form
          onSubmit={handleUrlSubmit}
          className="nodrag nopan flex items-center gap-1.5"
        >
          <div className="relative flex min-w-0 flex-1 items-center">
            <Link2 className="pointer-events-none absolute left-2 h-3 w-3 text-gray-500" />
            <input
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste image URL..."
              aria-label={`Image URL for ${id}`}
              data-testid={`image-url-input-${id}`}
              className="w-full rounded-md border border-gray-700 bg-gray-950 py-1 pl-6 pr-2 font-mono text-[11px] text-gray-200 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={!urlInput.trim()}
            data-testid={`image-url-submit-${id}`}
            className="shrink-0 rounded-md border border-gray-700 bg-gray-800 px-2 py-1 text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-40 cursor-pointer"
          >
            Fetch
          </button>
        </form>

        {/* Title Input */}
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateImageNodeTitle(id, e.target.value)}
          placeholder="Untitled evidence frame..."
          aria-label={`Title for ${id}`}
          className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs font-medium text-gray-100 placeholder:text-gray-600 focus:border-gray-500 focus:outline-none"
        />

        {/* Deep Forensic Metadata Extraction Panel */}
        {data.imageUrl && (
          <div
            data-testid={`image-meta-panel-${id}`}
            className="nodrag nopan rounded-lg border border-gray-800 bg-gray-950/90 p-2.5 text-[11px]"
          >
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <div className="flex min-w-0 items-center gap-1.5">
                <span className="font-medium tracking-wide text-gray-400 uppercase text-[10px]">
                  Forensic Metadata
                </span>
                {formatBadgeLabel && (
                  <span
                    data-testid={`image-format-badge-${id}`}
                    className="shrink-0 rounded border border-gray-700 bg-gray-900 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide text-gray-300"
                  >
                    {formatBadgeLabel}
                  </span>
                )}
              </div>
              <div className="flex min-w-0 items-center gap-1.5">
                {metadata?.dimensions && (
                  <span className="truncate font-mono text-[10px] text-gray-500">
                    {metadata.dimensions}
                  </span>
                )}
                {deepMeta && (
                  <button
                    type="button"
                    onClick={() => void handleCopyDeepJson()}
                    data-testid={`copy-deep-json-btn-${id}`}
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-gray-800 bg-gray-900 px-1.5 py-0.5 text-[9px] font-medium text-gray-300 transition-colors hover:border-gray-700 hover:text-gray-100 cursor-pointer"
                  >
                    {copiedDeepJson ? (
                      <>
                        <Check className="h-2.5 w-2.5 text-emerald-400" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-2.5 w-2.5 text-gray-400" />
                        <span>Copy JSON</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            </div>

            {isLoadingMeta ? (
              <div
                data-testid={`image-meta-loading-${id}`}
                className="flex items-center gap-2 py-2 text-gray-400"
              >
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-500" />
                <span>Sweeping EXIF / XMP / IPTC metadata...</span>
              </div>
            ) : metaError ? (
              <p
                data-testid={`image-meta-error-${id}`}
                className="rounded border border-gray-800 bg-gray-900 px-2 py-1.5 text-[11px] text-gray-400"
              >
                {metaError}
              </p>
            ) : metadata ? (
              hasAnyMetaSection ? (
                <div className="space-y-1.5">
                  {/* Social Signature Warning Banner (e.g. Facebook FBMD) */}
                  {deepMeta?.socialOrigin && (
                    <div
                      data-testid={`social-signature-banner-${id}`}
                      className="flex items-start gap-2 rounded border border-amber-800/70 bg-amber-950/40 px-2 py-1.5 text-[10px] leading-snug text-amber-200"
                    >
                      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0 text-amber-400" />
                      <div className="min-w-0 space-y-0.5">
                        <div className="font-medium text-amber-100">
                          {deepMeta.socialOrigin}
                        </div>
                        {deepMeta.socialSignatures.map((sig, idx) => (
                          <div
                            key={`${sig.platform}-${idx}`}
                            className="break-words text-amber-200/80"
                          >
                            <span className="font-mono uppercase text-amber-300">
                              {sig.platform}
                            </span>
                            : {sig.evidence}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* 1. EXIF Data (Camera, GPS, Time) */}
                  {hasExifSection && (
                    <div className="rounded border border-gray-800 bg-gray-900/60">
                      <button
                        type="button"
                        onClick={() => toggleMetaSection('exif')}
                        data-testid={`toggle-exif-section-${id}`}
                        className="flex w-full items-center justify-between px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-gray-300 hover:text-gray-100 cursor-pointer"
                      >
                        <span>
                          EXIF Data
                          {exifTagEntries.length > 0
                            ? ` (${exifTagEntries.length})`
                            : ''}
                        </span>
                        {openMetaSections.exif ? (
                          <ChevronDown className="h-3 w-3 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-gray-400" />
                        )}
                      </button>
                      {openMetaSections.exif && (
                        <dl
                          data-testid={`exif-section-body-${id}`}
                          className="divide-y divide-gray-800/80 border-t border-gray-800 px-2 py-1"
                        >
                          {metadata.deviceLabel && (
                            <div className="flex items-baseline justify-between gap-2 py-1">
                              <dt className="shrink-0 text-gray-500">Camera</dt>
                              <dd className="truncate text-right text-gray-200">
                                {metadata.deviceLabel}
                              </dd>
                            </div>
                          )}
                          {metadata.timestamp && (
                            <div className="flex items-baseline justify-between gap-2 py-1">
                              <dt className="shrink-0 text-gray-500">Time</dt>
                              <dd className="truncate font-mono text-right text-gray-300">
                                {metadata.timestamp}
                              </dd>
                            </div>
                          )}
                          {metadata.software && (
                            <div className="flex items-baseline justify-between gap-2 py-1">
                              <dt className="shrink-0 text-gray-500">Software</dt>
                              <dd className="truncate text-right text-gray-300">
                                {metadata.software}
                              </dd>
                            </div>
                          )}
                          {metadata.gps && (
                            <div className="flex items-baseline justify-between gap-2 py-1">
                              <dt className="shrink-0 text-gray-500">GPS</dt>
                              <dd className="min-w-0 text-right">
                                <a
                                  href={metadata.gps.googleMapsUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  data-testid={`image-gps-maps-link-${id}`}
                                  className="inline-flex items-center gap-1 font-mono text-gray-100 underline decoration-gray-600 underline-offset-2 hover:text-white"
                                >
                                  <MapPin className="h-3 w-3 shrink-0 text-gray-400" />
                                  <span className="truncate">
                                    {metadata.gps.formatted}
                                  </span>
                                  <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-400" />
                                </a>
                              </dd>
                            </div>
                          )}
                        </dl>
                      )}
                    </div>
                  )}

                  {/* 2. XMP / Adobe Data (Creator, Editing History) */}
                  {hasXmpSection && (
                    <div className="rounded border border-gray-800 bg-gray-900/60">
                      <button
                        type="button"
                        onClick={() => toggleMetaSection('xmp')}
                        data-testid={`toggle-xmp-section-${id}`}
                        className="flex w-full items-center justify-between px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-gray-300 hover:text-gray-100 cursor-pointer"
                      >
                        <span>
                          XMP / Adobe Data
                          {xmpTagEntries.length > 0
                            ? ` (${xmpTagEntries.length})`
                            : ''}
                        </span>
                        {openMetaSections.xmp ? (
                          <ChevronDown className="h-3 w-3 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-gray-400" />
                        )}
                      </button>
                      {openMetaSections.xmp && (
                        <div
                          data-testid={`xmp-section-body-${id}`}
                          className="space-y-1 border-t border-gray-800 px-2 py-1.5"
                        >
                          <dl className="divide-y divide-gray-800/80">
                            {metadata.xmp?.creator && (
                              <div className="flex items-baseline justify-between gap-2 py-1 first:pt-0">
                                <dt className="shrink-0 text-gray-500">Creator</dt>
                                <dd className="truncate text-right text-gray-200">
                                  {metadata.xmp.creator}
                                </dd>
                              </div>
                            )}
                            {metadata.xmp?.creatorTool && (
                              <div className="flex items-baseline justify-between gap-2 py-1 first:pt-0">
                                <dt className="shrink-0 text-gray-500">Tool</dt>
                                <dd className="truncate font-mono text-right text-gray-300">
                                  {metadata.xmp.creatorTool}
                                </dd>
                              </div>
                            )}
                            {metadata.xmp?.history && (
                              <div className="space-y-0.5 py-1 first:pt-0">
                                <dt className="text-gray-500">Editing History</dt>
                                <dd className="break-words font-mono text-[10px] leading-relaxed text-gray-300">
                                  {metadata.xmp.history}
                                </dd>
                              </div>
                            )}
                          </dl>
                          {xmpTagEntries.length > 0 && (
                            <div className="nowheel max-h-24 overflow-y-auto border-t border-gray-800/80 pt-1 font-mono text-[10px]">
                              {xmpTagEntries.map(([tagKey, tagVal]) => (
                                <div
                                  key={tagKey}
                                  className="flex justify-between gap-2 py-0.5"
                                >
                                  <span className="shrink-0 text-gray-500">
                                    {tagKey}
                                  </span>
                                  <span className="truncate text-right text-gray-300">
                                    {tagVal}
                                  </span>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {/* 3. IPTC Data (Headlines, Copyright, Location) */}
                  {hasIptcSection && (
                    <div className="rounded border border-gray-800 bg-gray-900/60">
                      <button
                        type="button"
                        onClick={() => toggleMetaSection('iptc')}
                        data-testid={`toggle-iptc-section-${id}`}
                        className="flex w-full items-center justify-between px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-gray-300 hover:text-gray-100 cursor-pointer"
                      >
                        <span>
                          IPTC Data
                          {iptcTagEntries.length > 0
                            ? ` (${iptcTagEntries.length})`
                            : ''}
                        </span>
                        {openMetaSections.iptc ? (
                          <ChevronDown className="h-3 w-3 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-gray-400" />
                        )}
                      </button>
                      {openMetaSections.iptc && (
                        <div
                          data-testid={`iptc-section-body-${id}`}
                          className="space-y-1 border-t border-gray-800 px-2 py-1.5"
                        >
                          <dl className="divide-y divide-gray-800/80">
                            {metadata.iptc?.headline && (
                              <div className="flex items-baseline justify-between gap-2 py-1 first:pt-0">
                                <dt className="shrink-0 text-gray-500">Headline</dt>
                                <dd className="truncate text-right text-gray-200">
                                  {metadata.iptc.headline}
                                </dd>
                              </div>
                            )}
                            {metadata.iptc?.copyright && (
                              <div className="flex items-baseline justify-between gap-2 py-1 first:pt-0">
                                <dt className="shrink-0 text-gray-500">Copyright</dt>
                                <dd className="truncate text-right text-gray-300">
                                  {metadata.iptc.copyright}
                                </dd>
                              </div>
                            )}
                            {metadata.iptc?.creator && (
                              <div className="flex items-baseline justify-between gap-2 py-1 first:pt-0">
                                <dt className="shrink-0 text-gray-500">By-line</dt>
                                <dd className="truncate text-right text-gray-300">
                                  {metadata.iptc.creator}
                                </dd>
                              </div>
                            )}
                            {metadata.iptc?.location && (
                              <div className="flex items-baseline justify-between gap-2 py-1 first:pt-0">
                                <dt className="shrink-0 text-gray-500">Location</dt>
                                <dd className="truncate text-right text-gray-300">
                                  {metadata.iptc.location}
                                </dd>
                              </div>
                            )}
                          </dl>
                        </div>
                      )}
                    </div>
                  )}

                  {/* 4. All Raw Tags (ICC, Thumbnail, File/PNG chunks, & all tags) */}
                  {rawTagEntries.length > 0 && (
                    <div className="rounded border border-gray-800 bg-gray-900/60">
                      <button
                        type="button"
                        onClick={() => toggleMetaSection('raw')}
                        data-testid={`toggle-raw-exif-${id}`}
                        className="flex w-full items-center justify-between px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-gray-400 hover:text-gray-200 cursor-pointer"
                      >
                        <span>All Raw Tags ({rawTagEntries.length})</span>
                        {openMetaSections.raw ? (
                          <ChevronDown className="h-3 w-3" />
                        ) : (
                          <ChevronRight className="h-3 w-3" />
                        )}
                      </button>
                      {openMetaSections.raw && (
                        <div
                          data-testid={`raw-exif-list-${id}`}
                          className="nowheel max-h-36 overflow-y-auto border-t border-gray-800 bg-gray-950 p-1.5 font-mono text-[10px] leading-relaxed"
                        >
                          {rawTagEntries.map(([tagKey, tagVal]) => (
                            <div
                              key={tagKey}
                              className="flex justify-between gap-2 border-b border-gray-800/60 py-0.5 last:border-b-0"
                            >
                              <span className="shrink-0 text-gray-500">
                                {tagKey}
                              </span>
                              <span className="truncate text-right text-gray-300">
                                {tagVal}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* 5. Detailed Metadata (ExifTool-style Field | Value table, lazy-rendered) */}
                  {deepMeta && detailedFieldCount > 0 && (
                    <div className="rounded border border-gray-800 bg-gray-950">
                      <button
                        type="button"
                        onClick={() => toggleMetaSection('detailed')}
                        data-testid={`toggle-detailed-meta-${id}`}
                        className="flex w-full items-center justify-between px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-gray-300 hover:text-gray-100 cursor-pointer"
                      >
                        <span>
                          Detailed Metadata (ExifTool-style) ({detailedFieldCount})
                        </span>
                        {openMetaSections.detailed ? (
                          <ChevronDown className="h-3 w-3 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-gray-400" />
                        )}
                      </button>
                      {openMetaSections.detailed && (
                        <div
                          data-testid={`detailed-meta-table-${id}`}
                          className="nowheel max-h-56 overflow-y-auto border-t border-gray-800 bg-gray-950"
                        >
                          <table className="w-full table-fixed border-collapse font-mono text-[10px] leading-relaxed text-gray-300">
                            <thead className="sticky top-0 bg-gray-900 text-gray-400">
                              <tr className="border-b border-gray-800">
                                <th className="w-2/5 px-2 py-1 text-left font-medium">
                                  Field
                                </th>
                                <th className="w-3/5 px-2 py-1 text-left font-medium">
                                  Value
                                </th>
                              </tr>
                            </thead>
                            <tbody>
                              {detailedFieldEntries.map((entry, idx) => (
                                <tr
                                  key={`${entry.field}-${idx}`}
                                  className="border-b border-gray-800/70 last:border-b-0"
                                >
                                  <td className="break-words px-2 py-1 align-top text-gray-400">
                                    {entry.field}
                                  </td>
                                  <td className="break-all px-2 py-1 align-top text-gray-300">
                                    {entry.value}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  )}

                  {/* 6. Raw Header Hex Dump */}
                  {deepMeta?.rawHeaderHex && (
                    <div className="rounded border border-gray-800 bg-gray-950">
                      <button
                        type="button"
                        onClick={() => toggleMetaSection('rawHex')}
                        data-testid={`toggle-raw-hex-${id}`}
                        className="flex w-full items-center justify-between px-2 py-1.5 text-[10px] font-medium uppercase tracking-wide text-gray-300 hover:text-gray-100 cursor-pointer"
                      >
                        <span>Raw Header Hex</span>
                        {openMetaSections.rawHex ? (
                          <ChevronDown className="h-3 w-3 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-gray-400" />
                        )}
                      </button>
                      {openMetaSections.rawHex && (
                        <pre
                          data-testid={`raw-hex-pre-${id}`}
                          className="nowheel max-h-40 overflow-auto border-t border-gray-800 bg-gray-950 p-2 font-mono text-[9px] leading-relaxed text-gray-300"
                        >
                          {deepMeta.rawHeaderHex}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <p className="py-1 text-[11px] text-gray-500">
                  No embedded EXIF, XMP, or IPTC metadata found.
                </p>
              )
            ) : null}
          </div>
        )}

        {/* Reverse Image Search Panel */}
        {data.imageUrl && (
          <div
            data-testid={`image-reverse-search-panel-${id}`}
            className="nodrag nopan space-y-2 rounded-lg border border-gray-800 bg-gray-950/90 p-2.5 text-[11px]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] font-medium tracking-wide text-gray-400 uppercase">
                Reverse Search
              </span>
              {reverseResults.length > 0 && (
                <span className="font-mono text-[10px] text-gray-500">
                  {reverseResults.length} result
                  {reverseResults.length === 1 ? '' : 's'}
                </span>
              )}
            </div>

            {/* Engine Checkboxes */}
            <div className="grid grid-cols-2 gap-1.5">
              {REVERSE_IMAGE_ENGINES.map((engine) => {
                const checked = selectedEngines.includes(engine.id);
                return (
                  <label
                    key={engine.id}
                    data-testid={`reverse-engine-toggle-${engine.id}-${id}`}
                    className={`flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] transition-colors cursor-pointer select-none ${
                      checked
                        ? 'border-gray-600 bg-gray-800 text-gray-100'
                        : 'border-gray-800 bg-gray-900 text-gray-500 hover:border-gray-700 hover:text-gray-300'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleReverseEngine(engine.id)}
                      className="h-3 w-3 rounded border-gray-600 bg-gray-950 accent-gray-400"
                    />
                    <span className="truncate">{engine.name}</span>
                  </label>
                );
              })}
            </div>

            {/* Run Search Button */}
            <button
              type="button"
              onClick={() => void handleRunReverseSearch()}
              disabled={isRunningReverseSearch || selectedEngines.length === 0}
              data-testid={`run-reverse-search-btn-${id}`}
              className="flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-2.5 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
            >
              {isRunningReverseSearch ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-400" />
                  <span>Running Search...</span>
                </>
              ) : (
                <>
                  <Search className="h-3.5 w-3.5 text-gray-400" />
                  <span>Run Search</span>
                </>
              )}
            </button>

            {/* PimEyes Facial Recognition Deep-Link */}
            <button
              type="button"
              onClick={handleOpenPimEyes}
              data-testid={`pimeyes-search-btn-${id}`}
              className="flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-xs font-medium text-gray-200 transition-colors hover:bg-gray-800 cursor-pointer"
            >
              <ScanFace className="h-3.5 w-3.5 text-gray-400" />
              <span>Search PimEyes (Faces)</span>
              <ExternalLink className="h-3 w-3 text-gray-500" />
            </button>

            {showPimEyesPrompt && (
              <div
                role="status"
                data-testid={`pimeyes-prompt-${id}`}
                className="flex items-start justify-between gap-2 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-[11px] leading-relaxed text-gray-300"
              >
                <span>
                  Upload your image to PimEyes manually to search for facial
                  matches.
                </span>
                <button
                  type="button"
                  onClick={() => setShowPimEyesPrompt(false)}
                  aria-label="Dismiss PimEyes notice"
                  className="shrink-0 text-[10px] text-gray-500 hover:text-gray-300 cursor-pointer"
                >
                  ×
                </button>
              </div>
            )}

            {reverseSearchError && (
              <p
                role="alert"
                data-testid={`reverse-search-error-${id}`}
                className="rounded border border-gray-800 bg-gray-900 px-2 py-1.5 text-[11px] text-gray-400"
              >
                {reverseSearchError}
              </p>
            )}

            {/* Grouped Clickable Results */}
            {groupedReverseResults.length > 0 && (
              <div
                data-testid={`reverse-search-results-${id}`}
                className="max-h-48 space-y-2 overflow-y-auto rounded-md border border-gray-800 bg-gray-900/80 p-2"
              >
                {groupedReverseResults.map(([engineId, group]) => (
                  <div key={engineId} className="space-y-1">
                    <div className="text-[10px] font-medium tracking-wide text-gray-500 uppercase">
                      {group.engineName}
                    </div>
                    <ul className="space-y-1">
                      {group.items.map((item, idx) => (
                        <li key={`${engineId}-${idx}-${item.url}`}>
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-start justify-between gap-2 rounded border border-gray-800 bg-gray-950 px-2 py-1.5 text-left transition-colors hover:border-gray-600 hover:bg-gray-900"
                          >
                            <div className="min-w-0 flex-1">
                              <p className="truncate text-[11px] font-medium text-gray-200">
                                {item.title}
                              </p>
                              <p className="truncate font-mono text-[10px] text-gray-500">
                                {item.domain}
                              </p>
                            </div>
                            <ExternalLink className="mt-0.5 h-3 w-3 shrink-0 text-gray-500" />
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}

            {/* LLM Synthesis Button */}
            {reverseResults.length > 0 && (
              <button
                type="button"
                onClick={() => void handleAnalyzeReverseSearch()}
                disabled={isSynthesizingReverse || isRunningReverseSearch}
                data-testid={`analyze-reverse-search-btn-${id}`}
                className="flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-900 px-2.5 py-1.5 text-xs font-medium text-gray-200 transition-colors hover:bg-gray-800 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
              >
                {isSynthesizingReverse ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-400" />
                    <span>Analyzing Search Results...</span>
                  </>
                ) : (
                  <>
                    <Sparkles className="h-3.5 w-3.5 text-gray-400" />
                    <span>Analyze Search Results</span>
                  </>
                )}
              </button>
            )}
          </div>
        )}

        {/* LLM OSINT Context & Geolocation Analysis Panel */}
        {data.imageUrl && (
          <div className="nodrag nopan space-y-2 border-t border-gray-800 pt-2">
            <button
              type="button"
              onClick={() => void handleRunAiAnalysis()}
              disabled={isAnalyzingAi || isLoadingMeta || isSynthesizingReverse}
              data-testid={`analyze-image-osint-btn-${id}`}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-gray-700 bg-gray-800 px-2.5 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
            >
              {isAnalyzingAi ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-400" />
                  <span>Analyzing Context &amp; Geo...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-400" />
                  <span>
                    {data.aiAnalysis
                      ? 'Re-analyze Context & Geo'
                      : 'Analyze Context & Geo'}
                  </span>
                </>
              )}
            </button>

            {aiError && (
              <p
                role="alert"
                data-testid={`image-ai-error-${id}`}
                className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] leading-relaxed text-gray-300"
              >
                {aiError}
              </p>
            )}

            {data.aiAnalysis && (
              <div
                data-testid={`image-ai-analysis-${id}`}
                className="rounded-lg border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="mb-1 flex items-center justify-between gap-2">
                  <span className="text-[10px] font-medium tracking-wide text-gray-400 uppercase">
                    AI OSINT Analysis
                  </span>
                  {data.aiModelUsed && (
                    <span className="truncate font-mono text-[10px] text-gray-500">
                      {data.aiModelUsed}
                    </span>
                  )}
                </div>
                <div className="max-h-44 overflow-y-auto whitespace-pre-wrap text-[11px] leading-relaxed text-gray-200">
                  {data.aiAnalysis}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right Handle for connecting to ChatNode / CropNode / OSINT tools */}
      <Handle
        type="source"
        position={Position.Right}
        id={HANDLE_IDS.IMAGE_RIGHT_OUT}
        aria-label={`Output wire from ${data.title}`}
        className="!h-3.5 !w-3.5 !border-2 !border-gray-900 !bg-gray-400"
      />

      {/* Bottom Handle for grouped context */}
      <Handle
        type="source"
        position={Position.Bottom}
        id={HANDLE_IDS.IMAGE_GROUP_OUT}
        aria-label={`Group output for ${data.title}`}
        className="!h-3 !w-3 !border-2 !border-gray-900 !bg-gray-400"
      />
    </div>
  );
}
