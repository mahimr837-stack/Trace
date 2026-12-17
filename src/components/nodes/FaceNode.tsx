import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
} from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ExternalLink,
  Loader2,
  ScanFace,
  Upload,
  X,
} from 'lucide-react';
import type { FaceNodeData } from '../../types/osint';
import { useCanvasStore } from '../../store/useCanvasStore';
import {
  getConnectedSourceImageForNode,
  HANDLE_IDS,
} from '../../utils/osintGraph';
import {
  detectFacesInImage,
  drawFaceDetectionsOnCanvas,
  formatFaceDetectionSummary,
  type FaceDetectionOutput,
} from '../../utils/faceDetection';

const PIMEYES_URL = 'https://pimeyes.com/en';
const FACECHECK_URL = 'https://facecheck.id/';

export function FaceNode({ id, data, selected }: NodeProps<FaceNodeData>) {
  const nodes = useCanvasStore((state) => state.nodes);
  const edges = useCanvasStore((state) => state.edges);
  const updateFaceNodeData = useCanvasStore(
    (state) => state.updateFaceNodeData,
  );

  const connectedImage = useMemo(
    () => getConnectedSourceImageForNode(id, nodes, edges),
    [id, nodes, edges],
  );

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [isLoading, setIsLoading] = useState(false);
  const [stageLabel, setStageLabel] = useState('');
  const [detectionOutput, setDetectionOutput] =
    useState<FaceDetectionOutput | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [deepLinkNotice, setDeepLinkNotice] = useState<string | null>(null);

  // Connected ImageNode takes precedence; otherwise fall back to direct upload on FaceNode
  const activeImageUrl =
    connectedImage?.imageUrl ?? data.uploadedImageUrl ?? null;
  const activeSourceKey = connectedImage
    ? `edge:${connectedImage.id}:${connectedImage.imageUrl ?? ''}`
    : data.uploadedImageUrl
      ? `upload:${data.uploadedFileName ?? 'local'}:${data.uploadedImageUrl.length}`
      : null;
  const activeSourceTitle = connectedImage
    ? connectedImage.title
    : data.uploadedFileName
      ? data.uploadedFileName
      : data.uploadedImageUrl
        ? 'Uploaded Image'
        : null;

  useEffect(() => {
    setDeepLinkNotice(null);

    if (!activeSourceKey || !activeImageUrl) {
      setIsLoading(false);
      setStageLabel('');
      setDetectionOutput(null);
      setError(null);
      if (canvasRef.current) {
        canvasRef.current.width = 0;
        canvasRef.current.height = 0;
      }
      updateFaceNodeData(id, {
        faceCount: null,
        avgConfidence: null,
        detections: [],
        sourceTitle: null,
      });
      return;
    }

    let cancelled = false;

    const runDetection = async () => {
      setIsLoading(true);
      setStageLabel('Loading offline TinyFaceDetector & 68-landmark models...');
      setDetectionOutput(null);
      setError(null);

      try {
        const output = await detectFacesInImage(activeImageUrl, (stage) => {
          if (!cancelled) {
            setStageLabel(stage);
          }
        });
        if (cancelled) return;

        setDetectionOutput(output);
        updateFaceNodeData(id, {
          faceCount: output.boxes.length,
          avgConfidence: output.averageConfidence,
          detections: output.boxes,
          sourceTitle: activeSourceTitle,
          metadata: {
            collectionTime: new Date().toISOString(),
            observation: 'RETRIEVED',
            confidence: output.boxes.length > 0 ? 'MEDIUM' : 'LOW',
            source: 'Local @vladmandic/face-api (TinyFaceDetector + 68-Landmark)',
          },
        });
      } catch (err) {
        if (cancelled) return;
        const message =
          err instanceof Error
            ? err.message
            : 'Local face detection failed.';
        setError(message);
        updateFaceNodeData(id, {
          faceCount: null,
          avgConfidence: null,
          detections: [],
          sourceTitle: activeSourceTitle,
        });
      } finally {
        if (!cancelled) {
          setIsLoading(false);
          setStageLabel('');
        }
      }
    };

    void runDetection();

    return () => {
      cancelled = true;
    };
  }, [
    activeImageUrl,
    activeSourceKey,
    activeSourceTitle,
    id,
    updateFaceNodeData,
  ]);

  const setCanvasElement = useCallback(
    (el: HTMLCanvasElement | null) => {
      canvasRef.current = el;
      if (el && detectionOutput) {
        drawFaceDetectionsOnCanvas(
          el,
          detectionOutput.image,
          detectionOutput.boxes,
        );
      }
    },
    [detectionOutput],
  );

  useEffect(() => {
    if (!detectionOutput || !canvasRef.current) return;
    drawFaceDetectionsOnCanvas(
      canvasRef.current,
      detectionOutput.image,
      detectionOutput.boxes,
    );
  }, [detectionOutput, isLoading]);

  const handleFileUpload = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!file.type.startsWith('image/')) {
      setError('Please select a valid image file (PNG, JPEG, WebP).');
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : null;
      if (!result) {
        setError('Failed to read uploaded image file.');
        return;
      }
      setError(null);
      updateFaceNodeData(id, {
        uploadedImageUrl: result,
        uploadedFileName: file.name,
      });
    };
    reader.onerror = () => {
      setError('Failed to read uploaded image file.');
    };
    reader.readAsDataURL(file);
    event.target.value = '';
  };

  const handleClearUpload = () => {
    setDeepLinkNotice(null);
    updateFaceNodeData(id, {
      uploadedImageUrl: null,
      uploadedFileName: null,
      faceCount: null,
      avgConfidence: null,
      detections: [],
    });
  };

  const handleSearchPimEyes = async () => {
    const isHttpUrl =
      typeof activeImageUrl === 'string' &&
      /^https?:\/\//i.test(activeImageUrl.trim());

    if (isHttpUrl && activeImageUrl) {
      try {
        await navigator.clipboard?.writeText(activeImageUrl.trim());
        setDeepLinkNotice(
          'Image URL copied to clipboard — paste or upload it on PimEyes.',
        );
      } catch {
        setDeepLinkNotice(
          'Opened PimEyes — copy the source image URL or upload the image manually.',
        );
      }
    } else {
      setDeepLinkNotice(
        'Opened PimEyes — local image detected, please upload the image file manually.',
      );
    }

    window.open(PIMEYES_URL, '_blank', 'noopener,noreferrer');
  };

  const handleSearchFaceCheck = () => {
    setDeepLinkNotice(
      'Opened FaceCheck.ID — upload the face crop or source image manually in the new tab.',
    );
    window.open(FACECHECK_URL, '_blank', 'noopener,noreferrer');
  };

  const detectedCount = detectionOutput ? detectionOutput.boxes.length : null;

  return (
    <div
      data-testid={`face-node-${id}`}
      data-has-source={activeImageUrl ? 'true' : 'false'}
      data-face-count={detectedCount !== null ? String(detectedCount) : ''}
      className={`relative w-88 rounded-xl border bg-white transition-shadow duration-150 ${
        selected
          ? 'border-neutral-900 shadow-md'
          : 'border-neutral-200/90 shadow-sm'
      }`}
    >
      {/* Left Input Handle for ImageNode / EnhanceNode / CropNode */}
      <Handle
        type="target"
        position={Position.Left}
        id={HANDLE_IDS.FACE_IN}
        aria-label={`Image input for ${data.title}`}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-[#ff4d4d] !shadow-xs"
      />

      {/* Hidden File Input for Direct Image Upload */}
      <input
        ref={fileInputRef}
        type="file"
        accept="image/*"
        onChange={handleFileUpload}
        data-testid={`face-file-input-${id}`}
        aria-label="Upload image for face detection"
        className="hidden"
      />

      {/* Header */}
      <div className="border-b border-neutral-100 px-3.5 py-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <ScanFace className="h-4 w-4 shrink-0 text-neutral-500" />
            <h3 className="truncate text-sm font-semibold text-neutral-900">
              {data.title}
            </h3>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            {detectedCount !== null && !isLoading && (
              <span className="font-mono-tabular rounded bg-neutral-100 px-1.5 py-0.5 text-[11px] font-medium text-neutral-700">
                {detectedCount} {detectedCount === 1 ? 'face' : 'faces'}
              </span>
            )}
            {!connectedImage && (
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                data-testid={`face-upload-btn-${id}`}
                className="nodrag inline-flex items-center gap-1 rounded-md border border-neutral-200 bg-neutral-50 px-2 py-0.5 text-[11px] font-medium text-neutral-700 transition-colors hover:bg-neutral-100"
              >
                <Upload className="h-3 w-3" />
                <span>{data.uploadedImageUrl ? 'Replace' : 'Upload'}</span>
              </button>
            )}
            {!connectedImage && data.uploadedImageUrl && (
              <button
                type="button"
                onClick={handleClearUpload}
                aria-label="Clear uploaded image"
                className="nodrag rounded p-0.5 text-neutral-400 transition-colors hover:bg-neutral-100 hover:text-neutral-700"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
        <p className="mt-1 truncate text-xs text-neutral-500">
          {connectedImage
            ? `Source: ${connectedImage.title}`
            : activeSourceTitle
              ? `Uploaded: ${activeSourceTitle}`
              : 'Connect an ImageNode or upload an image'}
        </p>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3.5">
        {!activeImageUrl ? (
          <div
            data-testid={`face-empty-${id}`}
            className="flex flex-col items-center justify-center gap-2.5 rounded-lg border border-dashed border-neutral-200 bg-neutral-50/70 px-3 py-7 text-center"
          >
            <p className="text-xs text-neutral-500">
              Upload an image or connect an ImageNode to detect faces and
              68-point facial landmarks locally.
            </p>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              data-testid={`face-empty-upload-btn-${id}`}
              className="nodrag inline-flex items-center gap-1.5 rounded-lg bg-neutral-900 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-neutral-800"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Upload Image</span>
            </button>
          </div>
        ) : isLoading ? (
          <div
            data-testid={`face-loading-${id}`}
            className="flex flex-col items-center justify-center gap-2 rounded-lg border border-neutral-200/80 bg-neutral-50/70 px-3 py-8 text-center text-xs text-neutral-600"
          >
            <Loader2 className="h-4 w-4 animate-spin text-[#ff4d4d]" />
            <span className="leading-relaxed">
              {stageLabel || 'Detecting faces...'}
            </span>
          </div>
        ) : error ? (
          <div
            data-testid={`face-error-${id}`}
            className="rounded-lg border border-red-200 bg-red-50/50 px-3 py-3 text-xs text-red-700"
          >
            {error}
          </div>
        ) : detectionOutput ? (
          <div className="space-y-2.5">
            {/* Annotated Image Canvas Overlay (Bounding Boxes + Confidence Badges + Landmarks) */}
            <div className="nodrag relative w-full overflow-hidden rounded-lg border border-neutral-200/80 bg-[#fafafa]">
              <canvas
                ref={setCanvasElement}
                data-testid={`face-canvas-${id}`}
                aria-label={`Face detection bounding boxes for ${activeSourceTitle ?? data.title}`}
                className="block max-h-64 w-full object-contain"
              />
            </div>

            {/* Summary Line: "N faces detected (avg confidence X%)" */}
            <div className="rounded-md border border-neutral-200/80 bg-neutral-50 px-2.5 py-1.5">
              <p
                data-testid={`face-summary-${id}`}
                className="font-mono-tabular text-xs font-semibold text-neutral-900"
              >
                {formatFaceDetectionSummary(detectionOutput.boxes)}
              </p>
            </div>

            {/* Per-Face Bounding Box, Confidence & Landmarks Telemetry */}
            {detectionOutput.boxes.length > 0 && (
              <ul
                data-testid={`face-detections-list-${id}`}
                className="nodrag nowheel max-h-32 divide-y divide-neutral-100 overflow-y-auto rounded-md border border-neutral-200/80 bg-white text-[11px]"
              >
                {detectionOutput.boxes.map((box, index) => (
                  <li
                    key={`face-box-${index}-${Math.round(box.x)}-${Math.round(box.y)}`}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-neutral-700"
                  >
                    <div className="min-w-0">
                      <span className="font-semibold text-neutral-900">
                        Face #{index + 1}
                      </span>{' '}
                      <span className="font-mono-tabular text-[10px] text-neutral-500">
                        [{Math.round(box.x)}, {Math.round(box.y)},{' '}
                        {Math.round(box.width)}×{Math.round(box.height)}]
                      </span>
                      {box.landmarks && (
                        <span className="ml-1.5 text-[10px] text-sky-600">
                          · eyes/nose/mouth
                        </span>
                      )}
                    </div>
                    <span className="font-mono-tabular shrink-0 rounded bg-red-50 px-1.5 py-0.5 text-[10px] font-semibold text-red-700">
                      {Math.round(box.score * 100)}%
                    </span>
                  </li>
                ))}
              </ul>
            )}

            {/* External Reverse Face Search Deep Links (PimEyes & FaceCheck.ID) */}
            <div className="space-y-1.5 border-t border-neutral-100 pt-2.5">
              <button
                type="button"
                onClick={() => void handleSearchPimEyes()}
                data-testid={`face-pimeyes-btn-${id}`}
                className="nodrag flex w-full items-center justify-center gap-1.5 rounded-lg border border-neutral-300 bg-neutral-900 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-neutral-800"
              >
                <span>Search faces on PimEyes (opens in browser)</span>
                <ExternalLink className="h-3.5 w-3.5 shrink-0" />
              </button>

              <button
                type="button"
                onClick={handleSearchFaceCheck}
                data-testid={`face-facecheck-btn-${id}`}
                className="nodrag flex w-full items-center justify-center gap-1.5 rounded-lg border border-neutral-200 bg-neutral-50 px-3 py-1.5 text-xs font-medium text-neutral-800 transition-colors hover:bg-neutral-100"
              >
                <span>Search on FaceCheck.ID</span>
                <ExternalLink className="h-3.5 w-3.5 shrink-0" />
              </button>

              {deepLinkNotice && (
                <p
                  data-testid={`face-deeplink-notice-${id}`}
                  className="rounded-md border border-amber-200 bg-amber-50/70 px-2.5 py-1.5 text-[11px] leading-snug text-amber-900"
                >
                  {deepLinkNotice}
                </p>
              )}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
