import * as faceapi from '@vladmandic/face-api';
import {
  computeAverageFaceConfidence,
  deduplicateFaceDetections,
  FACE_API_CDN_URLS,
  FACE_API_MODEL_URLS,
  formatFaceCountLabel,
  formatFaceDetectionSummary,
  LOCAL_FACE_MODELS_URI,
  normalizeFaceDetections,
  scaleFaceBoundingBox,
  type FaceBoundingBox,
  type FaceKeyLandmarks,
  type FacePoint2D,
} from './faceDetectionHelpers';

export {
  computeAverageFaceConfidence,
  deduplicateFaceDetections,
  FACE_API_CDN_URLS,
  FACE_API_MODEL_URLS,
  formatFaceCountLabel,
  formatFaceDetectionSummary,
  LOCAL_FACE_MODELS_URI,
  normalizeFaceDetections,
  scaleFaceBoundingBox,
  type FaceBoundingBox,
  type FaceKeyLandmarks,
  type FacePoint2D,
};

let cachedModelsPromise: Promise<string> | null = null;
let loadedModelUrl: string | null = null;

async function ensureTfBackendReady(): Promise<void> {
  const tfAny = faceapi.tf as unknown as {
    ready?: () => Promise<void>;
    getBackend?: () => string;
    setBackend?: (name: string) => Promise<boolean>;
  };

  if (!tfAny) return;

  try {
    if (typeof tfAny.getBackend === 'function' && !tfAny.getBackend()) {
      if (typeof tfAny.setBackend === 'function') {
        try {
          await tfAny.setBackend('webgl');
        } catch {
          await tfAny.setBackend('cpu');
        }
      }
    }
    if (typeof tfAny.ready === 'function') {
      await tfAny.ready();
    }
  } catch {
    if (typeof tfAny.setBackend === 'function') {
      await tfAny.setBackend('cpu');
      if (typeof tfAny.ready === 'function') {
        await tfAny.ready();
      }
    }
  }
}

export async function ensureFaceModelsLoaded(
  onStage?: (stage: string) => void,
): Promise<string> {
  if (
    loadedModelUrl &&
    faceapi.nets.tinyFaceDetector.isLoaded &&
    faceapi.nets.faceLandmark68Net.isLoaded
  ) {
    return loadedModelUrl;
  }

  if (cachedModelsPromise) {
    return cachedModelsPromise;
  }

  cachedModelsPromise = (async () => {
    onStage?.('Initializing TensorFlow backend...');
    await ensureTfBackendReady();

    let lastError: unknown = null;
    for (const modelUri of FACE_API_MODEL_URLS) {
      try {
        const isLocal = modelUri.startsWith('/');
        onStage?.(
          isLocal
            ? 'Loading offline TinyFaceDetector & 68-landmark weights (/models)...'
            : 'Loading TinyFaceDetector & 68-landmark weights from fallback CDN...',
        );
        await Promise.all([
          faceapi.nets.tinyFaceDetector.loadFromUri(modelUri),
          faceapi.nets.faceLandmark68Net.loadFromUri(modelUri),
        ]);
        loadedModelUrl = modelUri;
        return modelUri;
      } catch (err) {
        lastError = err;
      }
    }

    cachedModelsPromise = null;
    throw new Error(
      lastError instanceof Error
        ? `Failed to load face detection models: ${lastError.message}`
        : 'Failed to load face detection models.',
    );
  })();

  return cachedModelsPromise;
}

function loadHtmlImage(imageUrl: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    if (!imageUrl.startsWith('data:') && !imageUrl.startsWith('blob:')) {
      img.crossOrigin = 'anonymous';
    }
    img.onload = () => resolve(img);
    img.onerror = () =>
      reject(new Error('Failed to decode image for face detection.'));
    img.src = imageUrl;
  });
}

export interface FaceDetectionOutput {
  image: HTMLImageElement;
  boxes: FaceBoundingBox[];
  averageConfidence: number;
  modelSourceUrl: string;
}

export async function detectFacesInImage(
  imageUrl: string,
  onStage?: (stage: string) => void,
): Promise<FaceDetectionOutput> {
  const [modelSourceUrl, image] = await Promise.all([
    ensureFaceModelsLoaded(onStage),
    loadHtmlImage(imageUrl),
  ]);

  onStage?.('Running client-side multi-scale face & 68-point landmark inference...');

  // TinyFaceDetector uses fixed single-scale YOLO anchors: smaller inputSizes (224/320)
  // excel at close-up portrait faces while larger inputSizes (512) capture distant faces.
  const inputSizes = [224, 320, 512];
  const allCandidates: FaceBoundingBox[] = [];

  for (const inputSize of inputSizes) {
    const options = new faceapi.TinyFaceDetectorOptions({
      inputSize,
      scoreThreshold: 0.38,
    });
    const scaleResults = await faceapi
      .detectAllFaces(image, options)
      .withFaceLandmarks();
    allCandidates.push(...normalizeFaceDetections(scaleResults));
  }

  const boxes = deduplicateFaceDetections(allCandidates);
  const averageConfidence = computeAverageFaceConfidence(boxes);

  return {
    image,
    boxes,
    averageConfidence,
    modelSourceUrl,
  };
}

function drawLandmarkGroup(
  ctx: CanvasRenderingContext2D,
  points: readonly FacePoint2D[],
  radius: number,
  closeLoop: boolean,
): void {
  if (points.length === 0) return;

  if (points.length > 1) {
    ctx.beginPath();
    ctx.moveTo(points[0].x, points[0].y);
    for (let i = 1; i < points.length; i += 1) {
      ctx.lineTo(points[i].x, points[i].y);
    }
    if (closeLoop) {
      ctx.closePath();
    }
    ctx.stroke();
  }

  for (const pt of points) {
    ctx.beginPath();
    ctx.arc(pt.x, pt.y, radius, 0, Math.PI * 2);
    ctx.fill();
  }
}

export function drawFaceDetectionsOnCanvas(
  canvas: HTMLCanvasElement,
  image: HTMLImageElement,
  boxes: FaceBoundingBox[],
): void {
  const sourceWidth = image.naturalWidth || image.width || 1;
  const sourceHeight = image.naturalHeight || image.height || 1;

  // Keep canvas crisp without excessive memory footprint on large images
  const maxDimension = 960;
  const downscale = Math.min(
    1,
    maxDimension / Math.max(sourceWidth, sourceHeight),
  );
  const targetWidth = Math.max(1, Math.round(sourceWidth * downscale));
  const targetHeight = Math.max(1, Math.round(sourceHeight * downscale));

  canvas.width = targetWidth;
  canvas.height = targetHeight;

  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  ctx.clearRect(0, 0, targetWidth, targetHeight);
  ctx.drawImage(image, 0, 0, targetWidth, targetHeight);

  if (boxes.length === 0) return;

  const maxRendered = Math.max(targetWidth, targetHeight);
  const lineWidth = Math.max(2, Math.round(maxRendered * 0.0045));
  const fontSize = Math.max(11, Math.round(targetWidth * 0.03));
  const padX = Math.max(5, Math.round(fontSize * 0.35));
  const padY = Math.max(3, Math.round(fontSize * 0.2));
  const landmarkRadius = Math.max(1.6, maxRendered * 0.0028);

  for (let i = 0; i < boxes.length; i += 1) {
    const scaled = scaleFaceBoundingBox(
      boxes[i],
      sourceWidth,
      sourceHeight,
      targetWidth,
      targetHeight,
    );

    ctx.save();

    // 1. Draw bounding rectangle around face
    ctx.strokeStyle = '#ef4444';
    ctx.lineWidth = lineWidth;
    ctx.strokeRect(scaled.x, scaled.y, scaled.width, scaled.height);

    // 2. Draw facial landmarks (eyes, nose, mouth) if available
    if (scaled.landmarks) {
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.85)';
      ctx.fillStyle = '#38bdf8';
      ctx.lineWidth = Math.max(1, lineWidth * 0.55);

      drawLandmarkGroup(ctx, scaled.landmarks.leftEye, landmarkRadius, true);
      drawLandmarkGroup(ctx, scaled.landmarks.rightEye, landmarkRadius, true);
      drawLandmarkGroup(ctx, scaled.landmarks.nose, landmarkRadius, false);
      drawLandmarkGroup(ctx, scaled.landmarks.mouth, landmarkRadius, true);
    }

    // 3. Draw small confidence badge in the corner of each box
    const pct = Math.round(scaled.score * 100);
    const label = `#${i + 1} · ${pct}%`;
    ctx.font = `600 ${fontSize}px ui-monospace, SFMono-Regular, Menlo, monospace`;
    const textMetrics = ctx.measureText(label);
    const tagWidth = textMetrics.width + padX * 2;
    const tagHeight = fontSize + padY * 2;
    const tagY = scaled.y >= tagHeight + 2 ? scaled.y - tagHeight : scaled.y;

    ctx.fillStyle = 'rgba(220, 38, 38, 0.94)';
    ctx.fillRect(scaled.x, tagY, tagWidth, tagHeight);
    ctx.fillStyle = '#ffffff';
    ctx.textBaseline = 'top';
    ctx.fillText(label, scaled.x + padX, tagY + padY);

    ctx.restore();
  }
}
