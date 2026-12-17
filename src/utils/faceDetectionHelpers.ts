export const LOCAL_FACE_MODELS_URI = '/models';

export const FACE_API_CDN_URLS = [
  'https://cdn.jsdelivr.net/npm/@vladmandic/face-api/model',
  'https://raw.githubusercontent.com/justadudewhohacks/face-api.js/master/weights',
] as const;

export const FACE_API_MODEL_URLS = [
  LOCAL_FACE_MODELS_URI,
  ...FACE_API_CDN_URLS,
] as const;

export interface FacePoint2D {
  x: number;
  y: number;
}

export interface FaceKeyLandmarks {
  leftEye: FacePoint2D[];
  rightEye: FacePoint2D[];
  nose: FacePoint2D[];
  mouth: FacePoint2D[];
  leftEyeCenter: FacePoint2D;
  rightEyeCenter: FacePoint2D;
  noseTip: FacePoint2D;
  mouthCenter: FacePoint2D;
}

export interface FaceBoundingBox {
  x: number;
  y: number;
  width: number;
  height: number;
  score: number;
  landmarks?: FaceKeyLandmarks;
}

export function formatFaceCountLabel(count: number): string {
  const safeCount = Math.max(
    0,
    Math.floor(Number.isFinite(count) ? count : 0),
  );
  return safeCount === 1 ? '1 face detected' : `${safeCount} faces detected`;
}

export function computeAverageFaceConfidence(
  boxes: readonly Pick<FaceBoundingBox, 'score'>[],
): number {
  if (boxes.length === 0) return 0;
  let sum = 0;
  for (const box of boxes) {
    const clamped = Math.min(1, Math.max(0, Number.isFinite(box.score) ? box.score : 0));
    sum += clamped;
  }
  return sum / boxes.length;
}

export function formatFaceDetectionSummary(
  boxes: readonly Pick<FaceBoundingBox, 'score'>[],
): string {
  const count = boxes.length;
  const avgPct = Math.round(computeAverageFaceConfidence(boxes) * 100);
  const noun = count === 1 ? 'face' : 'faces';
  return `${count} ${noun} detected (avg confidence ${avgPct}%)`;
}

function toCleanPoint(pt: { x: number; y: number }): FacePoint2D {
  return {
    x: Number.isFinite(pt.x) ? pt.x : 0,
    y: Number.isFinite(pt.y) ? pt.y : 0,
  };
}

function centroidOfPoints(points: readonly FacePoint2D[]): FacePoint2D {
  if (points.length === 0) return { x: 0, y: 0 };
  let sumX = 0;
  let sumY = 0;
  for (const pt of points) {
    sumX += pt.x;
    sumY += pt.y;
  }
  return {
    x: sumX / points.length,
    y: sumY / points.length,
  };
}

function scalePoint(
  pt: FacePoint2D,
  scaleX: number,
  scaleY: number,
): FacePoint2D {
  return {
    x: pt.x * scaleX,
    y: pt.y * scaleY,
  };
}

export function scaleFaceKeyLandmarks(
  landmarks: FaceKeyLandmarks,
  scaleX: number,
  scaleY: number,
): FaceKeyLandmarks {
  return {
    leftEye: landmarks.leftEye.map((p) => scalePoint(p, scaleX, scaleY)),
    rightEye: landmarks.rightEye.map((p) => scalePoint(p, scaleX, scaleY)),
    nose: landmarks.nose.map((p) => scalePoint(p, scaleX, scaleY)),
    mouth: landmarks.mouth.map((p) => scalePoint(p, scaleX, scaleY)),
    leftEyeCenter: scalePoint(landmarks.leftEyeCenter, scaleX, scaleY),
    rightEyeCenter: scalePoint(landmarks.rightEyeCenter, scaleX, scaleY),
    noseTip: scalePoint(landmarks.noseTip, scaleX, scaleY),
    mouthCenter: scalePoint(landmarks.mouthCenter, scaleX, scaleY),
  };
}

export function scaleFaceBoundingBox(
  box: FaceBoundingBox,
  sourceWidth: number,
  sourceHeight: number,
  targetWidth: number,
  targetHeight: number,
): FaceBoundingBox {
  if (
    sourceWidth <= 0 ||
    sourceHeight <= 0 ||
    targetWidth <= 0 ||
    targetHeight <= 0
  ) {
    return { x: 0, y: 0, width: 0, height: 0, score: box.score };
  }
  const scaleX = targetWidth / sourceWidth;
  const scaleY = targetHeight / sourceHeight;
  return {
    x: box.x * scaleX,
    y: box.y * scaleY,
    width: box.width * scaleX,
    height: box.height * scaleY,
    score: box.score,
    ...(box.landmarks
      ? { landmarks: scaleFaceKeyLandmarks(box.landmarks, scaleX, scaleY) }
      : {}),
  };
}

export interface RawLandmarkLike {
  positions?: ReadonlyArray<{ x: number; y: number }>;
  getLeftEye?: () => ReadonlyArray<{ x: number; y: number }>;
  getRightEye?: () => ReadonlyArray<{ x: number; y: number }>;
  getNose?: () => ReadonlyArray<{ x: number; y: number }>;
  getMouth?: () => ReadonlyArray<{ x: number; y: number }>;
}

export function extractFaceKeyLandmarks(
  rawLandmarks?: RawLandmarkLike | null,
): FaceKeyLandmarks | undefined {
  if (!rawLandmarks || typeof rawLandmarks !== 'object') return undefined;

  const positions = Array.isArray(rawLandmarks.positions)
    ? rawLandmarks.positions
    : [];

  const leftEyeRaw =
    typeof rawLandmarks.getLeftEye === 'function'
      ? rawLandmarks.getLeftEye()
      : positions.length >= 48
        ? positions.slice(36, 42)
        : [];
  const rightEyeRaw =
    typeof rawLandmarks.getRightEye === 'function'
      ? rawLandmarks.getRightEye()
      : positions.length >= 48
        ? positions.slice(42, 48)
        : [];
  const noseRaw =
    typeof rawLandmarks.getNose === 'function'
      ? rawLandmarks.getNose()
      : positions.length >= 36
        ? positions.slice(27, 36)
        : [];
  const mouthRaw =
    typeof rawLandmarks.getMouth === 'function'
      ? rawLandmarks.getMouth()
      : positions.length >= 68
        ? positions.slice(48, 68)
        : [];

  if (
    leftEyeRaw.length === 0 &&
    rightEyeRaw.length === 0 &&
    noseRaw.length === 0 &&
    mouthRaw.length === 0
  ) {
    return undefined;
  }

  const leftEye = leftEyeRaw.map(toCleanPoint);
  const rightEye = rightEyeRaw.map(toCleanPoint);
  const nose = noseRaw.map(toCleanPoint);
  const mouth = mouthRaw.map(toCleanPoint);

  // In 68-point facial landmarks, index 3 (4th point of 9-point nose) is the nose tip
  const noseTip = nose[3] ?? centroidOfPoints(nose);

  return {
    leftEye,
    rightEye,
    nose,
    mouth,
    leftEyeCenter: centroidOfPoints(leftEye),
    rightEyeCenter: centroidOfPoints(rightEye),
    noseTip,
    mouthCenter: centroidOfPoints(mouth),
  };
}

export function normalizeFaceDetections(
  detections: Array<{
    detection?: {
      box: { x: number; y: number; width: number; height: number };
      score?: number;
    };
    landmarks?: RawLandmarkLike | null;
    box?: { x: number; y: number; width: number; height: number };
    score?: number;
  }>,
): FaceBoundingBox[] {
  return detections
    .map((entry) => {
      const detection = entry.detection ?? entry;
      const box = detection.box;
      if (!box) return null;
      if (!(box.width > 0 && box.height > 0)) return null;

      const landmarks = extractFaceKeyLandmarks(entry.landmarks);
      const result: FaceBoundingBox = {
        x: box.x,
        y: box.y,
        width: box.width,
        height: box.height,
        score: typeof detection.score === 'number' ? detection.score : 1,
        ...(landmarks ? { landmarks } : {}),
      };
      return result;
    })
    .filter((item): item is FaceBoundingBox => item !== null);
}

export function computeFaceBoxOverlap(
  a: Pick<FaceBoundingBox, 'x' | 'y' | 'width' | 'height'>,
  b: Pick<FaceBoundingBox, 'x' | 'y' | 'width' | 'height'>,
): { iou: number; containment: number } {
  const interX1 = Math.max(a.x, b.x);
  const interY1 = Math.max(a.y, b.y);
  const interX2 = Math.min(a.x + a.width, b.x + b.width);
  const interY2 = Math.min(a.y + a.height, b.y + b.height);

  const interW = Math.max(0, interX2 - interX1);
  const interH = Math.max(0, interY2 - interY1);
  const interArea = interW * interH;
  if (interArea <= 0) {
    return { iou: 0, containment: 0 };
  }

  const areaA = Math.max(0, a.width * a.height);
  const areaB = Math.max(0, b.width * b.height);
  const unionArea = areaA + areaB - interArea;
  const minArea = Math.min(areaA, areaB);

  return {
    iou: unionArea > 0 ? interArea / unionArea : 0,
    containment: minArea > 0 ? interArea / minArea : 0,
  };
}

/**
 * Applies Non-Maximum Suppression (NMS) across multi-scale face detections,
 * keeping highest-confidence boxes and ordering distinct faces left-to-right.
 */
export function deduplicateFaceDetections(
  candidates: readonly FaceBoundingBox[],
  iouThreshold = 0.35,
  containmentThreshold = 0.65,
): FaceBoundingBox[] {
  const sortedByScore = [...candidates].sort((a, b) => b.score - a.score);
  const kept: FaceBoundingBox[] = [];

  for (const candidate of sortedByScore) {
    const overlapsExisting = kept.some((existing) => {
      const { iou, containment } = computeFaceBoxOverlap(existing, candidate);
      return iou >= iouThreshold || containment >= containmentThreshold;
    });
    if (!overlapsExisting) {
      kept.push(candidate);
    }
  }

  // Order faces left-to-right for intuitive #1, #2, #3 visual labeling
  return kept.sort((a, b) => a.x - b.x);
}
