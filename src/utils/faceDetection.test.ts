import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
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
} from './faceDetectionHelpers';

const repoRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
);

test('prioritizes bundled offline /models weights with CDN fallback and verifies model shards exist on disk', () => {
  assert.equal(LOCAL_FACE_MODELS_URI, '/models');
  assert.equal(FACE_API_MODEL_URLS[0], '/models');
  assert.ok(FACE_API_CDN_URLS.length >= 2);

  const modelsDir = path.join(repoRoot, 'public', 'models');
  const requiredFiles = [
    'tiny_face_detector_model-weights_manifest.json',
    'tiny_face_detector_model.bin',
    'face_landmark_68_model-weights_manifest.json',
    'face_landmark_68_model.bin',
  ];

  for (const fileName of requiredFiles) {
    const fullPath = path.join(modelsDir, fileName);
    assert.ok(
      fs.existsSync(fullPath),
      `Expected offline face-api weight file at ${fullPath}`,
    );
    assert.ok(fs.statSync(fullPath).size > 0);
  }
});

test('formats singular, plural, and average-confidence face summary lines accurately', () => {
  assert.equal(formatFaceCountLabel(0), '0 faces detected');
  assert.equal(formatFaceCountLabel(1), '1 face detected');
  assert.equal(formatFaceCountLabel(4), '4 faces detected');
  assert.equal(formatFaceCountLabel(-2), '0 faces detected');

  assert.equal(formatFaceDetectionSummary([]), '0 faces detected (avg confidence 0%)');
  assert.equal(
    formatFaceDetectionSummary([{ score: 0.94 }]),
    '1 face detected (avg confidence 94%)',
  );
  assert.equal(
    formatFaceDetectionSummary([
      { score: 0.92 },
      { score: 0.88 },
      { score: 0.84 },
    ]),
    '3 faces detected (avg confidence 88%)',
  );
  assert.ok(
    Math.abs(
      computeAverageFaceConfidence([{ score: 0.9 }, { score: 0.8 }]) - 0.85,
    ) < 1e-9,
  );
});

test('scales bounding boxes and facial landmarks cleanly from natural image dimensions to canvas dimensions', () => {
  const scaled = scaleFaceBoundingBox(
    {
      x: 100,
      y: 200,
      width: 300,
      height: 400,
      score: 0.92,
      landmarks: {
        leftEye: [{ x: 160, y: 280 }],
        rightEye: [{ x: 320, y: 280 }],
        nose: [{ x: 240, y: 360 }],
        mouth: [{ x: 240, y: 460 }],
        leftEyeCenter: { x: 160, y: 280 },
        rightEyeCenter: { x: 320, y: 280 },
        noseTip: { x: 240, y: 360 },
        mouthCenter: { x: 240, y: 460 },
      },
    },
    1000,
    800,
    500,
    400,
  );
  assert.equal(scaled.x, 50);
  assert.equal(scaled.y, 100);
  assert.equal(scaled.width, 150);
  assert.equal(scaled.height, 200);
  assert.equal(scaled.score, 0.92);
  assert.deepEqual(scaled.landmarks?.leftEyeCenter, { x: 80, y: 140 });
  assert.deepEqual(scaled.landmarks?.rightEyeCenter, { x: 160, y: 140 });
  assert.deepEqual(scaled.landmarks?.noseTip, { x: 120, y: 180 });
  assert.deepEqual(scaled.landmarks?.mouthCenter, { x: 120, y: 230 });
});

test('normalizes face-api WithFaceLandmarks detection structures including eyes, nose, and mouth landmarks', () => {
  const boxes = normalizeFaceDetections([
    {
      detection: {
        box: { x: 12, y: 24, width: 90, height: 110 },
        score: 0.87,
      },
      landmarks: {
        getLeftEye: () => [
          { x: 30, y: 50 },
          { x: 36, y: 50 },
        ],
        getRightEye: () => [
          { x: 70, y: 50 },
          { x: 76, y: 50 },
        ],
        getNose: () => [
          { x: 53, y: 62 },
          { x: 53, y: 66 },
          { x: 53, y: 70 },
          { x: 53, y: 74 },
        ],
        getMouth: () => [
          { x: 42, y: 92 },
          { x: 64, y: 92 },
        ],
      },
    },
    {
      box: { x: 0, y: 0, width: 0, height: 10 },
      score: 0.5,
    },
  ]);

  assert.equal(boxes.length, 1);
  assert.equal(boxes[0].x, 12);
  assert.equal(boxes[0].y, 24);
  assert.equal(boxes[0].width, 90);
  assert.equal(boxes[0].height, 110);
  assert.equal(boxes[0].score, 0.87);
  assert.deepEqual(boxes[0].landmarks?.leftEyeCenter, { x: 33, y: 50 });
  assert.deepEqual(boxes[0].landmarks?.rightEyeCenter, { x: 73, y: 50 });
  assert.deepEqual(boxes[0].landmarks?.noseTip, { x: 53, y: 74 });
  assert.deepEqual(boxes[0].landmarks?.mouthCenter, { x: 53, y: 92 });
});

test('deduplicates multi-scale overlapping face detections via NMS and orders faces left-to-right', () => {
  const merged = deduplicateFaceDetections([
    { x: 500, y: 100, width: 120, height: 140, score: 0.89 },
    { x: 100, y: 110, width: 120, height: 140, score: 0.82 },
    { x: 104, y: 112, width: 118, height: 138, score: 0.96 }, // higher-score duplicate of left face
    { x: 300, y: 95, width: 125, height: 145, score: 0.91 },
  ]);

  assert.equal(merged.length, 3);
  assert.equal(merged[0].x, 104);
  assert.equal(merged[0].score, 0.96);
  assert.equal(merged[1].x, 300);
  assert.equal(merged[2].x, 500);
});
