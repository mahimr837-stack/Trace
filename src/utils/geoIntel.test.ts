import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGeoIntelUserPrompt,
  GEOINTEL_CATEGORIES,
  GEOINTEL_SYSTEM_PROMPT,
  parseGeoIntelCluesResponse,
  parseGeoIntelStructuredResponse,
} from './geoIntel';

test('GEOINTEL_SYSTEM_PROMPT enforces strict features + country_hint JSON schema', () => {
  assert.ok(GEOINTEL_SYSTEM_PROMPT.includes('"features"'));
  assert.ok(GEOINTEL_SYSTEM_PROMPT.includes('"country_hint"'));
  assert.ok(GEOINTEL_SYSTEM_PROMPT.includes('Bangladesh'));
  assert.deepEqual(GEOINTEL_CATEGORIES, [
    'Architecture',
    'Vegetation',
    'Sun/Shadows',
    'License Plates',
    'Signage/Text',
    'Infrastructure',
  ]);
});

test('parseGeoIntelStructuredResponse parses clean, fenced, prose-wrapped, and malformed JSON via regex fallback', () => {
  const clean = parseGeoIntelStructuredResponse(
    '{ "features": ["arched bridge", "river", "high-rise"], "country_hint": "Bangladesh" }',
  );
  assert.deepEqual(clean.features, ['arched bridge', 'river', 'high-rise']);
  assert.equal(clean.country_hint, 'Bangladesh');
  assert.equal(
    JSON.parse(clean.normalizedJson).country_hint,
    'Bangladesh',
  );

  // Prose-wrapped markdown fence
  const wrapped = parseGeoIntelStructuredResponse(
    'Analysis complete:\n```json\n{\n  "features": ["mosque", "railway", "river"],\n  "country_hint": "Bangladesh"\n}\n```\nReady for Overpass.',
  );
  assert.deepEqual(wrapped.features, ['mosque', 'railway', 'river']);
  assert.equal(wrapped.country_hint, 'Bangladesh');

  // Slightly malformed JSON (trailing comma) recovered via regex fallback
  const malformed = parseGeoIntelStructuredResponse(
    '{ "features": ["arched bridge", "canal",], "country_hint": "Bangladesh", }',
  );
  assert.deepEqual(malformed.features, ['arched bridge', 'canal']);
  assert.equal(malformed.country_hint, 'Bangladesh');
});

test('parseGeoIntelCluesResponse remains backward-compatible with legacy clue arrays and objects', () => {
  const raw = [
    '```json',
    JSON.stringify([
      {
        category: 'Architecture',
        observation: 'Steep red-clay tiled gable roofs with narrow timber-framed facades.',
      },
      {
        category: 'sun_shadows',
        observation: 'Long shadows angled northeast indicate mid-afternoon northern hemisphere sun.',
      },
    ]),
    '```',
  ].join('\n');

  const clues = parseGeoIntelCluesResponse(raw);
  assert.equal(clues.length, 2);
  assert.equal(clues[0].category, 'Architecture');
  assert.equal(clues[1].category, 'Sun/Shadows');

  assert.match(buildGeoIntelUserPrompt('Hatirjheel Bridge'), /Hatirjheel Bridge/);
});
