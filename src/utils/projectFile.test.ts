import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Edge } from 'reactflow';
import { createOsintNode } from './osintGraph';
import {
  buildProjectExportFilename,
  computeNextNodeCounter,
  parseAndValidateProjectFile,
  PROJECT_FILE_VERSION,
  serializeProjectFile,
} from './projectFile';

describe('projectFile save & load serialization', () => {
  it('formats Trace_Project_YYYY-MM-DD.json filenames cleanly', () => {
    assert.equal(
      buildProjectExportFilename(new Date('2026-12-11T18:00:00.000Z')),
      'Trace_Project_2026-12-11.json',
    );
  });

  it('serializes and round-trips nodes, edges, viewport, version, and timestamp', () => {
    const n1 = createOsintNode({
      nodeType: 'domainNode',
      index: 3,
      existingNodes: [],
    });
    const n2 = createOsintNode({
      nodeType: 'ipIntelNode',
      index: 7,
      existingNodes: [n1],
    });
    const edges: Edge[] = [
      {
        id: 'e-3-7',
        source: n1.id,
        target: n2.id,
        type: 'redBezier',
      },
    ];

    const exported = serializeProjectFile({
      nodes: [n1, n2],
      edges,
      viewport: { x: 125, y: -40, zoom: 0.85 },
      timestamp: 1797000000000,
    });

    assert.equal(exported.version, PROJECT_FILE_VERSION);
    assert.equal(exported.timestamp, 1797000000000);
    assert.equal(exported.nodes.length, 2);
    assert.equal(exported.edges.length, 1);
    assert.deepEqual(exported.viewport, { x: 125, y: -40, zoom: 0.85 });

    const parsed = parseAndValidateProjectFile(JSON.stringify(exported));
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(parsed.payload.version, 1);
      assert.equal(parsed.payload.nodes.length, 2);
      assert.equal(parsed.payload.edges.length, 1);
      assert.deepEqual(parsed.payload.viewport, { x: 125, y: -40, zoom: 0.85 });
      assert.equal(parsed.nextNodeCounter, 8);
    }
    assert.equal(computeNextNodeCounter([n1, n2]), 8);
  });

  it('rejects corrupted JSON, missing nodes/edges, and malformed node/edge entries', () => {
    assert.equal(parseAndValidateProjectFile('').ok, false);
    assert.equal(parseAndValidateProjectFile('{not valid json').ok, false);
    assert.equal(parseAndValidateProjectFile('[]').ok, false);
    assert.equal(parseAndValidateProjectFile('{"nodes":[]}').ok, false);
    assert.equal(parseAndValidateProjectFile('{"edges":[]}').ok, false);
    assert.equal(
      parseAndValidateProjectFile(
        JSON.stringify({ nodes: [{ id: 'bad' }], edges: [] }),
      ).ok,
      false,
    );
    assert.equal(
      parseAndValidateProjectFile(
        JSON.stringify({ nodes: [], edges: [{ id: 'e1', source: 'a' }] }),
      ).ok,
      false,
    );
  });
});
