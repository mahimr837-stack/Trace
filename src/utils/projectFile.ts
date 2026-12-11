import type { Edge, Viewport } from 'reactflow';
import type { OsintNode } from '../types/osint';

export const PROJECT_FILE_VERSION = 1;

export interface TraceProjectExportPayload {
  version: number;
  timestamp: number;
  nodes: OsintNode[];
  edges: Edge[];
  viewport: Viewport;
}

export const DEFAULT_CANVAS_VIEWPORT: Viewport = {
  x: 0,
  y: 0,
  zoom: 1,
};

/**
 * Formats a portable project filename like `Trace_Project_YYYY-MM-DD.json`.
 */
export function buildProjectExportFilename(date = new Date()): string {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, '0');
  const day = String(date.getUTCDate()).padStart(2, '0');
  return `Trace_Project_${year}-${month}-${day}.json`;
}

function normalizeViewport(raw: unknown): Viewport {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ...DEFAULT_CANVAS_VIEWPORT };
  }
  const rec = raw as Record<string, unknown>;
  const x =
    typeof rec.x === 'number' && Number.isFinite(rec.x)
      ? rec.x
      : DEFAULT_CANVAS_VIEWPORT.x;
  const y =
    typeof rec.y === 'number' && Number.isFinite(rec.y)
      ? rec.y
      : DEFAULT_CANVAS_VIEWPORT.y;
  const zoom =
    typeof rec.zoom === 'number' && Number.isFinite(rec.zoom) && rec.zoom > 0
      ? rec.zoom
      : DEFAULT_CANVAS_VIEWPORT.zoom;
  return { x, y, zoom };
}

/**
 * Builds a versioned JSON export object containing nodes, edges, and viewport.
 */
export function serializeProjectFile(params: {
  nodes: OsintNode[];
  edges: Edge[];
  viewport?: Viewport;
  timestamp?: number;
}): TraceProjectExportPayload {
  const cleanNodes = params.nodes.map((node) => ({
    ...node,
    selected: false,
    dragging: false,
  }));

  const cleanEdges = params.edges.map((edge) => ({
    ...edge,
    selected: false,
  }));

  return {
    version: PROJECT_FILE_VERSION,
    timestamp: params.timestamp ?? Date.now(),
    nodes: cleanNodes,
    edges: cleanEdges,
    viewport: normalizeViewport(params.viewport),
  };
}

/**
 * Computes the next safe numeric node counter so newly created nodes do not
 * collide with imported node IDs.
 */
export function computeNextNodeCounter(nodes: OsintNode[]): number {
  let maxIdNum = nodes.length;
  for (const node of nodes) {
    const match = /(\d+)$/.exec(node.id);
    if (match) {
      const parsed = Number.parseInt(match[1], 10);
      if (Number.isFinite(parsed) && parsed > maxIdNum) {
        maxIdNum = parsed;
      }
    }
  }
  return maxIdNum + 1;
}

/**
 * Parses and validates an imported Traceboard project JSON string.
 */
export function parseAndValidateProjectFile(
  jsonData: string,
):
  | {
      ok: true;
      payload: TraceProjectExportPayload;
      nextNodeCounter: number;
    }
  | { ok: false; error: string } {
  if (typeof jsonData !== 'string' || !jsonData.trim()) {
    return {
      ok: false,
      error: 'Project file is empty. Select a valid Trace project JSON file.',
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonData);
  } catch {
    return {
      ok: false,
      error: 'Invalid or corrupted JSON file. Unable to parse project data.',
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      ok: false,
      error: 'Invalid project file format: expected a JSON object.',
    };
  }

  const root = parsed as Record<string, unknown>;
  if (!Array.isArray(root.nodes) || !Array.isArray(root.edges)) {
    return {
      ok: false,
      error:
        'Invalid project file structure: both "nodes" and "edges" arrays are required.',
    };
  }

  const validNodes: OsintNode[] = [];
  for (const item of root.nodes) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return {
        ok: false,
        error: 'Invalid project file: every entry in "nodes" must be an object.',
      };
    }
    const n = item as Record<string, unknown>;
    const pos = n.position as Record<string, unknown> | undefined;
    if (
      typeof n.id !== 'string' ||
      !n.id.trim() ||
      !pos ||
      typeof pos !== 'object' ||
      typeof pos.x !== 'number' ||
      !Number.isFinite(pos.x) ||
      typeof pos.y !== 'number' ||
      !Number.isFinite(pos.y) ||
      !n.data ||
      typeof n.data !== 'object'
    ) {
      return {
        ok: false,
        error:
          'Invalid project file: one or more nodes are missing required id, position, or data fields.',
      };
    }
    validNodes.push({
      ...(n as unknown as OsintNode),
      selected: false,
      dragging: false,
    });
  }

  const validEdges: Edge[] = [];
  for (const item of root.edges) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return {
        ok: false,
        error: 'Invalid project file: every entry in "edges" must be an object.',
      };
    }
    const e = item as Record<string, unknown>;
    if (
      typeof e.id !== 'string' ||
      !e.id.trim() ||
      typeof e.source !== 'string' ||
      !e.source.trim() ||
      typeof e.target !== 'string' ||
      !e.target.trim()
    ) {
      return {
        ok: false,
        error:
          'Invalid project file: one or more edges are missing required id, source, or target fields.',
      };
    }
    validEdges.push({
      ...(e as unknown as Edge),
      selected: false,
    });
  }

  const version =
    typeof root.version === 'number' && Number.isFinite(root.version)
      ? root.version
      : PROJECT_FILE_VERSION;
  const timestamp =
    typeof root.timestamp === 'number' && Number.isFinite(root.timestamp)
      ? root.timestamp
      : Date.now();
  const viewport = normalizeViewport(root.viewport);

  return {
    ok: true,
    payload: {
      version,
      timestamp,
      nodes: validNodes,
      edges: validEdges,
      viewport,
    },
    nextNodeCounter: computeNextNodeCounter(validNodes),
  };
}
