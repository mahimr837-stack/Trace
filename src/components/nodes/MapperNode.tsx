import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { Code2, Download, Loader2, Share2 } from 'lucide-react';
import type { MapperNodeData } from '../../types/osint';
import {
  collectUpstreamNodesForMapper,
  generateMermaidGraph,
} from '../../utils/entityMapper';
import {
  buildExportFilename,
  triggerBrowserDownload,
} from '../../utils/reportDossier';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

let mermaidInitialized = false;

async function renderMermaidSvg(
  renderId: string,
  definition: string,
): Promise<string> {
  const mermaidModule = await import('mermaid');
  const mermaid = mermaidModule.default;

  if (!mermaidInitialized) {
    mermaid.initialize({
      startOnLoad: false,
      theme: 'dark',
      securityLevel: 'strict',
      flowchart: {
        curve: 'basis',
        htmlLabels: false,
      },
      themeVariables: {
        darkMode: true,
        background: '#030712',
        primaryColor: '#1f2937',
        primaryTextColor: '#f3f4f6',
        primaryBorderColor: '#4b5563',
        lineColor: '#9ca3af',
        secondaryColor: '#111827',
        tertiaryColor: '#030712',
      },
    });
    mermaidInitialized = true;
  }

  const { svg } = await mermaid.render(renderId, definition);
  return svg;
}

export function MapperNode({ id, data, selected }: NodeProps<MapperNodeData>) {
  const nodes = useCanvasStore((s) => s.nodes);
  const edges = useCanvasStore((s) => s.edges);
  const updateMapperNodeData = useCanvasStore((s) => s.updateMapperNodeData);

  const [svgMarkup, setSvgMarkup] = useState<string>('');
  const [isRendering, setIsRendering] = useState(false);
  const [renderError, setRenderError] = useState<string | null>(null);
  const [showSource, setShowSource] = useState(false);
  const renderSeqRef = useRef(0);

  const upstreamNodes = useMemo(
    () => collectUpstreamNodesForMapper(id, nodes, edges),
    [id, nodes, edges],
  );

  const renderDefinition = useCallback(
    async (definition: string) => {
      if (!definition.trim()) {
        setSvgMarkup('');
        return;
      }
      setIsRendering(true);
      setRenderError(null);
      renderSeqRef.current += 1;
      const safeId = id.replace(/[^a-zA-Z0-9_-]/g, '_');
      const renderId = `mapper_svg_${safeId}_${renderSeqRef.current}`;

      try {
        const svg = await renderMermaidSvg(renderId, definition);
        setSvgMarkup(svg);
      } catch (error) {
        setSvgMarkup('');
        setRenderError(
          error instanceof Error
            ? `Failed to render Mermaid diagram: ${error.message}`
            : 'Failed to render Mermaid diagram.',
        );
      } finally {
        setIsRendering(false);
      }
    },
    [id],
  );

  // Re-render saved diagram when node hydrates with existing Mermaid code
  useEffect(() => {
    if (data.mermaidCode && !svgMarkup && !isRendering && !renderError) {
      void renderDefinition(data.mermaidCode);
    }
  }, [data.mermaidCode, isRendering, renderDefinition, renderError, svgMarkup]);

  const handleGenerateMap = async () => {
    if (isRendering) return;
    const mermaidCode = generateMermaidGraph(upstreamNodes, edges);
    updateMapperNodeData(id, {
      mermaidCode,
      nodeCount: upstreamNodes.length,
      generatedAt: new Date().toISOString(),
    });
    await renderDefinition(mermaidCode);
  };

  const handleDownloadSvg = () => {
    if (!svgMarkup) return;
    const filename = buildExportFilename(data.title || 'entity-map', 'svg');
    triggerBrowserDownload(svgMarkup, filename, 'image/svg+xml;charset=utf-8');
  };

  return (
    <div
      data-testid={`mapper-node-${id}`}
      className={`w-[440px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Single Input Handle accepting ALL node types */}
      <Handle
        id={HANDLE_IDS.MAPPER_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Share2
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateMapperNodeData(id, { title: e.target.value })}
          aria-label="Entity Mapper node title"
          placeholder="Entity Mapper"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          MAPPER
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Upstream Status Bar */}
        <div className="flex items-center justify-between rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px]">
          <span className="text-gray-400">Connected Upstream Nodes</span>
          <span
            data-testid={`mapper-upstream-count-${id}`}
            className="font-mono tabular-nums text-gray-200"
          >
            {upstreamNodes.length}{' '}
            {upstreamNodes.length === 1 ? 'node' : 'nodes'}
          </span>
        </div>

        {/* Action Row: Generate Map + Download SVG */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleGenerateMap}
            disabled={isRendering || upstreamNodes.length === 0}
            data-testid={`mapper-generate-btn-${id}`}
            className="nodrag flex flex-1 items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isRendering ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Generating Map...</span>
              </>
            ) : (
              <>
                <Share2 className="h-3.5 w-3.5 text-gray-300" />
                <span>Generate Map</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleDownloadSvg}
            disabled={!svgMarkup || isRendering}
            data-testid={`mapper-download-svg-btn-${id}`}
            className="nodrag inline-flex items-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-2.5 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-gray-300" />
            <span>Download SVG</span>
          </button>
        </div>

        {renderError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {renderError}
          </div>
        )}

        {/* Mermaid Diagram Viewport (400x360+) */}
        <div
          data-testid={`mapper-diagram-container-${id}`}
          className="nodrag nowheel flex min-h-[340px] max-h-[420px] w-full items-center justify-center overflow-auto rounded-md border border-gray-800 bg-gray-950 p-3"
        >
          {svgMarkup ? (
            <div
              className="w-full [&_svg]:mx-auto [&_svg]:h-auto [&_svg]:max-w-full"
              dangerouslySetInnerHTML={{ __html: svgMarkup }}
            />
          ) : (
            <div className="px-4 text-center text-[11px] text-gray-500">
              Connect any upstream OSINT nodes into this mapper and click{' '}
              <span className="text-gray-300">Generate Map</span> to render a
              Mermaid entity relationship graph.
            </div>
          )}
        </div>

        {/* Optional Raw Mermaid Definition Toggle */}
        {data.mermaidCode && (
          <div className="space-y-1.5">
            <button
              type="button"
              onClick={() => setShowSource((prev) => !prev)}
              className="nodrag inline-flex items-center gap-1 text-[10px] font-medium text-gray-400 transition-colors hover:text-gray-200"
            >
              <Code2 className="h-3 w-3" />
              <span>
                {showSource ? 'Hide Mermaid Source' : 'View Mermaid Source'}
              </span>
            </button>

            {showSource && (
              <pre
                data-testid={`mapper-source-${id}`}
                className="nodrag nowheel max-h-36 overflow-auto rounded-md border border-gray-800 bg-gray-950 p-2 font-mono text-[10px] leading-relaxed text-gray-300"
              >
                {data.mermaidCode}
              </pre>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
