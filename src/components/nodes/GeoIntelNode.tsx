import { useMemo, useState } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import { Globe2, Loader2, Radar } from 'lucide-react';
import type { GeoIntelNodeData } from '../../types/osint';
import { useCanvasStore } from '../../store/useCanvasStore';
import {
  getConnectedSourceImageForNode,
  HANDLE_IDS,
} from '../../utils/osintGraph';
import { getProviderMeta } from '../../utils/llmProviders';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function GeoIntelNode({
  id,
  data,
  selected,
}: NodeProps<GeoIntelNodeData>) {
  const nodes = useCanvasStore((state) => state.nodes);
  const edges = useCanvasStore((state) => state.edges);
  const provider = useCanvasStore((state) => state.provider);
  const model = useCanvasStore((state) => state.model);
  const isExtracting = useCanvasStore((state) =>
    Boolean(state.extractingGeoIntelIds[id]),
  );
  const extractGeoIntelCluesForNode = useCanvasStore(
    (state) => state.extractGeoIntelCluesForNode,
  );
  const updateGeoIntelNodeData = useCanvasStore(
    (state) => state.updateGeoIntelNodeData,
  );

  const [error, setError] = useState<string | null>(null);

  const connectedImage = useMemo(
    () => getConnectedSourceImageForNode(id, nodes, edges),
    [id, nodes, edges],
  );

  const providerMeta = getProviderMeta(provider);
  const clues = data.clues ?? [];
  const features = data.features ?? [];
  const countryHint = data.countryHint ?? null;

  const jsonPreview = useMemo(() => {
    if (data.rawGeoJson?.trim()) return data.rawGeoJson;
    if (features.length > 0 || countryHint) {
      return JSON.stringify(
        {
          features,
          country_hint: countryHint,
        },
        null,
        2,
      );
    }
    return '';
  }, [countryHint, data.rawGeoJson, features]);

  const handleExtract = async () => {
    setError(null);
    const result = await extractGeoIntelCluesForNode(id);
    if (!result.ok && result.error) {
      setError(result.error);
    }
  };

  return (
    <div
      data-testid={`geointel-node-${id}`}
      data-has-source={connectedImage ? 'true' : 'false'}
      data-clue-count={String(features.length || clues.length)}
      className={`relative w-[352px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Left Input Handle accepting ImageNode / EnhanceNode / CropNode */}
      <Handle
        type="target"
        position={Position.Left}
        id={HANDLE_IDS.GEOINTEL_IN}
        aria-label={`Image input for ${data.title}`}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Right Output Handle piping structured JSON to OverpassNode */}
      <Handle
        type="source"
        position={Position.Right}
        id={HANDLE_IDS.GEOINTEL_OUT}
        aria-label={`GEOINT JSON output from ${data.title}`}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Radar className="h-3.5 w-3.5 shrink-0 text-gray-400" />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateGeoIntelNodeData(id, { title: e.target.value })
          }
          aria-label="GeoIntel node title"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
          placeholder="GEOINT Extractor"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          GEOINT JSON
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <div className="flex items-center justify-between gap-2 text-[11px] text-gray-400">
          <span className="truncate">
            {connectedImage
              ? `Source: ${connectedImage.title}`
              : 'No ImageNode connected'}
          </span>
          <span className="shrink-0 font-mono text-[10px] text-gray-500">
            {model.trim() || providerMeta.defaultModel}
          </span>
        </div>

        <button
          type="button"
          disabled={isExtracting}
          onClick={() => void handleExtract()}
          data-testid={`extract-geointel-btn-${id}`}
          className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {isExtracting ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
              <span>Extracting OSM Features...</span>
            </>
          ) : (
            <span>Extract Features (JSON)</span>
          )}
        </button>

        <IntelProvenanceBadge metadata={data.metadata} />

        {error && (
          <div
            role="alert"
            data-testid={`geointel-error-${id}`}
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {error}
          </div>
        )}

        {!connectedImage && features.length === 0 && clues.length === 0 ? (
          <div
            data-testid={`geointel-empty-${id}`}
            className="rounded-md border border-dashed border-gray-800 bg-gray-950 px-3 py-5 text-center text-[11px] text-gray-400"
          >
            Connect an ImageNode and click Extract Features to output strict JSON for OverpassNode.
          </div>
        ) : features.length > 0 || jsonPreview ? (
          <div className="space-y-2">
            {countryHint && (
              <div className="flex items-center justify-between rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px]">
                <span className="inline-flex items-center gap-1.5 text-gray-400">
                  <Globe2 className="h-3 w-3 text-gray-400" />
                  <span>Country Hint</span>
                </span>
                <span className="font-mono font-medium text-gray-100">
                  {countryHint}
                </span>
              </div>
            )}

            {features.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {features.map((feat) => (
                  <span
                    key={feat}
                    className="rounded border border-gray-700 bg-gray-950 px-2 py-0.5 font-mono text-[10px] text-gray-200"
                  >
                    {feat}
                  </span>
                ))}
              </div>
            )}

            <pre
              data-testid={`geointel-json-output-${id}`}
              className="nodrag nowheel max-h-36 overflow-y-auto whitespace-pre-wrap break-words rounded-md border border-gray-800 bg-gray-950 p-2 font-mono text-[11px] leading-relaxed text-gray-300"
            >
              {jsonPreview}
            </pre>
          </div>
        ) : clues.length > 0 ? (
          <ul
            data-testid={`geointel-clue-list-${id}`}
            className="nodrag nowheel max-h-48 space-y-1.5 overflow-y-auto rounded-md border border-gray-800 bg-gray-950 p-2.5 text-[11px] text-gray-200"
          >
            {clues.map((clue, index) => (
              <li key={`${index}-${clue.category}`}>
                <span className="font-semibold text-gray-100">
                  {clue.category}:{' '}
                </span>
                <span className="text-gray-300">{clue.observation}</span>
              </li>
            ))}
          </ul>
        ) : (
          <div
            data-testid={`geointel-ready-${id}`}
            className="rounded-md border border-dashed border-gray-800 bg-gray-950 px-3 py-4 text-center text-[11px] text-gray-400"
          >
            Image wired. Click Extract Features to generate searchable OSM features and country hint.
          </div>
        )}
      </div>
    </div>
  );
}
