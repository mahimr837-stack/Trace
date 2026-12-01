import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Compass,
  ExternalLink,
  Loader2,
  MapPin,
  Sparkles,
} from 'lucide-react';
import type { GeoNodeData } from '../../types/osint';
import { buildMapLinks } from '../../utils/geoLocate';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function GeoNode({ id, data, selected }: NodeProps<GeoNodeData>) {
  const updateGeoNodeData = useCanvasStore((s) => s.updateGeoNodeData);
  const runGeoLocateForNode = useCanvasStore((s) => s.runGeoLocateForNode);
  const analyzeGeoTerrainForNode = useCanvasStore(
    (s) => s.analyzeGeoTerrainForNode,
  );
  const isLocating = useCanvasStore((s) => Boolean(s.geocodingGeoIds[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingGeoTerrainIds[id]),
  );

  const [lookupError, setLookupError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const result = data.lastResult;
  const mapLinks = result ? buildMapLinks(result.lat, result.lon) : null;
  const roadLine = result
    ? [result.address.house_number, result.address.road]
        .filter(Boolean)
        .join(' ') || null
    : null;

  const handleAnalyzeLocation = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isLocating) return;
    setLookupError(null);
    setAiError(null);
    const res = await runGeoLocateForNode(id);
    if (!res.ok && res.error) setLookupError(res.error);
  };

  const handleAnalyzeTerrain = async () => {
    if (isAnalyzing || !result) return;
    setAiError(null);
    const res = await analyzeGeoTerrainForNode(id);
    if (!res.ok && res.error) setAiError(res.error);
  };

  return (
    <div
      data-testid={`geo-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      <Handle
        id={HANDLE_IDS.GEO_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />
      <Handle
        id={HANDLE_IDS.GEO_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Compass
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateGeoNodeData(id, { title: e.target.value })}
          aria-label="Geo Locate node title"
          placeholder="Geo Locate"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          GEOINT
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Coordinate Input Form */}
        <form onSubmit={handleAnalyzeLocation} className="space-y-2">
          <div className="grid grid-cols-2 gap-1.5">
            <label className="space-y-1">
              <span className="block text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Latitude
              </span>
              <input
                type="text"
                inputMode="decimal"
                data-testid={`geo-lat-input-${id}`}
                value={data.latInput}
                onChange={(e) => {
                  setLookupError(null);
                  updateGeoNodeData(id, { latInput: e.target.value });
                }}
                placeholder="48.8584"
                aria-label="Latitude"
                className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
              />
            </label>

            <label className="space-y-1">
              <span className="block text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Longitude
              </span>
              <input
                type="text"
                inputMode="decimal"
                data-testid={`geo-lon-input-${id}`}
                value={data.lonInput}
                onChange={(e) => {
                  setLookupError(null);
                  updateGeoNodeData(id, { lonInput: e.target.value });
                }}
                placeholder="2.2945"
                aria-label="Longitude"
                className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
              />
            </label>
          </div>

          <button
            type="submit"
            disabled={
              isLocating || !data.latInput.trim() || !data.lonInput.trim()
            }
            data-testid={`geo-locate-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isLocating ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Analyzing Location...</span>
              </>
            ) : (
              <>
                <MapPin className="h-3.5 w-3.5 text-gray-300" />
                <span>Analyze Location</span>
              </>
            )}
          </button>
        </form>

        {lookupError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {lookupError}
          </div>
        )}

        {/* Geolocation Results */}
        {result && mapLinks && (
          <div
            data-testid={`geo-results-${id}`}
            className="space-y-2.5"
          >
            {/* Coordinates */}
            <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Coordinates
              </div>
              <div className="mt-0.5 font-mono text-xs tabular-nums text-gray-100">
                {result.lat}, {result.lon}
              </div>
            </div>

            {/* Structured Address */}
            <div className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Address
              </div>

              <dl className="grid grid-cols-[64px_1fr] gap-x-2 gap-y-1 text-[11px]">
                <dt className="text-gray-500">Road</dt>
                <dd className="truncate text-gray-100" title={roadLine ?? undefined}>
                  {roadLine ?? '—'}
                </dd>

                <dt className="text-gray-500">City</dt>
                <dd
                  className="truncate text-gray-100"
                  title={result.address.city ?? undefined}
                >
                  {result.address.city ?? '—'}
                </dd>

                <dt className="text-gray-500">State</dt>
                <dd
                  className="truncate text-gray-100"
                  title={result.address.state ?? undefined}
                >
                  {result.address.state ?? '—'}
                </dd>

                <dt className="text-gray-500">Country</dt>
                <dd
                  className="truncate text-gray-100"
                  title={result.address.country ?? undefined}
                >
                  {result.address.country ?? '—'}
                </dd>

                {result.address.postcode && (
                  <>
                    <dt className="text-gray-500">Postcode</dt>
                    <dd className="truncate font-mono text-gray-300">
                      {result.address.postcode}
                    </dd>
                  </>
                )}
              </dl>

              {result.display_name && (
                <p className="border-t border-gray-800 pt-1.5 text-[10px] leading-snug text-gray-400">
                  {result.display_name}
                </p>
              )}
            </div>

            {/* External Map Links */}
            <div className="space-y-1.5 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2">
              <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                Map Links
              </div>
              <div className="grid grid-cols-3 gap-1.5">
                <a
                  href={mapLinks.googleMaps}
                  target="_blank"
                  rel="noopener noreferrer"
                  data-testid={`geo-link-gmaps-${id}`}
                  className="nodrag inline-flex items-center justify-center gap-1 rounded border border-gray-700 bg-gray-900 px-1.5 py-1 text-[10px] font-medium text-gray-200 transition-colors hover:bg-gray-800"
                >
                  <span className="truncate">Google Maps</span>
                  <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                </a>

                <a
                  href={mapLinks.openStreetMap}
                  target="_blank"
                  rel="noopener noreferrer"
                  data-testid={`geo-link-osm-${id}`}
                  className="nodrag inline-flex items-center justify-center gap-1 rounded border border-gray-700 bg-gray-900 px-1.5 py-1 text-[10px] font-medium text-gray-200 transition-colors hover:bg-gray-800"
                >
                  <span className="truncate">OSM</span>
                  <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                </a>

                <a
                  href={mapLinks.googleEarth}
                  target="_blank"
                  rel="noopener noreferrer"
                  data-testid={`geo-link-earth-${id}`}
                  className="nodrag inline-flex items-center justify-center gap-1 rounded border border-gray-700 bg-gray-900 px-1.5 py-1 text-[10px] font-medium text-gray-200 transition-colors hover:bg-gray-800"
                >
                  <span className="truncate">Earth</span>
                  <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                </a>
              </div>
            </div>
          </div>
        )}

        {/* LLM Synthesis: Terrain & Location Context */}
        {result && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeTerrain}
              disabled={isAnalyzing}
              data-testid={`geo-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing terrain...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Terrain</span>
                </>
              )}
            </button>

            {aiError && (
              <div
                role="alert"
                className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
              >
                {aiError}
              </div>
            )}

            {data.aiAnalysis && (
              <div
                data-testid={`geo-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Terrain Analysis
                  </span>
                  {data.aiModelUsed && (
                    <span className="truncate pl-2 font-mono text-gray-500">
                      {data.aiModelUsed}
                    </span>
                  )}
                </div>
                <div className="nodrag nowheel max-h-48 overflow-y-auto whitespace-pre-wrap text-[11px] leading-relaxed text-gray-200">
                  {data.aiAnalysis}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
