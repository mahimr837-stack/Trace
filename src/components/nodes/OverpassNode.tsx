import { useMemo, useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Compass,
  Crop,
  ExternalLink,
  Loader2,
  Maximize,
  Search,
} from 'lucide-react';
import type { OverpassNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import {
  buildGoogleStreetViewUrl,
  DEFAULT_DHAKA_BBOX,
  formatBoundingBoxText,
  parseBoundingBoxInput,
  parseOverpassFeaturesInput,
  type OverpassBoundingBox,
} from '../../utils/overpassGeo';
import { OsintCandidateMap } from './MapNode';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

export function OverpassNode({
  id,
  data,
  selected,
}: NodeProps<OverpassNodeData>) {
  const updateOverpassNodeData = useCanvasStore(
    (s) => s.updateOverpassNodeData,
  );
  const runOverpassSearchForNode = useCanvasStore(
    (s) => s.runOverpassSearchForNode,
  );
  const isSearching = useCanvasStore((s) =>
    Boolean(s.searchingOverpassIds[id]),
  );

  const [drawMode, setDrawMode] = useState(false);
  const [snapTrigger, setSnapTrigger] = useState(0);
  const [searchError, setSearchError] = useState<string | null>(null);

  const parsedBbox = useMemo(() => {
    const check = parseBoundingBoxInput(data.bboxInput);
    return check.valid ? check.bbox : DEFAULT_DHAKA_BBOX;
  }, [data.bboxInput]);

  const parsedFeatures = useMemo(
    () => parseOverpassFeaturesInput(data.featuresInput),
    [data.featuresInput],
  );

  const handleBboxDrawn = (nextBbox: OverpassBoundingBox) => {
    setSearchError(null);
    setDrawMode(false);
    updateOverpassNodeData(id, {
      bboxInput: formatBoundingBoxText(nextBbox),
    });
  };

  const handleRunSearch = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isSearching) return;
    setSearchError(null);
    const res = await runOverpassSearchForNode(id);
    if (!res.ok && res.error) {
      setSearchError(res.error);
    }
  };

  return (
    <div
      data-testid={`overpass-node-${id}`}
      className={`w-[390px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Left Input Handle accepting GeoIntelNode JSON */}
      <Handle
        id={HANDLE_IDS.OVERPASS_IN}
        type="target"
        position={Position.Left}
        aria-label="GeoIntel JSON input"
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Right Output Handle connecting to MapNode / GeoNode / ReportNode / MapperNode */}
      <Handle
        id={HANDLE_IDS.OVERPASS_OUT}
        type="source"
        position={Position.Right}
        aria-label="Overpass candidate coordinates output"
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
          onChange={(e) =>
            updateOverpassNodeData(id, { title: e.target.value })
          }
          aria-label="Overpass node title"
          placeholder="Overpass Spatial Search"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          OVERPASS QL
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleRunSearch} className="space-y-2.5">
          {/* GeoIntel JSON / Features Input */}
          <div className="space-y-1">
            <div className="flex items-center justify-between text-[10px] text-gray-400">
              <label
                htmlFor={`overpass-features-${id}`}
                className="font-medium uppercase tracking-wide"
              >
                GeoIntel JSON / Features
              </label>
              {(parsedFeatures.countryHint || data.countryHint) && (
                <span className="font-mono text-gray-300">
                  Hint: {parsedFeatures.countryHint || data.countryHint}
                </span>
              )}
            </div>
            <textarea
              id={`overpass-features-${id}`}
              rows={2}
              data-testid={`overpass-features-input-${id}`}
              value={data.featuresInput}
              onChange={(e) => {
                setSearchError(null);
                updateOverpassNodeData(id, { featuresInput: e.target.value });
              }}
              placeholder='{ "features": ["arched bridge", "river"], "country_hint": "Bangladesh" }'
              className="nodrag nowheel w-full resize-none rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-[11px] text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
            {parsedFeatures.features.length > 0 && (
              <div className="flex flex-wrap gap-1 pt-0.5">
                {parsedFeatures.features.map((feat) => (
                  <span
                    key={feat}
                    className="rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 font-mono text-[9px] text-gray-300"
                  >
                    {feat}
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Search Bounding Box Input + Interactive Draw Controls */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-1">
              <label
                htmlFor={`overpass-bbox-${id}`}
                className="text-[10px] font-medium uppercase tracking-wide text-gray-400"
              >
                Search Bounding Box [S, W, N, E]
              </label>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => setDrawMode((prev) => !prev)}
                  data-testid={`overpass-draw-bbox-btn-${id}`}
                  title="Drag on the map below (or click two corners) to draw a Search Bounding Box"
                  className={`nodrag inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium transition-colors ${
                    drawMode
                      ? 'border-amber-600 bg-amber-950/70 text-amber-200'
                      : 'border-gray-700 bg-gray-950 text-gray-300 hover:border-gray-600'
                  }`}
                >
                  <Crop className="h-2.5 w-2.5" />
                  <span>{drawMode ? 'Drawing...' : 'Draw Box'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setSnapTrigger((c) => c + 1)}
                  data-testid={`overpass-use-view-btn-${id}`}
                  title="Set bounding box to current visible map viewport"
                  className="nodrag inline-flex items-center gap-1 rounded border border-gray-700 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium text-gray-300 hover:border-gray-600"
                >
                  <Maximize className="h-2.5 w-2.5" />
                  <span>Use View</span>
                </button>
              </div>
            </div>

            <input
              id={`overpass-bbox-${id}`}
              type="text"
              data-testid={`overpass-bbox-input-${id}`}
              value={data.bboxInput}
              onChange={(e) => {
                setSearchError(null);
                updateOverpassNodeData(id, { bboxInput: e.target.value });
              }}
              placeholder="[23.70, 90.30, 23.90, 90.50]"
              className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          {/* Interactive Leaflet Map (Draw BBox + Render Candidate Pins with Street View Popups) */}
          <div className="space-y-1">
            {drawMode && (
              <p className="text-[10px] text-amber-300">
                Click and drag (or click two opposite corners) on the map to set the search box.
              </p>
            )}
            <OsintCandidateMap
              pins={data.results}
              bbox={parsedBbox}
              drawMode={drawMode}
              onBboxDrawn={handleBboxDrawn}
              snapToViewTrigger={snapTrigger}
              heightClassName="h-52"
              testId={`overpass-map-${id}`}
            />
          </div>

          <button
            type="submit"
            disabled={isSearching || parsedFeatures.features.length === 0}
            data-testid={`overpass-search-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSearching ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Querying Overpass Spatial Intersection...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Query Overpass Candidates</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {searchError && (
          <div
            role="alert"
            data-testid={`overpass-error-${id}`}
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {searchError}
          </div>
        )}

        {/* Candidate List Summary with Quick Street View Links */}
        {data.hasSearched && !isSearching && (
          <div className="space-y-2 border-t border-gray-800 pt-2">
            <div className="flex items-center justify-between text-[10px] text-gray-400">
              <span className="font-medium uppercase tracking-wide">
                Candidate Locations
              </span>
              <span className="rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 font-mono text-gray-300">
                {data.results.length}{' '}
                {data.results.length === 1 ? 'match' : 'matches'}
              </span>
            </div>

            {data.results.length === 0 ? (
              <div className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2.5 text-center text-[11px] text-gray-400">
                No co-located OpenStreetMap features matched inside this bounding box. Try panning/widening the box or simplifying features.
              </div>
            ) : (
              <div
                data-testid={`overpass-results-list-${id}`}
                className="nodrag nowheel max-h-36 space-y-1.5 overflow-y-auto pr-0.5"
              >
                {data.results.slice(0, 12).map((pin, idx) => {
                  const label =
                    pin.tags['name:en'] ||
                    pin.tags.name ||
                    pin.tags.bridge ||
                    pin.tags.waterway ||
                    pin.tags.building ||
                    pin.tags.amenity ||
                    `Candidate #${idx + 1}`;
                  return (
                    <div
                      key={`${pin.lat}-${pin.lon}-${idx}`}
                      className="flex items-center justify-between gap-2 rounded border border-gray-800 bg-gray-950 px-2 py-1.5 text-[11px]"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-medium text-gray-200">
                          {label}
                        </p>
                        <p className="font-mono text-[10px] text-gray-500">
                          {pin.lat.toFixed(5)}, {pin.lon.toFixed(5)}
                        </p>
                      </div>
                      <a
                        href={buildGoogleStreetViewUrl(pin.lat, pin.lon)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="nodrag inline-flex shrink-0 items-center gap-1 rounded border border-gray-700 bg-gray-800 px-2 py-1 text-[10px] font-medium text-gray-100 hover:bg-gray-700"
                      >
                        <span>Street View</span>
                        <ExternalLink className="h-2.5 w-2.5 text-gray-400" />
                      </a>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
