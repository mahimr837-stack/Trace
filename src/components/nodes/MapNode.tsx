import { useEffect, useMemo, useState } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import {
  MapContainer,
  Marker,
  Popup,
  Rectangle,
  TileLayer,
  useMap,
  useMapEvents,
} from 'react-leaflet';
import { ExternalLink, MapPin } from 'lucide-react';
import type { MapNodeData } from '../../types/osint';
import { useCanvasStore } from '../../store/useCanvasStore';
import { HANDLE_IDS, resolveMapSourceForNode } from '../../utils/osintGraph';
import { formatLatLngLabel } from '../../utils/mapCoordinates';
import {
  buildGoogleStreetViewUrl,
  MAX_OVERPASS_BBOX_SPAN_DEG,
  type OverpassBoundingBox,
  type OverpassCandidatePin,
} from '../../utils/overpassGeo';

export const redPinIcon = L.divIcon({
  className: 'traceboard-map-pin',
  html: `
    <div style="position:relative;width:24px;height:30px;display:flex;align-items:center;justify-content:center;">
      <svg width="24" height="30" viewBox="0 0 24 30" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M12 1C6.477 1 2 5.477 2 11C2 18.25 12 29 12 29C12 29 22 18.25 22 11C22 5.477 17.523 1 12 1Z" fill="#ff4d4d" stroke="#ffffff" stroke-width="2"/>
        <circle cx="12" cy="11" r="3.5" fill="#ffffff"/>
      </svg>
    </div>
  `,
  iconSize: [24, 30],
  iconAnchor: [12, 30],
  popupAnchor: [0, -28],
});

function summarizeOsmTags(tags: Record<string, string>): {
  headline: string;
  tagBadges: string[];
} {
  const headline =
    tags['name:en'] ||
    tags.name ||
    (tags.bridge ? `Bridge (${tags.bridge})` : '') ||
    (tags.waterway ? `Waterway (${tags.waterway})` : '') ||
    (tags.building ? `Building (${tags.building})` : '') ||
    (tags.amenity ? `Amenity (${tags.amenity})` : '') ||
    (tags.man_made ? `Structure (${tags.man_made})` : '') ||
    'OSM Candidate Match';

  const priorityKeys = [
    'bridge',
    'waterway',
    'building',
    'building:levels',
    'amenity',
    'highway',
    'railway',
    'man_made',
    'religion',
  ];
  const tagBadges: string[] = [];
  for (const key of priorityKeys) {
    if (tags[key] && tagBadges.length < 4) {
      tagBadges.push(`${key}=${tags[key]}`);
    }
  }
  if (tagBadges.length === 0) {
    for (const [k, v] of Object.entries(tags).slice(0, 3)) {
      if (k !== 'name' && k !== 'name:en') {
        tagBadges.push(`${k}=${v}`);
      }
    }
  }

  return { headline, tagBadges };
}

function normalizeDrawnBbox(
  a: { lat: number; lng: number },
  b: { lat: number; lng: number },
): OverpassBoundingBox | null {
  let south = Math.min(a.lat, b.lat);
  let north = Math.max(a.lat, b.lat);
  let west = Math.min(a.lng, b.lng);
  let east = Math.max(a.lng, b.lng);

  if (north - south < 0.0005 || east - west < 0.0005) {
    return null;
  }

  if (north - south > MAX_OVERPASS_BBOX_SPAN_DEG) {
    north = south + MAX_OVERPASS_BBOX_SPAN_DEG;
  }
  if (east - west > MAX_OVERPASS_BBOX_SPAN_DEG) {
    east = west + MAX_OVERPASS_BBOX_SPAN_DEG;
  }

  return [
    Number(south.toFixed(4)),
    Number(west.toFixed(4)),
    Number(north.toFixed(4)),
    Number(east.toFixed(4)),
  ];
}

function CandidateMapViewportController({
  pins,
  bbox,
  drawMode,
  onBboxDrawn,
  snapToViewTrigger,
}: {
  pins: OverpassCandidatePin[];
  bbox?: OverpassBoundingBox | null;
  drawMode?: boolean;
  onBboxDrawn?: (nextBbox: OverpassBoundingBox) => void;
  snapToViewTrigger?: number;
}) {
  const map = useMap();
  const [anchorPoint, setAnchorPoint] = useState<{
    lat: number;
    lng: number;
  } | null>(null);
  const [hoverPoint, setHoverPoint] = useState<{
    lat: number;
    lng: number;
  } | null>(null);

  useEffect(() => {
    map.invalidateSize();
  }, [map]);

  useEffect(() => {
    if (drawMode) {
      map.dragging.disable();
      map.getContainer().style.cursor = 'crosshair';
    } else {
      map.dragging.enable();
      map.getContainer().style.cursor = '';
      setAnchorPoint(null);
      setHoverPoint(null);
    }
  }, [drawMode, map]);

  useEffect(() => {
    if (pins.length === 1) {
      map.setView([pins[0].lat, pins[0].lon], 14, { animate: false });
      return;
    }
    if (pins.length > 1) {
      const bounds = L.latLngBounds(pins.map((p) => [p.lat, p.lon]));
      map.fitBounds(bounds, { padding: [20, 20], maxZoom: 15, animate: false });
      return;
    }
    if (bbox) {
      const bounds = L.latLngBounds(
        [bbox[0], bbox[1]],
        [bbox[2], bbox[3]],
      );
      map.fitBounds(bounds, { padding: [14, 14], maxZoom: 14, animate: false });
    }
  }, [
    pins,
    bbox?.[0],
    bbox?.[1],
    bbox?.[2],
    bbox?.[3],
    map,
  ]);

  useEffect(() => {
    if (!snapToViewTrigger || !onBboxDrawn) return;
    const b = map.getBounds().pad(-0.08);
    const drawn = normalizeDrawnBbox(
      { lat: b.getSouth(), lng: b.getWest() },
      { lat: b.getNorth(), lng: b.getEast() },
    );
    if (drawn) {
      onBboxDrawn(drawn);
    }
  }, [snapToViewTrigger]);

  useMapEvents({
    mousedown(e) {
      if (!drawMode || !onBboxDrawn) return;
      if (!anchorPoint) {
        setAnchorPoint({ lat: e.latlng.lat, lng: e.latlng.lng });
        setHoverPoint({ lat: e.latlng.lat, lng: e.latlng.lng });
      }
    },
    mousemove(e) {
      if (!drawMode || !anchorPoint) return;
      setHoverPoint({ lat: e.latlng.lat, lng: e.latlng.lng });
    },
    mouseup(e) {
      if (!drawMode || !anchorPoint || !onBboxDrawn) return;
      const candidate = normalizeDrawnBbox(anchorPoint, {
        lat: e.latlng.lat,
        lng: e.latlng.lng,
      });
      if (candidate) {
        onBboxDrawn(candidate);
        setAnchorPoint(null);
        setHoverPoint(null);
      }
      // If user clicked a single point without dragging, keep anchorPoint active for 2nd corner click
    },
    click(e) {
      if (!drawMode || !anchorPoint || !onBboxDrawn) return;
      const candidate = normalizeDrawnBbox(anchorPoint, {
        lat: e.latlng.lat,
        lng: e.latlng.lng,
      });
      if (candidate) {
        onBboxDrawn(candidate);
        setAnchorPoint(null);
        setHoverPoint(null);
      }
    },
  });

  const previewBbox =
    drawMode && anchorPoint && hoverPoint
      ? normalizeDrawnBbox(anchorPoint, hoverPoint)
      : null;

  if (!previewBbox) return null;

  return (
    <Rectangle
      bounds={[
        [previewBbox[0], previewBbox[1]],
        [previewBbox[2], previewBbox[3]],
      ]}
      pathOptions={{
        color: '#f59e0b',
        weight: 2,
        dashArray: '4 4',
        fillOpacity: 0.16,
      }}
    />
  );
}

export interface OsintCandidateMapProps {
  pins: OverpassCandidatePin[];
  bbox?: OverpassBoundingBox | null;
  drawMode?: boolean;
  onBboxDrawn?: (nextBbox: OverpassBoundingBox) => void;
  snapToViewTrigger?: number;
  heightClassName?: string;
  defaultTitle?: string;
  testId?: string;
}

/**
 * Shared Leaflet map component used by both `MapNode` and `OverpassNode` to render
 * search bounding boxes, candidate pins, and Google Street View popups.
 */
export function OsintCandidateMap({
  pins,
  bbox,
  drawMode = false,
  onBboxDrawn,
  snapToViewTrigger = 0,
  heightClassName = 'h-52',
  defaultTitle,
  testId,
}: OsintCandidateMapProps) {
  const initialCenter: [number, number] = pins[0]
    ? [pins[0].lat, pins[0].lon]
    : bbox
      ? [(bbox[0] + bbox[2]) / 2, (bbox[1] + bbox[3]) / 2]
      : [23.8, 90.4];

  return (
    <div
      data-testid={testId}
      className={`nodrag nowheel nopan relative ${heightClassName} w-full overflow-hidden rounded-lg border border-gray-700/80 bg-gray-950`}
    >
      <MapContainer
        center={initialCenter}
        zoom={12}
        scrollWheelZoom
        attributionControl={false}
        className="h-full w-full z-0"
      >
        <TileLayer
          url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
          attribution="&copy; OpenStreetMap contributors"
        />
        <CandidateMapViewportController
          pins={pins}
          bbox={bbox}
          drawMode={drawMode}
          onBboxDrawn={onBboxDrawn}
          snapToViewTrigger={snapToViewTrigger}
        />

        {bbox && (
          <Rectangle
            bounds={[
              [bbox[0], bbox[1]],
              [bbox[2], bbox[3]],
            ]}
            pathOptions={{
              color: '#ff4d4d',
              weight: 1.5,
              dashArray: '5 4',
              fillOpacity: 0.08,
            }}
          />
        )}

        {pins.map((pin, idx) => {
          const { headline, tagBadges } = summarizeOsmTags(pin.tags);
          const displayTitle =
            defaultTitle && Object.keys(pin.tags).length === 0
              ? defaultTitle
              : headline;
          const streetViewUrl = buildGoogleStreetViewUrl(pin.lat, pin.lon);

          return (
            <Marker
              key={`${pin.lat}-${pin.lon}-${idx}`}
              position={[pin.lat, pin.lon]}
              icon={redPinIcon}
            >
              <Popup>
                <div className="min-w-[180px] space-y-1.5 text-xs">
                  <p className="font-semibold text-neutral-900">{displayTitle}</p>
                  <p className="font-mono text-[11px] text-neutral-600">
                    {formatLatLngLabel({ lat: pin.lat, lng: pin.lon })}
                  </p>
                  {tagBadges.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {tagBadges.map((badge) => (
                        <span
                          key={badge}
                          className="rounded bg-neutral-100 px-1.5 py-0.5 font-mono text-[10px] text-neutral-700"
                        >
                          {badge}
                        </span>
                      ))}
                    </div>
                  )}
                  <a
                    href={streetViewUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    data-testid={`street-view-link-${idx}`}
                    className="mt-1 inline-flex w-full items-center justify-center gap-1 rounded-md bg-neutral-900 px-2.5 py-1.5 text-[11px] font-medium !text-white no-underline hover:bg-neutral-800"
                  >
                    <span>Open Google Street View</span>
                    <ExternalLink className="h-3 w-3 shrink-0" />
                  </a>
                </div>
              </Popup>
            </Marker>
          );
        })}
      </MapContainer>
    </div>
  );
}

export function MapNode({ id, data, selected }: NodeProps<MapNodeData>) {
  const nodes = useCanvasStore((state) => state.nodes);
  const edges = useCanvasStore((state) => state.edges);

  const resolvedSource = useMemo(
    () => resolveMapSourceForNode(id, nodes, edges),
    [id, nodes, edges],
  );

  const coordinates = resolvedSource?.coordinates ?? null;
  const multiPins = resolvedSource?.pins ?? null;
  const effectivePins: OverpassCandidatePin[] = useMemo(() => {
    if (multiPins && multiPins.length > 0) return multiPins;
    if (coordinates) {
      return [{ lat: coordinates.lat, lon: coordinates.lng, tags: {} }];
    }
    return [];
  }, [coordinates, multiPins]);

  return (
    <div
      data-testid={`map-node-${id}`}
      data-has-source={resolvedSource ? 'true' : 'false'}
      data-has-coordinates={effectivePins.length > 0 ? 'true' : 'false'}
      className={`relative w-88 rounded-xl border bg-white transition-shadow duration-150 ${
        selected
          ? 'border-neutral-900 shadow-md'
          : 'border-neutral-200/90 shadow-sm'
      }`}
    >
      {/* Left Input Handle accepting ExifNode, ChatNode, or OverpassNode */}
      <Handle
        type="target"
        position={Position.Left}
        id={HANDLE_IDS.MAP_IN}
        aria-label={`Coordinate input for ${data.title}`}
        className="!h-3.5 !w-3.5 !border-2 !border-white !bg-[#ff4d4d] !shadow-xs"
      />

      {/* Header */}
      <div className="border-b border-neutral-100 px-3.5 py-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <MapPin className="h-4 w-4 shrink-0 text-[#ff4d4d]" />
            <h3 className="truncate text-sm font-semibold text-neutral-900">
              {data.title}
            </h3>
          </div>
          {resolvedSource && (
            <span className="font-mono-tabular shrink-0 text-[11px] text-neutral-400">
              {resolvedSource.sourceType === 'exif'
                ? 'EXIF GPS'
                : resolvedSource.sourceType === 'overpass'
                  ? `${effectivePins.length} OSM Pins`
                  : 'Chat Text'}
            </span>
          )}
        </div>
        <p className="mt-1 truncate text-xs text-neutral-500">
          {resolvedSource
            ? `Source: ${resolvedSource.sourceTitle}`
            : 'No ExifNode, OverpassNode, or ChatNode connected'}
        </p>
      </div>

      {/* Body */}
      <div className="p-3.5">
        {!resolvedSource ? (
          <div
            data-testid={`map-empty-${id}`}
            className="rounded-lg border border-dashed border-neutral-200 bg-neutral-50/70 px-3 py-8 text-center text-xs text-neutral-400"
          >
            Connect an ExifNode, OverpassNode, or ChatNode to plot GPS or candidate coordinates.
          </div>
        ) : effectivePins.length === 0 ? (
          <div
            data-testid={`map-pending-${id}`}
            className="rounded-lg border border-dashed border-neutral-200 bg-neutral-50/70 px-3 py-8 text-center text-xs text-neutral-500"
          >
            {resolvedSource.statusMessage ??
              'Awaiting coordinates from connected source.'}
          </div>
        ) : (
          <div className="space-y-2.5">
            <div className="flex items-baseline justify-between gap-2 text-xs">
              <span className="text-neutral-500">
                {effectivePins.length > 1
                  ? 'Candidate Pins'
                  : 'Pinned Coordinates'}
              </span>
              <span
                data-testid={`map-coords-${id}`}
                className="font-mono-tabular font-medium text-neutral-900"
              >
                {coordinates
                  ? formatLatLngLabel(coordinates)
                  : `${effectivePins.length} matches`}
              </span>
            </div>

            <OsintCandidateMap
              pins={effectivePins}
              defaultTitle={resolvedSource.sourceTitle}
              testId={`map-viewport-${id}`}
            />
          </div>
        )}
      </div>
    </div>
  );
}
