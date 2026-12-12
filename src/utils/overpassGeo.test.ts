import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGoogleStreetViewUrl,
  buildOverpassQlQuery,
  executeOverpassSearch,
  OverpassGeoError,
  parseBoundingBoxInput,
  parseOverpassApiResponse,
  parseOverpassFeaturesInput,
  runBackendOverpassSearch,
} from './overpassGeo';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
  resolveMapSourceForNode,
} from './osintGraph';

describe('overpassGeo bounding box, feature parsing, & Overpass QL builder', () => {
  it('validates Dhaka bounding box [23.70, 90.30, 23.90, 90.50] and rejects inverted or oversized boxes', () => {
    const okArray = parseBoundingBoxInput([23.7, 90.3, 23.9, 90.5]);
    assert.equal(okArray.valid, true);
    if (okArray.valid) {
      assert.deepEqual(okArray.bbox, [23.7, 90.3, 23.9, 90.5]);
    }

    const okString = parseBoundingBoxInput('[23.70, 90.30, 23.90, 90.50]');
    assert.equal(okString.valid, true);

    // Inverted south > north
    assert.equal(parseBoundingBoxInput([23.9, 90.3, 23.7, 90.5]).valid, false);
    // Oversized > 2.5 deg
    assert.equal(parseBoundingBoxInput([20.0, 88.0, 26.0, 93.0]).valid, false);
  });

  it('parses GeoIntel strict JSON and builds spatial-intersection Overpass QL (waterway AND bridge AND high-rise)', () => {
    const parsed = parseOverpassFeaturesInput(
      '{ "features": ["arched bridge", "river", "high-rise"], "country_hint": "Bangladesh" }',
    );
    assert.deepEqual(parsed.features, ['arched bridge', 'river', 'high-rise']);
    assert.equal(parsed.countryHint, 'Bangladesh');

    const ql = buildOverpassQlQuery({
      features: parsed.features,
      bbox: [23.7, 90.3, 23.9, 90.5],
      radiusMeters: 250,
    });

    assert.ok(ql.includes('[bbox:23.7,90.3,23.9,90.5];'));
    // Waterway anchor is placed first (.f0), followed by bridge (around.f0:250)->.f1 and highrise (around.f1:250)->.f2
    assert.ok(ql.includes('nwr["waterway"];'));
    assert.ok(ql.includes('nwr["bridge"](around.f0:250);'));
    assert.ok(ql.includes('nwr["building"="apartments"](around.f1:250);'));
    assert.ok(ql.includes('.f2 out center tags 40;'));
  });

  it('parses Overpass node/way/relation elements, builds Street View URL, and handles timeouts/429', async () => {
    assert.equal(
      buildGoogleStreetViewUrl(23.7776, 90.4152),
      'https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=23.7776,90.4152',
    );

    const mockOverpassPayload = {
      elements: [
        {
          type: 'way',
          id: 101,
          center: { lat: 23.777612, lon: 90.415234 },
          tags: { name: 'Hatirjheel Arched Bridge', bridge: 'yes', layer: '1' },
        },
        {
          type: 'node',
          id: 102,
          lat: 23.7805,
          lon: 90.4198,
          tags: { name: 'Gulshan Lake Bridge', man_made: 'bridge' },
        },
      ],
    };

    const pins = parseOverpassApiResponse(mockOverpassPayload);
    assert.equal(pins.length, 2);
    assert.equal(pins[0].lat, 23.777612);
    assert.equal(pins[0].lon, 90.415234);
    assert.equal(pins[0].tags.name, 'Hatirjheel Arched Bridge');

    let capturedBody = '';
    const livePins = await executeOverpassSearch({
      features: ['arched bridge', 'river'],
      bbox: [23.7, 90.3, 23.9, 90.5],
      fetchImpl: (async (_url, init) => {
        capturedBody = String(init?.body ?? '');
        return new Response(JSON.stringify(mockOverpassPayload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch,
    });
    assert.ok(capturedBody.startsWith('data='));
    assert.equal(livePins.length, 2);

    // Rate-limit 429 handling
    await assert.rejects(
      () =>
        executeOverpassSearch({
          features: ['bridge'],
          bbox: [23.7, 90.3, 23.9, 90.5],
          fetchImpl: (async () =>
            new Response('Too Many Requests', { status: 429 })) as typeof fetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof OverpassGeoError);
        assert.equal(err.status, 429);
        return true;
      },
    );

    // Frontend POST /api/geo/overpass client
    let capturedPath = '';
    const clientRes = await runBackendOverpassSearch({
      features: ['arched bridge', 'river'],
      bbox: [23.7, 90.3, 23.9, 90.5],
      countryHint: 'Bangladesh',
      fetchImpl: (async (url) => {
        capturedPath = String(url);
        return new Response(JSON.stringify(pins), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof fetch,
    });
    assert.equal(capturedPath, '/api/geo/overpass');
    assert.equal(clientRes.length, 2);
  });
});

describe('Probabilistic Geolocation pipeline graph connections (GeoIntelNode -> OverpassNode -> MapNode)', () => {
  it('wires ImageNode -> GeoIntelNode -> OverpassNode -> MapNode and resolves multi-pin candidates', () => {
    const imageNode = createOsintNode({
      nodeType: 'imageNode',
      index: 1,
      existingNodes: [],
    });
    const geoIntelNode = createOsintNode({
      nodeType: 'geoIntelNode',
      index: 2,
      existingNodes: [],
    });
    const overpassNode = createOsintNode({
      nodeType: 'overpassNode',
      index: 3,
      existingNodes: [],
    });
    const mapNode = createOsintNode({
      nodeType: 'mapNode',
      index: 4,
      existingNodes: [],
    });

    if (overpassNode.data.kind === 'overpass') {
      overpassNode.data.hasSearched = true;
      overpassNode.data.results = [
        {
          lat: 23.7776,
          lon: 90.4152,
          tags: { name: 'Hatirjheel Bridge', bridge: 'yes' },
        },
      ];
    }

    const nodes = [imageNode, geoIntelNode, overpassNode, mapNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: imageNode.id,
          sourceHandle: HANDLE_IDS.IMAGE_RIGHT_OUT,
          target: geoIntelNode.id,
          targetHandle: HANDLE_IDS.GEOINTEL_IN,
        },
        nodes,
      ),
      true,
    );

    assert.equal(
      isValidOsintConnection(
        {
          source: geoIntelNode.id,
          sourceHandle: HANDLE_IDS.GEOINTEL_OUT,
          target: overpassNode.id,
          targetHandle: HANDLE_IDS.OVERPASS_IN,
        },
        nodes,
      ),
      true,
    );

    assert.equal(
      isValidOsintConnection(
        {
          source: overpassNode.id,
          sourceHandle: HANDLE_IDS.OVERPASS_OUT,
          target: mapNode.id,
          targetHandle: HANDLE_IDS.MAP_IN,
        },
        nodes,
      ),
      true,
    );

    const resolvedMap = resolveMapSourceForNode(mapNode.id, nodes, [
      {
        id: 'e-op-map',
        source: overpassNode.id,
        target: mapNode.id,
        sourceHandle: HANDLE_IDS.OVERPASS_OUT,
        targetHandle: HANDLE_IDS.MAP_IN,
      },
    ]);
    assert.ok(resolvedMap);
    assert.equal(resolvedMap?.sourceType, 'overpass');
    assert.equal(resolvedMap?.pins?.length, 1);
    assert.equal(resolvedMap?.pins?.[0].lat, 23.7776);
  });
});
