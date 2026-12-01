import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGeoTerrainPrompt,
  buildMapLinks,
  buildNominatimReverseUrl,
  GeoLocateError,
  NOMINATIM_USER_AGENT,
  parseNominatimResponse,
  runBackendGeoIntel,
  runReverseGeocode,
  validateCoordinates,
} from './geoLocate';

describe('validateCoordinates', () => {
  it('accepts valid decimal numbers and boundary values', () => {
    assert.deepEqual(validateCoordinates(48.8584, 2.2945), {
      valid: true,
      lat: 48.8584,
      lon: 2.2945,
    });
    assert.deepEqual(validateCoordinates(-90, -180), {
      valid: true,
      lat: -90,
      lon: -180,
    });
    assert.deepEqual(validateCoordinates(90, 180), {
      valid: true,
      lat: 90,
      lon: 180,
    });
    assert.deepEqual(validateCoordinates(' 35.6762 ', ' 139.6503 '), {
      valid: true,
      lat: 35.6762,
      lon: 139.6503,
    });
  });

  it('rejects out-of-range latitude and longitude', () => {
    const highLat = validateCoordinates(90.001, 0);
    assert.equal(highLat.valid, false);
    const lowLat = validateCoordinates(-91, 10);
    assert.equal(lowLat.valid, false);
    const highLon = validateCoordinates(0, 180.1);
    assert.equal(highLon.valid, false);
    const lowLon = validateCoordinates(0, -181);
    assert.equal(lowLon.valid, false);
  });

  it('rejects NaN, Infinity, non-numeric strings, and non-numeric types', () => {
    assert.equal(validateCoordinates(Number.NaN, 0).valid, false);
    assert.equal(validateCoordinates(0, Number.POSITIVE_INFINITY).valid, false);
    assert.equal(validateCoordinates('abc', 2.2945).valid, false);
    assert.equal(validateCoordinates('48.85N', 2.2945).valid, false);
    assert.equal(validateCoordinates('', '2.2945').valid, false);
    assert.equal(validateCoordinates(null, 0).valid, false);
    assert.equal(validateCoordinates(undefined, 0).valid, false);
    assert.equal(validateCoordinates(true, 0).valid, false);
    assert.equal(validateCoordinates({}, 0).valid, false);
  });
});

describe('parseNominatimResponse', () => {
  it('extracts display_name and all structured address fields', () => {
    const parsed = parseNominatimResponse(
      {
        display_name:
          '5 Avenue Anatole France, Paris, Île-de-France, 75007, France',
        address: {
          house_number: '5',
          road: 'Avenue Anatole France',
          city: 'Paris',
          state: 'Île-de-France',
          postcode: '75007',
          country: 'France',
        },
      },
      48.8584,
      2.2945,
    );

    assert.equal(parsed.lat, 48.8584);
    assert.equal(parsed.lon, 2.2945);
    assert.equal(
      parsed.display_name,
      '5 Avenue Anatole France, Paris, Île-de-France, 75007, France',
    );
    assert.deepEqual(parsed.address, {
      house_number: '5',
      road: 'Avenue Anatole France',
      city: 'Paris',
      state: 'Île-de-France',
      postcode: '75007',
      country: 'France',
    });
  });

  it('falls back to town, village, hamlet, or municipality when city is missing', () => {
    const withTown = parseNominatimResponse(
      {
        display_name: 'Main Street, Smallville, Kansas, USA',
        address: {
          road: 'Main Street',
          town: 'Smallville',
          state: 'Kansas',
          country: 'United States',
        },
      },
      39.0,
      -98.0,
    );
    assert.equal(withTown.address.city, 'Smallville');

    const withVillage = parseNominatimResponse(
      {
        display_name: 'Alpine Trail, Zermatt, Valais, Switzerland',
        address: {
          pedestrian: 'Alpine Trail',
          village: 'Zermatt',
          region: 'Valais',
          country: 'Switzerland',
        },
      },
      46.0207,
      7.7491,
    );
    assert.equal(withVillage.address.road, 'Alpine Trail');
    assert.equal(withVillage.address.city, 'Zermatt');
    assert.equal(withVillage.address.state, 'Valais');

    const withHamlet = parseNominatimResponse(
      {
        display_name: 'Rural Hamlet, Iceland',
        address: {
          hamlet: 'Vik',
          country: 'Iceland',
        },
      },
      63.4186,
      -19.006,
    );
    assert.equal(withHamlet.address.city, 'Vik');
  });

  it('throws 404 GeoLocateError on Nominatim Unable to geocode response', () => {
    assert.throws(
      () => parseNominatimResponse({ error: 'Unable to geocode' }, 0, 0),
      (err: unknown) =>
        err instanceof GeoLocateError &&
        err.status === 404 &&
        err.code === 'UNABLE_TO_GEOCODE',
    );
  });
});

describe('runReverseGeocode', () => {
  it('sends required User-Agent header and parses Nominatim JSON', async () => {
    let capturedUrl = '';
    let capturedHeaders: Record<string, string> = {};

    const mockFetch: typeof fetch = async (input, init) => {
      capturedUrl = String(input);
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      return new Response(
        JSON.stringify({
          display_name: 'Avenue Gustave Eiffel, Paris, Île-de-France, 75007, France',
          address: {
            road: 'Avenue Gustave Eiffel',
            city: 'Paris',
            state: 'Île-de-France',
            postcode: '75007',
            country: 'France',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const result = await runReverseGeocode({
      lat: 48.8584,
      lon: 2.2945,
      fetchImpl: mockFetch,
    });

    assert.equal(capturedUrl, buildNominatimReverseUrl(48.8584, 2.2945));
    assert.equal(capturedHeaders['User-Agent'], NOMINATIM_USER_AGENT);
    assert.equal(result.address.city, 'Paris');
    assert.equal(result.address.country, 'France');
  });

  it('throws 504 UPSTREAM_TIMEOUT when fetch aborts', async () => {
    const abortFetch: typeof fetch = async () => {
      const err = new Error('The operation was aborted.');
      err.name = 'AbortError';
      throw err;
    };

    await assert.rejects(
      () =>
        runReverseGeocode({
          lat: 48.8584,
          lon: 2.2945,
          timeoutMs: 1000,
          fetchImpl: abortFetch,
        }),
      (err: unknown) =>
        err instanceof GeoLocateError &&
        err.status === 504 &&
        err.code === 'UPSTREAM_TIMEOUT',
    );
  });

  it('throws 400 INVALID_COORDINATES without calling fetch for bad coordinates', async () => {
    let called = false;
    const mockFetch: typeof fetch = async () => {
      called = true;
      return new Response('{}', { status: 200 });
    };

    await assert.rejects(
      () =>
        runReverseGeocode({
          lat: 120,
          lon: 2.2945,
          fetchImpl: mockFetch,
        }),
      (err: unknown) =>
        err instanceof GeoLocateError &&
        err.status === 400 &&
        err.code === 'INVALID_COORDINATES',
    );
    assert.equal(called, false);
  });
});

describe('buildMapLinks & buildGeoTerrainPrompt', () => {
  it('builds Google Maps, OpenStreetMap, and Google Earth links', () => {
    const links = buildMapLinks(48.8584, 2.2945);
    assert.equal(links.googleMaps, 'https://www.google.com/maps?q=48.8584,2.2945');
    assert.equal(
      links.openStreetMap,
      'https://www.openstreetmap.org/?mlat=48.8584&mlon=2.2945#map=18/48.8584/2.2945',
    );
    assert.equal(
      links.googleEarth,
      'https://earth.google.com/web/@48.8584,2.2945,500a,1000d,35y,0h,0t,0r',
    );
  });

  it('includes the exact terrain analysis prompt and address fields', () => {
    const prompt = buildGeoTerrainPrompt({
      lat: 48.8584,
      lon: 2.2945,
      display_name: 'Avenue Gustave Eiffel, Paris, Île-de-France, 75007, France',
      address: {
        house_number: '5',
        road: 'Avenue Gustave Eiffel',
        city: 'Paris',
        state: 'Île-de-France',
        postcode: '75007',
        country: 'France',
      },
    });

    assert.ok(
      prompt.startsWith(
        "Based on this exact physical address (Road, City, State, Country), what can we infer about the target's surroundings? Is this likely a residential area, a commercial district, a rural location, or an industrial zone? Note any strategic or geographic significance.",
      ),
    );
    assert.match(prompt, /5 Avenue Gustave Eiffel/);
    assert.match(prompt, /City: Paris/);
    assert.match(prompt, /Country: France/);
  });
});

describe('runBackendGeoIntel', () => {
  it('POSTs lat/lon to /api/osint/geo-intel and returns structured result', async () => {
    let sentUrl = '';
    let sentMethod = '';
    let sentBody = '';

    const mockFetch: typeof fetch = async (input, init) => {
      sentUrl = String(input);
      sentMethod = init?.method ?? '';
      sentBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          lat: 48.8584,
          lon: 2.2945,
          display_name: 'Avenue Gustave Eiffel, Paris, France',
          address: {
            house_number: null,
            road: 'Avenue Gustave Eiffel',
            city: 'Paris',
            state: 'Île-de-France',
            postcode: '75007',
            country: 'France',
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    };

    const res = await runBackendGeoIntel({
      lat: 48.8584,
      lon: 2.2945,
      fetchImpl: mockFetch,
    });

    assert.equal(sentUrl, '/api/osint/geo-intel');
    assert.equal(sentMethod, 'POST');
    assert.deepEqual(JSON.parse(sentBody), { lat: 48.8584, lon: 2.2945 });
    assert.equal(res.address.country, 'France');
  });
});
