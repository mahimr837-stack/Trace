import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildOtxIndicatorUrl,
  buildThreatContextPrompt,
  parseOtxGeneralResponse,
  runBackendThreatIntel,
  runOtxThreatIntel,
  sanitizeThreatIndicator,
  THREAT_CONTEXT_ANALYSIS_PROMPT,
  ThreatIntelError,
} from './threatIntel';
import {
  createOsintNode,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

const SAMPLE_OTX_FLAGGED_RESPONSE = {
  indicator: '185.220.101.42',
  type: 'IPv4',
  pulse_info: {
    count: 14,
    pulses: [
      {
        name: 'Mirai Botnet Scanner Wave',
        tags: ['mirai', 'botnet', 'scanner', 'Mirai'],
        malware_families: [
          { id: 'Mirai', display_name: 'Mirai', target: null },
          'Gafgyt',
        ],
      },
      {
        name: 'Cobalt Strike C2 Infrastructure',
        tags: ['c2', 'cobalt-strike'],
        malware_families: [{ display_name: 'Cobalt Strike' }],
      },
      {
        name: 'Phishing Relay Cluster',
        tags: ['phishing'],
        malware_families: [],
      },
      {
        name: 'SSH Brute Force Sources',
        tags: ['bruteforce', 'ssh'],
        malware_families: [],
      },
      {
        name: 'Emotet Dropper Hosts',
        tags: ['emotet'],
        malware_families: ['Emotet'],
      },
      {
        name: 'Sixth Pulse Should Be Truncated',
        tags: ['extra'],
        malware_families: ['ExtraMalware'],
      },
    ],
  },
};

const SAMPLE_OTX_CLEAN_RESPONSE = {
  indicator: '8.8.8.8',
  type: 'IPv4',
  pulse_info: {
    count: 0,
    pulses: [],
  },
};

describe('sanitizeThreatIndicator & buildOtxIndicatorUrl', () => {
  it('validates IPv4 and domain indicators and constructs exact OTX API URLs', () => {
    const ipRes = sanitizeThreatIndicator(' 8.8.8.8 ', 'ip');
    assert.equal(ipRes.valid, true);
    if (ipRes.valid) {
      assert.equal(ipRes.indicator, '8.8.8.8');
      assert.equal(
        buildOtxIndicatorUrl(ipRes.indicator, 'ip'),
        'https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general',
      );
    }

    const domainRes = sanitizeThreatIndicator('https://Evil.Example.COM/login', 'domain');
    assert.equal(domainRes.valid, true);
    if (domainRes.valid) {
      assert.equal(domainRes.indicator, 'evil.example.com');
      assert.equal(
        buildOtxIndicatorUrl(domainRes.indicator, 'domain'),
        'https://otx.alienvault.com/api/v1/indicators/domain/evil.example.com/general',
      );
    }
  });

  it('rejects malformed IPs, domains, empty values, and invalid indicator types', () => {
    assert.equal(sanitizeThreatIndicator('999.1.1.1', 'ip').valid, false);
    assert.equal(sanitizeThreatIndicator('example.com', 'ip').valid, false);
    assert.equal(sanitizeThreatIndicator('not_a_domain', 'domain').valid, false);
    assert.equal(sanitizeThreatIndicator('', 'domain').valid, false);
    assert.equal(sanitizeThreatIndicator('8.8.8.8', 'hash').valid, false);
  });
});

describe('parseOtxGeneralResponse', () => {
  it('extracts pulseCount and top 5 pulses with deduplicated tags and malware_families', () => {
    const parsed = parseOtxGeneralResponse(
      SAMPLE_OTX_FLAGGED_RESPONSE,
      '185.220.101.42',
      'ip',
    );
    assert.equal(parsed.indicator, '185.220.101.42');
    assert.equal(parsed.type, 'ip');
    assert.equal(parsed.pulseCount, 14);
    assert.equal(parsed.pulses.length, 5);

    assert.deepEqual(parsed.pulses[0], {
      name: 'Mirai Botnet Scanner Wave',
      tags: ['mirai', 'botnet', 'scanner'],
      malware_families: ['Mirai', 'Gafgyt'],
    });
    assert.deepEqual(parsed.pulses[1], {
      name: 'Cobalt Strike C2 Infrastructure',
      tags: ['c2', 'cobalt-strike'],
      malware_families: ['Cobalt Strike'],
    });
    assert.equal(parsed.pulses[4].name, 'Emotet Dropper Hosts');
  });

  it('handles clean indicators and empty payloads gracefully', () => {
    const clean = parseOtxGeneralResponse(
      SAMPLE_OTX_CLEAN_RESPONSE,
      '8.8.8.8',
      'ip',
    );
    assert.equal(clean.pulseCount, 0);
    assert.deepEqual(clean.pulses, []);

    const malformed = parseOtxGeneralResponse({}, 'example.com', 'domain');
    assert.equal(malformed.pulseCount, 0);
    assert.deepEqual(malformed.pulses, []);
  });
});

describe('runOtxThreatIntel, buildThreatContextPrompt & runBackendThreatIntel', () => {
  it('queries AlienVault OTX API and returns structured threat intel', async () => {
    let capturedUrl = '';
    const mockFetch: typeof fetch = async (input) => {
      capturedUrl = String(input);
      return new Response(JSON.stringify(SAMPLE_OTX_FLAGGED_RESPONSE), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runOtxThreatIntel({
      indicator: '185.220.101.42',
      type: 'ip',
      fetchImpl: mockFetch,
    });

    assert.equal(
      capturedUrl,
      'https://otx.alienvault.com/api/v1/indicators/IPv4/185.220.101.42/general',
    );
    assert.equal(res.pulseCount, 14);
    assert.equal(res.pulses.length, 5);
  });

  it('handles HTTP 404 gracefully as 0 pulses and throws 504 on timeout', async () => {
    const notFoundFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ detail: 'Not found' }), { status: 404 });

    const cleanRes = await runOtxThreatIntel({
      indicator: 'unseen.example.org',
      type: 'domain',
      fetchImpl: notFoundFetch,
    });
    assert.equal(cleanRes.pulseCount, 0);
    assert.deepEqual(cleanRes.pulses, []);

    const abortFetch: typeof fetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };

    await assert.rejects(
      () =>
        runOtxThreatIntel({
          indicator: '8.8.8.8',
          type: 'ip',
          timeoutMs: 50,
          fetchImpl: abortFetch,
        }),
      (err: unknown) => {
        assert.ok(err instanceof ThreatIntelError);
        assert.equal(err.status, 504);
        assert.equal(err.code, 'UPSTREAM_TIMEOUT');
        return true;
      },
    );
  });

  it('embeds exact requested LLM threat prompt and POSTs to /api/osint/threat-intel', async () => {
    const parsed = parseOtxGeneralResponse(
      SAMPLE_OTX_FLAGGED_RESPONSE,
      '185.220.101.42',
      'ip',
    );
    const prompt = buildThreatContextPrompt(parsed);
    assert.ok(prompt.includes(THREAT_CONTEXT_ANALYSIS_PROMPT));
    assert.ok(prompt.includes('Total Threat Reports (Pulses): 14'));
    assert.ok(prompt.includes('Mirai Botnet Scanner Wave'));
    assert.ok(prompt.includes('Cobalt Strike'));

    let capturedPath = '';
    let capturedBody = '';
    const mockFetch: typeof fetch = async (input, init) => {
      capturedPath = String(input);
      capturedBody = String(init?.body ?? '');
      return new Response(JSON.stringify(parsed), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await runBackendThreatIntel({
      indicator: '185.220.101.42',
      type: 'ip',
      fetchImpl: mockFetch,
    });
    assert.equal(capturedPath, '/api/osint/threat-intel');
    assert.deepEqual(JSON.parse(capturedBody), {
      indicator: '185.220.101.42',
      type: 'ip',
    });
    assert.equal(res.pulseCount, 14);
  });
});

describe('ThreatIntelNode graph wiring', () => {
  it('allows IpIntelNode, DomainNode, and TextNode to connect directly to ThreatIntelNode', () => {
    const ipNode = createOsintNode({
      nodeType: 'ipIntelNode',
      index: 1,
      existingNodes: [],
    });
    const domainNode = createOsintNode({
      nodeType: 'domainNode',
      index: 2,
      existingNodes: [ipNode],
    });
    const textNode = createOsintNode({
      nodeType: 'textNode',
      index: 3,
      existingNodes: [ipNode, domainNode],
    });
    const threatNode = createOsintNode({
      nodeType: 'threatIntelNode',
      index: 4,
      existingNodes: [ipNode, domainNode, textNode],
    });
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 5,
      existingNodes: [ipNode, domainNode, textNode, threatNode],
    });

    const nodes = [ipNode, domainNode, textNode, threatNode, reportNode];

    assert.equal(
      isValidOsintConnection(
        {
          source: ipNode.id,
          target: threatNode.id,
          sourceHandle: HANDLE_IDS.IP_INTEL_OUT,
          targetHandle: HANDLE_IDS.THREAT_INTEL_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: domainNode.id,
          target: threatNode.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          targetHandle: HANDLE_IDS.THREAT_INTEL_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: textNode.id,
          target: threatNode.id,
          sourceHandle: HANDLE_IDS.TEXT_OUT,
          targetHandle: HANDLE_IDS.THREAT_INTEL_IN,
        },
        nodes,
      ),
      true,
    );
    assert.equal(
      isValidOsintConnection(
        {
          source: threatNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.THREAT_INTEL_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        nodes,
      ),
      true,
    );
  });
});
