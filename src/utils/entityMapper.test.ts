import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { Edge } from 'reactflow';
import type { OsintNode } from '../types/osint';
import {
  collectUpstreamNodesForMapper,
  generateMermaidGraph,
  sanitizeMermaidLabel,
} from './entityMapper';
import {
  createOsintNode,
  DEPLOYABLE_NODE_TYPES,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

describe('entityMapper Mermaid graph generation', () => {
  it('generates a graph TD linking TextNode -> Domain -> IP -> Org without duplicating merged entities', () => {
    const textNode: OsintNode = {
      id: 'text-1',
      type: 'textNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'text',
        title: 'Incident Notes',
        rawText: 'Target uses example.com and admin@example.com',
        hasExtracted: true,
        extracted: {
          emails: ['admin@example.com'],
          domains: ['example.com'],
          ips: [],
          urls: [],
          cryptos: [],
          phones: [],
        },
      },
    };

    const domainNode: OsintNode = {
      id: 'domain-2',
      type: 'domainNode',
      position: { x: 200, y: 0 },
      data: {
        kind: 'domain',
        title: 'Domain Recon',
        domainInput: 'example.com',
        lastCheckedDomain: 'example.com',
        dns: {
          A: ['8.8.8.8'],
          AAAA: [],
          MX: [],
          TXT: [],
          NS: [],
        },
        subdomains: [],
      },
    };

    const ipNode: OsintNode = {
      id: 'ip-3',
      type: 'ipIntelNode',
      position: { x: 400, y: 0 },
      data: {
        kind: 'ipIntel',
        title: 'IP Intel',
        ipInput: '8.8.8.8',
        lastResult: {
          ip: '8.8.8.8',
          country: 'United States',
          region: 'California',
          city: 'Mountain View',
          isp: 'Google LLC',
          org: 'Google LLC',
          asn: 'AS15169',
          mobile: false,
          proxy: false,
          hosting: true,
          rdap: null,
        },
      },
    };

    const faviconNode: OsintNode = {
      id: 'favicon-4',
      type: 'faviconNode',
      position: { x: 400, y: 200 },
      data: {
        kind: 'favicon',
        title: 'Favicon Hash',
        domainInput: 'example.com',
        lastResult: {
          domain: 'example.com',
          faviconUrl: 'https://example.com/favicon.ico',
          hash: 116323821,
          md5: 'd41d8cd98f00b204e9800998ecf8427e',
        },
      },
    };

    const twitterNode: OsintNode = {
      id: 'twitter-5',
      type: 'twitterNode',
      position: { x: 400, y: 400 },
      data: {
        kind: 'twitter',
        title: 'X Intel',
        usernameInput: 'target_ops',
        lastResult: null,
      },
    };

    const diagram = generateMermaidGraph([
      textNode,
      domainNode,
      ipNode,
      faviconNode,
      twitterNode,
    ]);

    assert.ok(diagram.startsWith('graph TD\n'));
    assert.ok(diagram.includes('Email: admin@example.com'));
    assert.ok(diagram.includes('Domain: example.com'));
    assert.ok(diagram.includes('IP: 8.8.8.8'));
    assert.ok(diagram.includes('Hash: 116323821'));
    assert.ok(diagram.includes('Username: @target_ops'));
    assert.ok(diagram.includes('-->|extracted|'));
    assert.ok(diagram.includes('-->|resolves to|'));
    assert.ok(diagram.includes('-->|hosted by|'));
    assert.ok(diagram.includes('-->|favicon mmh3|'));

    // Domain: example.com should only be declared once (merged across Text, Domain, Favicon)
    const domainDecls = diagram.match(/\["Domain: example\.com"\]/g) ?? [];
    assert.equal(domainDecls.length, 1);

    // IP: 8.8.8.8 should only be declared once (merged across Domain and IpIntel)
    const ipDecls = diagram.match(/\["IP: 8\.8\.8\.8"\]/g) ?? [];
    assert.equal(ipDecls.length, 1);
  });

  it('handles cyclic graphs and duplicate nodes without infinite loops', () => {
    const n1 = createOsintNode({
      nodeType: 'domainNode',
      index: 1,
      existingNodes: [],
    });
    if (n1.data.kind === 'domain') n1.data.domainInput = 'alpha.example';

    const n2 = createOsintNode({
      nodeType: 'ipIntelNode',
      index: 2,
      existingNodes: [],
    });
    if (n2.data.kind === 'ipIntel') n2.data.ipInput = '198.51.100.1';

    const mapper = createOsintNode({
      nodeType: 'mapperNode',
      index: 3,
      existingNodes: [],
    });

    // Deliberate cycle: n1 -> n2 -> n1 -> mapper, plus self-loop on n1
    const cyclicEdges: Edge[] = [
      { id: 'e1', source: n1.id, target: n2.id },
      { id: 'e2', source: n2.id, target: n1.id },
      { id: 'e3', source: n1.id, target: n1.id },
      { id: 'e4', source: n2.id, target: mapper.id },
      { id: 'e5', source: mapper.id, target: n1.id },
    ];

    const upstream = collectUpstreamNodesForMapper(
      mapper.id,
      [n1, n2, mapper],
      cyclicEdges,
    );
    assert.equal(upstream.length, 2);

    const diagram = generateMermaidGraph([n1, n2, n1], cyclicEdges);
    assert.ok(diagram.startsWith('graph TD\n'));
    assert.ok(diagram.includes('Domain: alpha.example'));
    assert.ok(diagram.includes('IP: 198.51.100.1'));
  });

  it('sanitizes special Mermaid characters and returns placeholder when empty', () => {
    assert.equal(
      sanitizeMermaidLabel('Bad "label" [with] <chars>;\nnewline'),
      "Bad 'label' 'with' 'chars'' newline",
    );
    assert.equal(
      generateMermaidGraph([]),
      'graph TD\n  Empty["No upstream entities connected"]',
    );
  });

  it('maps DocMetaNode, BikroyNode, BdjobsNode, and TelegramGlobalNode relationships cleanly', () => {
    const docMetaNode: OsintNode = {
      id: 'doc-1',
      type: 'docMetaNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'docMeta',
        title: 'Doc Metadata',
        urlInput: 'https://example.org/document.pdf',
        lastResult: {
          url: 'https://example.org/document.pdf',
          fileName: 'document.pdf',
          fileSizeBytes: 42000,
          pageCount: 1,
          author: 'tanvir_ops',
          creator: 'Canon ScanGear',
          producer: null,
          creationDate: null,
          modDate: null,
          title: null,
          subject: null,
          isScanned: true,
          ocrText: 'NID 1993269123456 - Tanvir Ahmed',
        },
      },
    };

    const telegramNode: OsintNode = {
      id: 'tg-2',
      type: 'telegramGlobalNode',
      position: { x: 200, y: 0 },
      data: {
        kind: 'telegramGlobal',
        title: 'Telegram Search',
        queryInput: '01712345678',
        lastCheckedQuery: '01712345678',
        hasSearched: true,
        results: [
          {
            channelName: 'BD Telecom Dump',
            messageText: '01712345678 leaked record',
            date: '2026-05-01T10:00:00.000Z',
            senderId: '771122',
          },
        ],
      },
    };

    const bikroyNode: OsintNode = {
      id: 'bikroy-3',
      type: 'bikroyNode',
      position: { x: 400, y: 0 },
      data: {
        kind: 'bikroy',
        title: 'Bikroy Search',
        queryInput: '01712345678',
        lastCheckedQuery: '01712345678',
        hasSearched: true,
        results: [
          {
            title: 'MacBook Pro M3',
            url: 'https://bikroy.com/en/ad/macbook-pro',
            price: 'Tk 145,000',
            location: 'Uttara, Dhaka',
            seller: 'TechHub BD',
          },
        ],
      },
    };

    const bdjobsNode: OsintNode = {
      id: 'bdjobs-4',
      type: 'bdjobsNode',
      position: { x: 600, y: 0 },
      data: {
        kind: 'bdjobs',
        title: 'BDJobs Search',
        queryInput: 'Acme Bangla Ltd',
        lastCheckedQuery: 'Acme Bangla Ltd',
        hasSearched: true,
        results: [
          {
            jobTitle: 'SOC Analyst',
            company: 'Acme Bangla Ltd',
            location: 'Banani, Dhaka',
            deadline: '15 Dec 2026',
            url: 'https://jobs.bdjobs.com/jobdetails.asp?id=999',
          },
        ],
      },
    };

    const diagram = generateMermaidGraph([
      docMetaNode,
      telegramNode,
      bikroyNode,
      bdjobsNode,
    ]);

    assert.ok(diagram.includes('DocMeta: document.pdf'));
    assert.ok(diagram.includes('-->|OCR Text|'));
    assert.ok(diagram.includes('NID 1993269123456 - Tanvir Ahmed'));
    assert.ok(diagram.includes('TelegramGlobal: 01712345678'));
    assert.ok(diagram.includes('-->|Leaked in|'));
    assert.ok(diagram.includes('Channel: BD Telecom Dump'));
    assert.ok(diagram.includes('-->|Listed on Bikroy|'));
    assert.ok(diagram.includes('Listing: MacBook Pro M3'));
    assert.ok(diagram.includes('-->|Job Posting|'));
    assert.ok(diagram.includes('Role: SOC Analyst'));

    // Also verify explicit handle connections to MAPPER_IN
    const mapper = createOsintNode({
      nodeType: 'mapperNode',
      index: 99,
      existingNodes: [],
    });
    for (const [src, handle] of [
      [docMetaNode, HANDLE_IDS.DOC_META_OUT],
      [telegramNode, HANDLE_IDS.TELEGRAM_GLOBAL_OUT],
      [bikroyNode, HANDLE_IDS.BIKROY_OUT],
      [bdjobsNode, HANDLE_IDS.BDJOBS_OUT],
    ] as const) {
      assert.equal(
        isValidOsintConnection(
          {
            source: src.id,
            sourceHandle: handle,
            target: mapper.id,
            targetHandle: HANDLE_IDS.MAPPER_IN,
          },
          [src, mapper],
        ),
        true,
        `Expected ${src.type} (${handle}) -> MAPPER_IN to be valid`,
      );
    }
  });
});

describe('MapperNode graph connections', () => {
  it('allows ALL non-mapper deployable nodes to connect to MAPPER_IN', () => {
    const mapper = createOsintNode({
      nodeType: 'mapperNode',
      index: 999,
      existingNodes: [],
    });

    for (let i = 0; i < DEPLOYABLE_NODE_TYPES.length; i += 1) {
      const nodeType = DEPLOYABLE_NODE_TYPES[i];
      if (nodeType === 'mapperNode') continue;
      const src = createOsintNode({
        nodeType,
        index: i + 1,
        existingNodes: [],
      });
      const ok = isValidOsintConnection(
        {
          source: src.id,
          sourceHandle: null,
          target: mapper.id,
          targetHandle: HANDLE_IDS.MAPPER_IN,
        },
        [src, mapper],
      );
      assert.equal(ok, true, `Expected ${nodeType} to connect to MAPPER_IN`);
    }
  });

  it('extracts nested IpIntelResult geolocation/network fields and WebReconResult technologies', () => {
    const nestedIpNode: OsintNode = {
      id: 'ip-nested',
      type: 'ipIntelNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'ipIntel',
        title: 'Nested IP',
        ipInput: '1.1.1.1',
        lastResult: {
          ip: '1.1.1.1',
          version: 4,
          geolocation: {
            country: 'Australia',
            region: 'Queensland',
            city: 'Brisbane',
            lat: -27.47,
            lon: 153.02,
            mapsUrl: null,
          },
          network: {
            isp: 'Cloudflare, Inc.',
            org: 'APNIC and Cloudflare DNS Resolver project',
            asn: 'AS13335',
            mobile: false,
            proxy: false,
            hosting: true,
          },
          registration: {
            networkName: 'APNIC-LABS',
            cidr: '1.1.1.0/24',
            registrationDate: null,
            abuseContact: null,
          },
          warnings: [],
        },
      },
    };

    const webNode: OsintNode = {
      id: 'web-nested',
      type: 'webNode',
      position: { x: 200, y: 0 },
      data: {
        kind: 'web',
        title: 'Web Recon',
        urlInput: 'https://example.com',
        lastResult: {
          url: 'https://example.com',
          status: 200,
          headers: {},
          technologies: [{ name: 'Cloudflare', category: 'CDN' }],
          meta: { title: 'Example Domain', description: 'Nested desc' },
        },
      },
    };

    const diagram = generateMermaidGraph([nestedIpNode, webNode]);
    assert.ok(diagram.includes('APNIC and Cloudflare DNS Resolver project'));
    assert.ok(diagram.includes('Brisbane, Australia'));
    assert.ok(diagram.includes('Cloudflare'));
    assert.ok(diagram.includes('-->|hosted by|'));
    assert.ok(diagram.includes('-->|located in|'));
    assert.ok(diagram.includes('-->|runs|'));
  });
});
