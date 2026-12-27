import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { Edge } from 'reactflow';
import type { OsintNode } from '../types/osint';
import {
  buildExportFilename,
  buildReportExecutiveSummaryPrompt,
  compileReportDossier,
  renderDossierMarkdown,
  REPORT_EXECUTIVE_SUMMARY_PROMPT,
  REPORT_PROVENANCE_INSTRUCTION,
} from './reportDossier';
import {
  createOsintNode,
  DEPLOYABLE_NODE_TYPES,
  HANDLE_IDS,
  isValidOsintConnection,
} from './osintGraph';

describe('compileReportDossier', () => {
  it('compiles multi-vector upstream nodes (direct and multi-hop), omits raw image base64, and ignores disconnected nodes', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 1,
      existingNodes: [],
    });

    const textNode: OsintNode = {
      id: 'text-2',
      type: 'textNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'text',
        title: 'Raw Lead',
        rawText: 'target@acme.io 8.8.8.8',
        hasExtracted: true,
        extracted: {
          emails: ['target@acme.io'],
          ips: ['8.8.8.8'],
          domains: ['acme.io'],
          urls: [],
          cryptos: [],
          phones: [],
        },
      },
    };

    const domainNode: OsintNode = {
      id: 'domain-3',
      type: 'domainNode',
      position: { x: 200, y: 0 },
      data: {
        kind: 'domain',
        title: 'Acme Domain',
        domainInput: 'acme.io',
        lastCheckedDomain: 'acme.io',
        dns: {
          A: ['93.184.216.34'],
          AAAA: [],
          MX: [{ exchange: 'mail.acme.io', priority: 10 }],
          TXT: ['v=spf1 ~all'],
          NS: ['ns1.acme.io'],
        },
        subdomains: ['portal.acme.io'],
        aiAnalysis: 'Cloudflare-backed domain with standard SPF.',
      },
    };

    const geoNode: OsintNode = {
      id: 'geo-4',
      type: 'geoNode',
      position: { x: 200, y: 200 },
      data: {
        kind: 'geo',
        title: 'Target Coordinates',
        latInput: '48.8584',
        lonInput: '2.2945',
        lastResult: {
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
        },
        aiAnalysis: 'Central urban landmark zone in Paris.',
      },
    };

    const imageNode: OsintNode = {
      id: 'img-5',
      type: 'imageNode',
      position: { x: 200, y: 400 },
      data: {
        kind: 'image',
        title: 'Evidence Photo',
        imageUrl: 'data:image/png;base64,SUPER_LONG_SECRET_BASE64_BLOB',
        sourceLabel: 'Field Upload',
        dimensions: '1920 × 1080',
        aiAnalysis: 'Street signage matches Paris 7e.',
      },
    };

    const disconnectedNode: OsintNode = {
      id: 'phone-6',
      type: 'phoneNode',
      position: { x: 600, y: 600 },
      data: {
        kind: 'phone',
        title: 'Unrelated Phone',
        phoneInput: '+14155552671',
        defaultCountry: 'US',
        lastResult: null,
      },
    };

    const nodes: OsintNode[] = [
      reportNode,
      textNode,
      domainNode,
      geoNode,
      imageNode,
      disconnectedNode,
    ];

    const edges: Edge[] = [
      // Multi-hop: text-2 -> domain-3 -> report-1
      {
        id: 'e1',
        source: 'text-2',
        target: 'domain-3',
        sourceHandle: HANDLE_IDS.TEXT_OUT,
        targetHandle: HANDLE_IDS.DOMAIN_IN,
      },
      {
        id: 'e2',
        source: 'domain-3',
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.DOMAIN_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
      {
        id: 'e3',
        source: 'geo-4',
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.GEO_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
      {
        id: 'e4',
        source: 'img-5',
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.IMAGE_RIGHT_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
    ];

    const dossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'Operation Meridian',
      nodes,
      edges,
      generatedAt: '2026-12-01T20:00:00.000Z',
    });

    assert.equal(dossier.title, 'Operation Meridian');
    assert.equal(dossier.nodeCount, 4);
    assert.ok(!dossier.sources.some((s) => s.nodeId === 'phone-6'));
    assert.ok(dossier.vectors.includes('Network / Domain'));
    assert.ok(dossier.vectors.includes('Geospatial'));
    assert.ok(dossier.vectors.includes('Visual / Image'));
    assert.ok(dossier.vectors.includes('Text Extraction'));

    const textSource = dossier.sources.find((s) => s.nodeId === 'text-2');
    assert.equal(textSource?.hopDistance, 2);

    const serialized = JSON.stringify(dossier);
    assert.ok(
      !serialized.includes('SUPER_LONG_SECRET_BASE64_BLOB'),
      'raw base64 image data must never be embedded in compiled dossier JSON',
    );
  });
});

describe('buildReportExecutiveSummaryPrompt & renderDossierMarkdown', () => {
  it('embeds the exact intelligence analyst prompt and prepends Executive Summary in Markdown', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 1,
      existingNodes: [],
    });
    const ipNode: OsintNode = {
      id: 'ip-2',
      type: 'ipIntelNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'ipIntel',
        title: 'Host IP',
        ipInput: '8.8.8.8',
        lastResult: {
          ip: '8.8.8.8',
          country: 'United States',
          region: 'Virginia',
          city: 'Ashburn',
          isp: 'Google LLC',
          org: 'Google Public DNS',
          asn: 'AS15169 Google LLC',
          mobile: false,
          proxy: false,
          hosting: true,
          rdap: {
            networkName: 'GOGL',
            cidr: '8.8.8.0/24',
            registrationDate: '2014-03-14',
            abuseEmail: 'network-abuse@google.com',
          },
        },
        aiAnalysis: 'Public DNS infrastructure hosted by Google.',
      },
    };

    const dossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'Host Recon Dossier',
      nodes: [reportNode, ipNode],
      edges: [
        {
          id: 'e1',
          source: 'ip-2',
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.IP_INTEL_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
      ],
      generatedAt: '2026-12-01T20:00:00.000Z',
    });

    const prompt = buildReportExecutiveSummaryPrompt(dossier);
    assert.ok(prompt.startsWith(REPORT_EXECUTIVE_SUMMARY_PROMPT));
    assert.match(prompt, /8\.8\.8\.8/);

    const enriched = {
      ...dossier,
      executiveSummary: 'Target resolves to Google Public DNS infrastructure.',
      aiModelUsed: 'gemini-2.5-flash',
    };
    const md = renderDossierMarkdown(enriched);

    const execIdx = md.indexOf('## Executive Summary');
    const findingsIdx = md.indexOf('## Collected Intelligence');
    assert.ok(execIdx > 0 && findingsIdx > execIdx, 'Executive Summary must precede Collected Intelligence');
    assert.match(md, /Target resolves to Google Public DNS infrastructure\./);
    assert.match(md, /### Host IP \(Network \/ IP\)/);
  });

  it('reads nested IpIntelResult and WebReconResult fields into compiled dossier', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 1,
      existingNodes: [],
    });
    const ipNode: OsintNode = {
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
            org: 'Cloudflare DNS',
            asn: 'AS13335',
            mobile: false,
            proxy: false,
            hosting: true,
          },
          registration: {
            networkName: 'APNIC-LABS',
            cidr: '1.1.1.0/24',
            registrationDate: '2011-08-11',
            abuseContact: 'abuse@apnic.net',
          },
          warnings: [],
        },
        aiAnalysis: null,
      },
    };
    const webNode: OsintNode = {
      id: 'web-nested',
      type: 'webNode',
      position: { x: 0, y: 200 },
      data: {
        kind: 'web',
        title: 'Target Web',
        urlInput: 'https://example.com',
        lastResult: {
          url: 'https://example.com',
          status: 200,
          headers: {},
          technologies: [{ name: 'Nginx', category: 'Server' }],
          meta: {
            title: 'Example Portal',
            description: 'Main landing page',
          },
        },
        aiAnalysis: null,
      },
    };

    const dossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'Nested Fields Dossier',
      nodes: [reportNode, ipNode, webNode],
      edges: [
        {
          id: 'e-ip',
          source: ipNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.IP_INTEL_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        {
          id: 'e-web',
          source: webNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.WEB_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
      ],
      generatedAt: '2026-12-27T00:00:00.000Z',
    });

    const ipSection = dossier.sources.find((s) => s.vector === 'Network / IP');
    assert.ok(ipSection);
    assert.equal(ipSection.results.country, 'Australia');
    assert.equal(ipSection.results.city, 'Brisbane');
    assert.equal(ipSection.results.org, 'Cloudflare DNS');
    assert.equal(ipSection.results.isp, 'Cloudflare, Inc.');

    const webSection = dossier.sources.find((s) => s.vector === 'Web Stack');
    assert.ok(webSection);
    assert.equal(webSection.results.title, 'Example Portal');
    assert.equal(webSection.results.description, 'Main landing page');
  });

  it('builds sanitized export filenames for Markdown and JSON', () => {
    const d = new Date('2026-12-01T20:00:00.000Z');
    assert.equal(
      buildExportFilename('Operation: Meridian / #42', 'md', d),
      'operation-meridian-42-2026-12-01.md',
    );
    assert.equal(
      buildExportFilename('   ', 'json', d),
      'trace-dossier-2026-12-01.json',
    );
  });
});

describe('ReportNode graph validation (REPORT_IN)', () => {
  it('accepts connections from every other deployable node type and rejects ReportNode -> ReportNode', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 100,
      existingNodes: [],
    });
    const reportNode2 = createOsintNode({
      nodeType: 'reportNode',
      index: 101,
      existingNodes: [reportNode],
    });

    for (let i = 0; i < DEPLOYABLE_NODE_TYPES.length; i += 1) {
      const nodeType = DEPLOYABLE_NODE_TYPES[i];
      if (nodeType === 'reportNode') continue;
      const src = createOsintNode({
        nodeType,
        index: i + 1,
        existingNodes: [reportNode],
      });
      assert.equal(
        isValidOsintConnection(
          {
            source: src.id,
            sourceHandle: null,
            target: reportNode.id,
            targetHandle: HANDLE_IDS.REPORT_IN,
          },
          [src, reportNode],
        ),
        true,
        `Expected ${nodeType} -> reportNode (REPORT_IN) to be valid`,
      );
    }

    assert.equal(
      isValidOsintConnection(
        {
          source: reportNode.id,
          sourceHandle: null,
          target: reportNode2.id,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        [reportNode, reportNode2],
      ),
      false,
      'ReportNode -> ReportNode should be rejected',
    );
  });

  it('prepends CASE METADATA attribution block when CaseMetaNode is connected and omits it otherwise', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 1,
      existingNodes: [],
    });
    const caseMetaNode: OsintNode = {
      id: 'casemeta-2',
      type: 'caseMetaNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'caseMeta',
        title: 'Case Attribution',
        caseId: 'CASE-2026-042 / Operation Nightwatch',
        analystName: 'A. Mercer',
        targetDescription: 'Suspected phishing infrastructure targeting regional banks.',
        classification: 'SECRET',
      },
    };
    const domainNode: OsintNode = {
      id: 'domain-3',
      type: 'domainNode',
      position: { x: 0, y: 200 },
      data: {
        kind: 'domain',
        title: 'Target Domain',
        domainInput: 'phish-bank.example',
        lastCheckedDomain: 'phish-bank.example',
        dns: null,
        subdomains: [],
      },
    };

    assert.equal(
      isValidOsintConnection(
        {
          source: caseMetaNode.id,
          sourceHandle: HANDLE_IDS.CASE_META_OUT,
          target: reportNode.id,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        [caseMetaNode, reportNode],
      ),
      true,
    );

    const edgesWithMeta: Edge[] = [
      {
        id: 'e-meta',
        source: caseMetaNode.id,
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.CASE_META_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
      {
        id: 'e-dom',
        source: domainNode.id,
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.DOMAIN_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
    ];

    const withMetaDossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'Nightwatch Brief',
      nodes: [reportNode, caseMetaNode, domainNode],
      edges: edgesWithMeta,
      generatedAt: '2026-12-11T19:00:00.000Z',
    });

    assert.ok(withMetaDossier.caseMetadata);
    assert.equal(
      withMetaDossier.caseMetadata?.caseId,
      'CASE-2026-042 / Operation Nightwatch',
    );
    assert.equal(withMetaDossier.caseMetadata?.analystName, 'A. Mercer');
    assert.equal(withMetaDossier.caseMetadata?.classification, 'SECRET');
    assert.equal(withMetaDossier.caseMetadata?.date, '2026-12-11');
    assert.equal(withMetaDossier.nodeCount, 1);

    const mdWithMeta = renderDossierMarkdown(withMetaDossier);
    assert.ok(mdWithMeta.startsWith('## CASE METADATA\n'));
    assert.ok(mdWithMeta.includes('CASE-2026-042 / Operation Nightwatch'));
    assert.ok(mdWithMeta.includes('A. Mercer'));
    assert.ok(mdWithMeta.includes('2026-12-11'));
    assert.ok(mdWithMeta.includes('**SECRET**'));
    assert.ok(
      mdWithMeta.includes(
        'Suspected phishing infrastructure targeting regional banks.',
      ),
    );
    assert.ok(
      mdWithMeta.indexOf('## CASE METADATA') <
        mdWithMeta.indexOf('# Nightwatch Brief'),
    );

    // Fallback when no CaseMetaNode is connected
    const withoutMetaDossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'Nightwatch Brief',
      nodes: [reportNode, domainNode],
      edges: [edgesWithMeta[1]!],
      generatedAt: '2026-12-11T19:00:00.000Z',
    });

    assert.equal(withoutMetaDossier.caseMetadata, null);
    const mdWithoutMeta = renderDossierMarkdown(withoutMetaDossier);
    assert.equal(mdWithoutMeta.includes('## CASE METADATA'), false);
    assert.ok(mdWithoutMeta.startsWith('# Nightwatch Brief\n'));
  });

  it('compiles and renders clean Markdown for DocMetaNode, BikroyNode, BdjobsNode, and TelegramGlobalNode (top 5 items)', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 1,
      existingNodes: [],
    });

    const docMetaNode: OsintNode = {
      id: 'docmeta-2',
      type: 'docMetaNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'docMeta',
        title: 'Scanned NID PDF',
        urlInput: 'https://example.org/nid-scan.pdf',
        lastResult: {
          url: 'https://example.org/nid-scan.pdf',
          fileName: 'nid-scan.pdf',
          fileSizeBytes: 84200,
          pageCount: 1,
          author: 'operator_dhaka',
          creator: 'Canon ScanGear 4.2',
          producer: 'Adobe Acrobat Scan 24.0',
          creationDate: '2026-02-10T09:00:00.000Z',
          modDate: null,
          title: null,
          subject: null,
          isScanned: true,
          ocrText: 'NATIONAL ID CARD\nName: Tanvir Ahmed\nID NO: 1993269123456',
          xmpMetadata: {
            CreatorTool: 'Canon ScanGear 4.2',
            DocumentID: 'xmp.did:998877',
          },
        },
      },
    };

    const bikroyNode: OsintNode = {
      id: 'bikroy-3',
      type: 'bikroyNode',
      position: { x: 0, y: 200 },
      data: {
        kind: 'bikroy',
        title: 'Bikroy Classifieds',
        queryInput: '01712345678',
        lastCheckedQuery: '01712345678',
        hasSearched: true,
        results: Array.from({ length: 7 }, (_, i) => ({
          title: `Used iPhone Listing #${i + 1}`,
          url: `https://bikroy.com/en/ad/iphone-${i + 1}`,
          price: 'Tk 45,000',
          location: 'Dhanmondi, Dhaka',
          seller: 'GadgetZone BD',
        })),
      },
    };

    const bdjobsNode: OsintNode = {
      id: 'bdjobs-4',
      type: 'bdjobsNode',
      position: { x: 0, y: 400 },
      data: {
        kind: 'bdjobs',
        title: 'BDJobs Employment',
        queryInput: 'Fintech BD Ltd',
        lastCheckedQuery: 'Fintech BD Ltd',
        hasSearched: true,
        results: Array.from({ length: 6 }, (_, i) => ({
          jobTitle: `Security Engineer #${i + 1}`,
          company: 'Fintech BD Ltd',
          location: 'Gulshan, Dhaka',
          deadline: '30 Dec 2026',
          url: `https://jobs.bdjobs.com/jobdetails.asp?id=${100 + i}`,
        })),
      },
    };

    const telegramNode: OsintNode = {
      id: 'tg-5',
      type: 'telegramGlobalNode',
      position: { x: 0, y: 600 },
      data: {
        kind: 'telegramGlobal',
        title: 'Telegram Leak Sweep',
        queryInput: '01712345678',
        lastCheckedQuery: '01712345678',
        hasSearched: true,
        results: Array.from({ length: 8 }, (_, i) => ({
          channelName: `BD Leak Channel #${i + 1}`,
          messageText: `Row ${i + 1}: 01712345678 | NID 1993269123456`,
          date: '2026-05-01T12:00:00.000Z',
          senderId: '88776655',
        })),
      },
    };

    const allNodes: OsintNode[] = [
      reportNode,
      docMetaNode,
      bikroyNode,
      bdjobsNode,
      telegramNode,
    ];

    // Verify explicit source handles connect cleanly to REPORT_IN
    for (const [src, handle] of [
      [docMetaNode, HANDLE_IDS.DOC_META_OUT],
      [bikroyNode, HANDLE_IDS.BIKROY_OUT],
      [bdjobsNode, HANDLE_IDS.BDJOBS_OUT],
      [telegramNode, HANDLE_IDS.TELEGRAM_GLOBAL_OUT],
    ] as const) {
      assert.equal(
        isValidOsintConnection(
          {
            source: src.id,
            sourceHandle: handle,
            target: reportNode.id,
            targetHandle: HANDLE_IDS.REPORT_IN,
          },
          allNodes,
        ),
        true,
        `Expected ${src.type} (${handle}) -> REPORT_IN to be valid`,
      );
    }

    const edges: Edge[] = [
      {
        id: 'e1',
        source: docMetaNode.id,
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.DOC_META_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
      {
        id: 'e2',
        source: bikroyNode.id,
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.BIKROY_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
      {
        id: 'e3',
        source: bdjobsNode.id,
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.BDJOBS_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
      {
        id: 'e4',
        source: telegramNode.id,
        target: reportNode.id,
        sourceHandle: HANDLE_IDS.TELEGRAM_GLOBAL_OUT,
        targetHandle: HANDLE_IDS.REPORT_IN,
      },
    ];

    const dossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'South Asia Localized Brief',
      nodes: allNodes,
      edges,
      generatedAt: '2026-12-12T10:00:00.000Z',
    });

    assert.equal(dossier.nodeCount, 4);

    // Verify top-5 cap in compiled results
    const bikroySrc = dossier.sources.find((s) => s.kind === 'bikroy');
    assert.equal((bikroySrc?.results.topResults as unknown[]).length, 5);
    const bdjobsSrc = dossier.sources.find((s) => s.kind === 'bdjobs');
    assert.equal((bdjobsSrc?.results.topResults as unknown[]).length, 5);
    const tgSrc = dossier.sources.find((s) => s.kind === 'telegramGlobal');
    assert.equal((tgSrc?.results.topMessages as unknown[]).length, 5);

    const md = renderDossierMarkdown(dossier);
    // DocMeta assertions
    assert.ok(md.includes('### Scanned NID PDF'));
    assert.ok(md.includes('- **Author:** operator_dhaka'));
    assert.ok(md.includes('- **Creator:** Canon ScanGear 4.2'));
    assert.ok(md.includes('`DocumentID`: xmp.did:998877'));
    assert.ok(md.includes('ID NO: 1993269123456'));

    // Bikroy & BDJobs assertions (top 5 included, #6 omitted)
    assert.ok(md.includes('Used iPhone Listing #5'));
    assert.equal(md.includes('Used iPhone Listing #6'), false);
    assert.ok(md.includes('Seller: GadgetZone BD | Location: Dhanmondi, Dhaka'));

    assert.ok(md.includes('Security Engineer #5'));
    assert.equal(md.includes('Security Engineer #6'), false);
    assert.ok(md.includes('Company: Fintech BD Ltd | Location: Gulshan, Dhaka'));

    // TelegramGlobal assertions (top 5 included, #6 omitted)
    assert.ok(md.includes('[BD Leak Channel #5]'));
    assert.equal(md.includes('[BD Leak Channel #6]'), false);
  });

  it('stamps and renders two-axis IntelMetadata provenance (Observation + Confidence) in Markdown and LLM Executive Summary prompt', () => {
    const reportNode = createOsintNode({
      nodeType: 'reportNode',
      index: 1,
      existingNodes: [],
    });

    const domainNode: OsintNode = {
      id: 'domain-10',
      type: 'domainNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'domain',
        title: 'Domain Recon: example.com',
        domainInput: 'example.com',
        lastCheckedDomain: 'example.com',
        dns: {
          A: ['1.2.3.4'],
          AAAA: [],
          MX: [],
          TXT: [],
          NS: [],
        },
        subdomains: [],
        metadata: {
          collectionTime: '2026-12-12T10:00:00Z',
          observation: 'RETRIEVED',
          confidence: 'HIGH',
          source: 'DNS Resolver',
        },
      },
    };

    const bikroyNode: OsintNode = {
      id: 'bikroy-11',
      type: 'bikroyNode',
      position: { x: 0, y: 200 },
      data: {
        kind: 'bikroy',
        title: 'Bikroy Classifieds',
        queryInput: '01712345678',
        lastCheckedQuery: '01712345678',
        hasSearched: true,
        results: [
          {
            title: 'Laptop Listing',
            url: 'https://bikroy.com/en/ad/laptop',
            price: 'Tk 55,000',
            location: 'Dhaka',
            seller: 'SellerA',
          },
        ],
        metadata: {
          collectionTime: '2026-12-12T10:05:00Z',
          observation: 'RETRIEVED',
          confidence: 'MEDIUM',
          source: 'Bikroy Scraper',
        },
      },
    };

    const socialNode: OsintNode = {
      id: 'social-12',
      type: 'socialNode',
      position: { x: 0, y: 400 },
      data: {
        kind: 'social',
        title: 'Reddit Intel',
        usernameInput: 'target_handle',
        lastResult: null,
        metadata: {
          collectionTime: '2026-12-12T10:06:00Z',
          sourceTime: '2026-12-10T08:00:00Z',
          observation: 'RETRIEVED',
          confidence: 'LOW',
          source: 'Reddit Public Profile',
        },
      },
    };

    const dossier = compileReportDossier({
      reportNodeId: reportNode.id,
      reportTitle: 'Provenance Audit Brief',
      nodes: [reportNode, domainNode, bikroyNode, socialNode],
      edges: [
        {
          id: 'e-dom',
          source: domainNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.DOMAIN_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        {
          id: 'e-bik',
          source: bikroyNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.BIKROY_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
        {
          id: 'e-soc',
          source: socialNode.id,
          target: reportNode.id,
          sourceHandle: HANDLE_IDS.SOCIAL_OUT,
          targetHandle: HANDLE_IDS.REPORT_IN,
        },
      ],
      generatedAt: '2026-12-12T10:10:00.000Z',
    });

    const domSection = dossier.sources.find((s) => s.nodeId === 'domain-10');
    assert.deepEqual(domSection?.metadata, {
      collectionTime: '2026-12-12T10:00:00Z',
      observation: 'RETRIEVED',
      confidence: 'HIGH',
      source: 'DNS Resolver',
    });

    const bikSection = dossier.sources.find((s) => s.nodeId === 'bikroy-11');
    assert.deepEqual(bikSection?.metadata, {
      collectionTime: '2026-12-12T10:05:00Z',
      observation: 'RETRIEVED',
      confidence: 'MEDIUM',
      source: 'Bikroy Scraper',
    });

    const socSection = dossier.sources.find((s) => s.nodeId === 'social-12');
    assert.deepEqual(socSection?.metadata, {
      collectionTime: '2026-12-12T10:06:00Z',
      sourceTime: '2026-12-10T08:00:00Z',
      observation: 'RETRIEVED',
      confidence: 'LOW',
      source: 'Reddit Public Profile',
    });

    const md = renderDossierMarkdown(dossier);
    assert.ok(
      md.includes(
        '**Observation:** [RETRIEVED] | **Confidence:** [HIGH] | **Source:** DNS Resolver | **Collected:** 2026-12-12T10:00:00Z',
      ),
    );
    assert.ok(
      md.includes(
        '**Observation:** [RETRIEVED] | **Confidence:** [MEDIUM] | **Source:** Bikroy Scraper | **Collected:** 2026-12-12T10:05:00Z',
      ),
    );
    assert.ok(
      md.includes(
        '**Observation:** [RETRIEVED] | **Confidence:** [LOW] | **Source:** Reddit Public Profile | **Collected:** 2026-12-12T10:06:00Z | **Source Time:** 2026-12-10T08:00:00Z',
      ),
    );

    const prompt = buildReportExecutiveSummaryPrompt(dossier);
    assert.ok(prompt.includes(REPORT_PROVENANCE_INSTRUCTION));
    assert.ok(
      prompt.includes(
        'Treat this data as a collection of observations. Distinguish between HIGH confidence findings (technical infrastructure) and LOW/MEDIUM confidence findings (social media matches). Never state an unverified inference as a fact.',
      ),
    );
    assert.ok(prompt.includes('"observation": "RETRIEVED"'));
    assert.ok(prompt.includes('"confidence": "HIGH"'));
    assert.ok(prompt.includes('"confidence": "MEDIUM"'));
    assert.ok(prompt.includes('"confidence": "LOW"'));
  });
});
