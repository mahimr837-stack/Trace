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
});
