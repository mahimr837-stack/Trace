import { useMemo, useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Fingerprint,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { IdentityNodeData } from '../../types/osint';
import {
  computeIdentityScanSummary,
  getIdentityResultSiteName,
  normalizeIdentityStatus,
  type IdentityQueryType,
  type IdentitySearchResultItem,
} from '../../utils/identitySearch';
import {
  computeIdentityCorrelation,
  type IdentityLinkageLabel,
} from '../../utils/identityCorrelation';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';
import { IntelProvenanceBadge } from './IntelProvenanceBadge';

type ResultGroupKey = 'found' | 'blocked' | 'notFound' | 'unknown';

export function IdentityNode({
  id,
  data,
  selected,
}: NodeProps<IdentityNodeData>) {
  const updateIdentityNodeData = useCanvasStore(
    (state) => state.updateIdentityNodeData,
  );
  const runIdentitySearchForNode = useCanvasStore(
    (state) => state.runIdentitySearchForNode,
  );
  const analyzeIdentityFootprintForNode = useCanvasStore(
    (state) => state.analyzeIdentityFootprintForNode,
  );
  const isEnumerating = useCanvasStore((state) =>
    Boolean(state.enumeratingIdentityIds[id]),
  );
  const isAnalyzing = useCanvasStore((state) =>
    Boolean(state.analyzingIdentityFootprintIds[id]),
  );

  const [enumError, setEnumError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [avatarGroupsExpanded, setAvatarGroupsExpanded] = useState(false);
  const [expandedGroups, setExpandedGroups] = useState<
    Record<ResultGroupKey, boolean>
  >({
    found: true,
    blocked: true,
    notFound: false,
    unknown: false,
  });

  const groupedResults = useMemo(() => {
    const groups: Record<ResultGroupKey, IdentitySearchResultItem[]> = {
      found: [],
      blocked: [],
      notFound: [],
      unknown: [],
    };
    for (const item of data.results) {
      const normalized = normalizeIdentityStatus(item.status);
      if (normalized === 'FOUND') groups.found.push(item);
      else if (normalized === 'BLOCKED') groups.blocked.push(item);
      else if (normalized === 'NOT_FOUND') groups.notFound.push(item);
      else groups.unknown.push(item);
    }
    return groups;
  }, [data.results]);

  const summary = useMemo(
    () => data.summary ?? computeIdentityScanSummary(data.results),
    [data.results, data.summary],
  );

  const correlation = useMemo(
    () =>
      data.correlation ??
      computeIdentityCorrelation({
        results: data.results,
        extractedProfileCount: 0,
      }),
    [data.correlation, data.results],
  );

  const clusterEntries = useMemo(() => {
    const entries = Object.entries(correlation.clusters ?? {}).filter(
      (pair): pair is [string, number] =>
        typeof pair[1] === 'number' && pair[1] > 0,
    );
    return entries.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [correlation.clusters]);

  const maxClusterCount = useMemo(
    () =>
      clusterEntries.reduce((max, [, count]) => (count > max ? count : max), 1),
    [clusterEntries],
  );

  const linkageBadgeClass = (label: IdentityLinkageLabel): string => {
    if (label === 'STRONG') {
      return 'border-emerald-800/80 bg-emerald-950/60 text-emerald-300';
    }
    if (label === 'MODERATE') {
      return 'border-amber-800/80 bg-amber-950/60 text-amber-300';
    }
    return 'border-gray-700 bg-gray-900 text-gray-400';
  };

  const actionableCount = groupedResults.found.length + groupedResults.blocked.length;

  const formattedDuration = useMemo(() => {
    if (typeof data.durationMs !== 'number' || Number.isNaN(data.durationMs)) {
      return null;
    }
    return `${(data.durationMs / 1000).toFixed(1)}s`;
  }, [data.durationMs]);

  const toggleGroup = (groupKey: ResultGroupKey) => {
    setExpandedGroups((prev) => ({
      ...prev,
      [groupKey]: !prev[groupKey],
    }));
  };

  const handleTypeChange = (nextType: IdentityQueryType) => {
    setEnumError(null);
    updateIdentityNodeData(id, { queryType: nextType });
  };

  const handleRunEnumeration = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isEnumerating) return;
    setEnumError(null);
    setAiError(null);
    const res = await runIdentitySearchForNode(id);
    if (!res.ok && res.error) {
      setEnumError(res.error);
    }
  };

  const handleAnalyzeFootprint = async () => {
    if (isAnalyzing || actionableCount === 0) return;
    setAiError(null);
    const res = await analyzeIdentityFootprintForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`identity-node-${id}`}
      className={`w-88 rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.IDENTITY_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.IDENTITY_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Fingerprint
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateIdentityNodeData(id, { title: e.target.value })
          }
          aria-label="Identity node title"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
          placeholder="Identity Resolution"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          SHERLOCK
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        {/* Query Form */}
        <form onSubmit={handleRunEnumeration} className="space-y-2">
          <div className="flex items-center gap-1.5">
            <select
              aria-label="Identity query type"
              data-testid={`identity-type-select-${id}`}
              value={data.queryType}
              onChange={(e) =>
                handleTypeChange(e.target.value as IdentityQueryType)
              }
              className="nodrag rounded-md border border-gray-700 bg-gray-950 px-2 py-1.5 text-[11px] font-medium text-gray-200 focus:border-gray-500 focus:outline-none"
            >
              <option value="username">Username</option>
              <option value="email">Email</option>
            </select>

            <input
              type="text"
              data-testid={`identity-query-input-${id}`}
              value={data.query}
              onChange={(e) => {
                setEnumError(null);
                updateIdentityNodeData(id, { query: e.target.value });
              }}
              placeholder={
                data.queryType === 'email'
                  ? 'target@example.com'
                  : 'username or @handle'
              }
              aria-label="Target username or email"
              className="nodrag min-w-0 flex-1 rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isEnumerating || !data.query.trim()}
            data-testid={`identity-run-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isEnumerating ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Scanning 400+ sites (Sherlock)...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Run Enumeration</span>
              </>
            )}
          </button>
        </form>

        <IntelProvenanceBadge metadata={data.metadata} />

        {enumError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {enumError}
          </div>
        )}

        {/* Sherlock Scan Summary & 4 Collapsible Result Groups */}
        {data.results.length > 0 && (
          <div className="space-y-2" data-testid={`identity-results-list-${id}`}>
            {/* Top Summary Bar */}
            <div
              data-testid={`identity-summary-bar-${id}`}
              className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px] font-medium tabular-nums text-gray-300"
            >
              Found {summary.found} | Blocked {summary.blocked} | Checked{' '}
              {summary.total} sites
              {formattedDuration ? ` | ${formattedDuration}` : ''}
            </div>

            {/* Deterministic Cross-Site Identity Correlation Block */}
            <div
              data-testid={`identity-correlation-block-${id}`}
              className="space-y-2 rounded-md border border-gray-800 bg-gray-950 p-2.5 text-[11px]"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Correlation
                  </span>
                  <span className="font-mono text-[10px] tabular-nums text-gray-500">
                    score {correlation.linkageScore}
                  </span>
                </div>
                <span
                  data-testid={`identity-linkage-badge-${id}`}
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${linkageBadgeClass(
                    correlation.linkageLabel,
                  )}`}
                >
                  {correlation.linkageLabel}
                </span>
              </div>

              {/* Cluster Distribution (Small flat gray bars + counts) */}
              {clusterEntries.length > 0 && (
                <div
                  data-testid={`identity-clusters-${id}`}
                  className="space-y-1 border-t border-gray-800/80 pt-1.5"
                >
                  {clusterEntries.map(([category, count]) => {
                    const widthPct = Math.max(
                      6,
                      Math.round((count / maxClusterCount) * 100),
                    );
                    return (
                      <div
                        key={category}
                        className="flex items-center gap-2 text-[10px]"
                      >
                        <span className="w-20 shrink-0 truncate capitalize text-gray-400">
                          {category}
                        </span>
                        <div className="h-1.5 flex-1 overflow-hidden rounded-xs bg-gray-900">
                          <div
                            className="h-full bg-gray-500"
                            style={{ width: `${widthPct}%` }}
                          />
                        </div>
                        <span className="w-6 shrink-0 text-right font-mono tabular-nums text-gray-300">
                          {count}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Avatar Groups Count + Expandable Site List */}
              <div className="border-t border-gray-800/80 pt-1.5">
                {correlation.avatarGroups.length > 0 ? (
                  <div className="space-y-1">
                    <button
                      type="button"
                      onClick={() => setAvatarGroupsExpanded((prev) => !prev)}
                      aria-expanded={avatarGroupsExpanded}
                      data-testid={`identity-avatar-groups-toggle-${id}`}
                      className="nodrag flex w-full items-center justify-between text-left text-[10px] text-gray-300 transition-colors hover:text-gray-100"
                    >
                      <span className="flex items-center gap-1">
                        {avatarGroupsExpanded ? (
                          <ChevronDown className="h-3 w-3 shrink-0 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 shrink-0 text-gray-400" />
                        )}
                        <span>
                          Avatar matches: {correlation.avatarGroups.length}{' '}
                          {correlation.avatarGroups.length === 1
                            ? 'group'
                            : 'groups'}
                        </span>
                      </span>
                      <span className="font-mono text-[10px] text-gray-500">
                        2× linkage
                      </span>
                    </button>

                    {avatarGroupsExpanded && (
                      <ul
                        data-testid={`identity-avatar-groups-list-${id}`}
                        className="space-y-1 pl-4 text-[10px] text-gray-400"
                      >
                        {correlation.avatarGroups.map((group, idx) => (
                          <li
                            key={`${group.hash}-${idx}`}
                            className="rounded border border-gray-800/80 bg-gray-900/60 px-2 py-1"
                          >
                            <span className="font-mono text-gray-500">
                              #{group.hash.slice(0, 12)}
                            </span>
                            <span className="text-gray-300">
                              {' '}
                              — {group.sites.join(', ')}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ) : (
                  <div className="text-[10px] text-gray-500">
                    Avatar matches: 0 groups
                  </div>
                )}
              </div>

              {/* Extractable Metadata Coverage */}
              <p
                data-testid={`identity-metadata-coverage-${id}`}
                className="border-t border-gray-800/80 pt-1.5 text-[10px] text-gray-400"
              >
                {correlation.extractedProfileCount ?? 0} of{' '}
                {groupedResults.found.length} found sites have extractable
                profile metadata.
              </p>
            </div>

            {/* 1. FOUND Group (Green indicator) */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => toggleGroup('found')}
                aria-expanded={expandedGroups.found}
                data-testid={`identity-group-found-${id}`}
                className="nodrag flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-gray-900"
              >
                <span className="flex items-center gap-2 font-medium text-emerald-400">
                  {expandedGroups.found ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" />
                  <span>Found</span>
                </span>
                <span className="rounded bg-emerald-950/60 px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-emerald-300">
                  {groupedResults.found.length}
                </span>
              </button>

              {expandedGroups.found && (
                <ul className="nodrag nowheel max-h-44 divide-y divide-gray-800/80 overflow-y-auto border-t border-gray-800">
                  {groupedResults.found.length === 0 ? (
                    <li className="px-2.5 py-2 text-[11px] text-gray-500">
                      No matching profiles found.
                    </li>
                  ) : (
                    groupedResults.found.map((item) => {
                      const siteName = getIdentityResultSiteName(item);
                      return (
                        <li
                          key={`found-${siteName}-${item.url}`}
                          className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500"
                              aria-label="Found"
                            />
                            <span className="truncate font-medium text-gray-100">
                              {siteName}
                            </span>
                          </div>
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex shrink-0 items-center gap-1 text-[11px] text-emerald-400 underline-offset-2 transition-colors hover:text-emerald-300 hover:underline"
                          >
                            <span>Profile</span>
                            <ExternalLink
                              className="h-3 w-3"
                              aria-hidden="true"
                            />
                          </a>
                        </li>
                      );
                    })
                  )}
                </ul>
              )}
            </div>

            {/* 2. BLOCKED / INCONCLUSIVE Group (Amber indicator + WAF hint & disclaimer) */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => toggleGroup('blocked')}
                aria-expanded={expandedGroups.blocked}
                data-testid={`identity-group-blocked-${id}`}
                className="nodrag flex w-full flex-col gap-0.5 px-2.5 py-1.5 text-left transition-colors hover:bg-gray-900"
              >
                <div className="flex w-full items-center justify-between gap-2 text-xs">
                  <span className="flex items-center gap-2 font-medium text-amber-400">
                    {expandedGroups.blocked ? (
                      <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                    )}
                    <span className="h-2 w-2 shrink-0 rounded-full bg-amber-500" />
                    <span>Blocked / Inconclusive</span>
                  </span>
                  <span className="rounded bg-amber-950/60 px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-amber-300">
                    {groupedResults.blocked.length}
                  </span>
                </div>
                <span className="pl-5 text-[10px] text-amber-300/75">
                  WAF or rate-limited — result is unknown, not negative
                </span>
              </button>

              {expandedGroups.blocked && (
                <div className="border-t border-gray-800">
                  <p className="border-b border-gray-800/80 bg-amber-950/20 px-2.5 py-1.5 text-[10px] leading-snug text-amber-200/80">
                    These sites returned 403/429 or a CAPTCHA. The user may or
                    may not exist there — do not treat as negative.
                  </p>
                  <ul className="nodrag nowheel max-h-40 divide-y divide-gray-800/80 overflow-y-auto">
                    {groupedResults.blocked.length === 0 ? (
                      <li className="px-2.5 py-2 text-[11px] text-gray-500">
                        No WAF or rate-limited responses.
                      </li>
                    ) : (
                      groupedResults.blocked.map((item) => {
                        const siteName = getIdentityResultSiteName(item);
                        return (
                          <li
                            key={`blocked-${siteName}-${item.url}`}
                            className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs"
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              <span
                                className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500"
                                aria-label="Blocked"
                              />
                              <span className="truncate text-gray-200">
                                {siteName}
                              </span>
                            </div>
                            <a
                              href={item.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex shrink-0 items-center gap-1 text-[11px] text-amber-400/90 underline-offset-2 transition-colors hover:text-amber-300 hover:underline"
                            >
                              <span>Verify</span>
                              <ExternalLink
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                            </a>
                          </li>
                        );
                      })
                    )}
                  </ul>
                </div>
              )}
            </div>

            {/* 3. NOT FOUND Group (Muted gray, default collapsed) */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => toggleGroup('notFound')}
                aria-expanded={expandedGroups.notFound}
                data-testid={`identity-group-not-found-${id}`}
                className="nodrag flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-gray-900"
              >
                <span className="flex items-center gap-2 font-medium text-gray-400">
                  {expandedGroups.notFound ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span className="h-2 w-2 shrink-0 rounded-full bg-gray-600" />
                  <span>Not Found</span>
                </span>
                <span className="rounded bg-gray-900 px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-gray-500">
                  {groupedResults.notFound.length}
                </span>
              </button>

              {expandedGroups.notFound && (
                <ul className="nodrag nowheel max-h-40 divide-y divide-gray-800/80 overflow-y-auto border-t border-gray-800">
                  {groupedResults.notFound.length === 0 ? (
                    <li className="px-2.5 py-2 text-[11px] text-gray-500">
                      None.
                    </li>
                  ) : (
                    groupedResults.notFound.map((item) => {
                      const siteName = getIdentityResultSiteName(item);
                      return (
                        <li
                          key={`notfound-${siteName}-${item.url}`}
                          className="flex items-center justify-between gap-2 px-2.5 py-1 text-xs"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full bg-gray-600"
                              aria-label="Not found"
                            />
                            <span className="truncate text-gray-500">
                              {siteName}
                            </span>
                          </div>
                          <span className="shrink-0 text-[10px] text-gray-600">
                            {item.reason === 'regex_rejected'
                              ? 'Invalid format'
                              : 'Not found'}
                          </span>
                        </li>
                      );
                    })
                  )}
                </ul>
              )}
            </div>

            {/* 4. UNKNOWN Group (Muted gray, default collapsed) */}
            <div className="overflow-hidden rounded-md border border-gray-800 bg-gray-950">
              <button
                type="button"
                onClick={() => toggleGroup('unknown')}
                aria-expanded={expandedGroups.unknown}
                data-testid={`identity-group-unknown-${id}`}
                className="nodrag flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-gray-900"
              >
                <span className="flex items-center gap-2 font-medium text-gray-400">
                  {expandedGroups.unknown ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span className="h-2 w-2 shrink-0 rounded-full bg-gray-600" />
                  <span>Unknown</span>
                </span>
                <span className="rounded bg-gray-900 px-1.5 py-0.5 text-[10px] font-medium tabular-nums text-gray-500">
                  {groupedResults.unknown.length}
                </span>
              </button>

              {expandedGroups.unknown && (
                <ul className="nodrag nowheel max-h-40 divide-y divide-gray-800/80 overflow-y-auto border-t border-gray-800">
                  {groupedResults.unknown.length === 0 ? (
                    <li className="px-2.5 py-2 text-[11px] text-gray-500">
                      None.
                    </li>
                  ) : (
                    groupedResults.unknown.map((item) => {
                      const siteName = getIdentityResultSiteName(item);
                      return (
                        <li
                          key={`unknown-${siteName}-${item.url}`}
                          className="flex items-center justify-between gap-2 px-2.5 py-1 text-xs"
                        >
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className="h-1.5 w-1.5 shrink-0 rounded-full bg-gray-600"
                              aria-label="Unknown"
                            />
                            <span className="truncate text-gray-500">
                              {siteName}
                            </span>
                          </div>
                          <span className="shrink-0 text-[10px] text-gray-600">
                            {item.reason === 'timeout' ? 'Timeout' : 'Unknown'}
                          </span>
                        </li>
                      );
                    })
                  )}
                </ul>
              )}
            </div>
          </div>
        )}

        {/* LLM Synthesis: Footprint Analysis */}
        {data.results.length > 0 && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzeFootprint}
              disabled={isAnalyzing || actionableCount === 0}
              data-testid={`identity-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing footprint...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Footprint</span>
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
                data-testid={`identity-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Footprint Analysis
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
