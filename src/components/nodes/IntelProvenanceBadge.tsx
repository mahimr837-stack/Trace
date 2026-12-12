import type { IntelMetadata } from '../../types/osint';

export interface IntelProvenanceBadgeProps {
  metadata?: IntelMetadata | null;
}

function formatShortUtc(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().slice(0, 16).replace('T', ' ')}Z`;
}

export function IntelProvenanceBadge({ metadata }: IntelProvenanceBadgeProps) {
  if (!metadata) return null;

  const badgeStyle =
    metadata.confidence === 'CONFIRMED'
      ? 'border-emerald-800/80 bg-emerald-950/60 text-emerald-300'
      : metadata.confidence === 'SIGNAL'
        ? 'border-amber-800/80 bg-amber-950/60 text-amber-300'
        : 'border-gray-700 bg-gray-900 text-gray-400';

  return (
    <div
      data-testid="intel-provenance-badge"
      className="flex flex-wrap items-center justify-between gap-1.5 rounded-md border border-gray-800 bg-gray-950 px-2 py-1 text-[10px]"
    >
      <div className="flex min-w-0 items-center gap-1.5">
        <span
          className={`shrink-0 rounded border px-1 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide ${badgeStyle}`}
        >
          {metadata.confidence}
        </span>
        <span className="truncate text-gray-400" title={metadata.source}>
          {metadata.source}
        </span>
      </div>
      <span className="shrink-0 font-mono text-[9px] text-gray-500">
        {formatShortUtc(metadata.timestamp)}
      </span>
    </div>
  );
}
