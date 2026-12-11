import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Check,
  Copy,
  ExternalLink,
  Hash,
  Image as ImageIcon,
  Loader2,
} from 'lucide-react';
import type { FaviconNodeData } from '../../types/osint';
import {
  buildCensysFaviconUrl,
  buildShodanFaviconUrl,
} from '../../utils/faviconHash';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function FaviconNode({
  id,
  data,
  selected,
}: NodeProps<FaviconNodeData>) {
  const updateFaviconNodeData = useCanvasStore((s) => s.updateFaviconNodeData);
  const runFaviconHashForNode = useCanvasStore((s) => s.runFaviconHashForNode);
  const isHashing = useCanvasStore((s) => Boolean(s.hashingFaviconIds[id]));

  const [hashError, setHashError] = useState<string | null>(null);
  const [copiedField, setCopiedField] = useState<'mmh3' | 'md5' | null>(null);

  const result = data.lastResult;

  const handleCalculate = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isHashing) return;
    setHashError(null);
    const res = await runFaviconHashForNode(id);
    if (!res.ok && res.error) {
      setHashError(res.error);
    }
  };

  const handleCopy = (field: 'mmh3' | 'md5', value: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value).catch(() => {});
    }
    setCopiedField(field);
    setTimeout(() => {
      setCopiedField((curr) => (curr === field ? null : curr));
    }, 1200);
  };

  return (
    <div
      data-testid={`favicon-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.FAVICON_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.FAVICON_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <ImageIcon
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) =>
            updateFaviconNodeData(id, { title: e.target.value })
          }
          aria-label="Favicon Hash node title"
          placeholder="Favicon Hash"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          MMH3
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleCalculate} className="space-y-2">
          <input
            type="text"
            data-testid={`favicon-domain-input-${id}`}
            value={data.domainInput}
            onChange={(e) => {
              setHashError(null);
              updateFaviconNodeData(id, { domainInput: e.target.value });
            }}
            placeholder="github.com"
            aria-label="Domain for favicon hash calculation"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isHashing || !data.domainInput.trim()}
            data-testid={`favicon-calc-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isHashing ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Calculating Hash...</span>
              </>
            ) : (
              <>
                <Hash className="h-3.5 w-3.5 text-gray-300" />
                <span>Calculate Favicon Hash</span>
              </>
            )}
          </button>
        </form>

        {hashError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {hashError}
          </div>
        )}

        {/* Deterministic Pivot Results (No LLM) */}
        {result && (
          <div className="space-y-2.5">
            {/* Favicon Image & Source URL */}
            <div
              data-testid={`favicon-preview-${id}`}
              className="flex items-center gap-2.5 rounded-md border border-gray-800 bg-gray-950 p-2"
            >
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded border border-gray-700 bg-gray-900 p-1">
                <img
                  src={result.faviconUrl}
                  alt={`${result.domain} favicon`}
                  className="h-7 w-7 object-contain"
                />
              </div>
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="truncate font-mono text-[11px] font-medium text-gray-100">
                  {result.domain}
                </div>
                <a
                  href={result.faviconUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  title={result.faviconUrl}
                  className="nodrag block truncate font-mono text-[10px] text-gray-400 underline-offset-2 hover:text-gray-200 hover:underline"
                >
                  {result.faviconUrl}
                </a>
              </div>
            </div>

            {/* MMH3 & MD5 Hashes */}
            <div
              data-testid={`favicon-hashes-${id}`}
              className="divide-y divide-gray-800 rounded-md border border-gray-800 bg-gray-950 text-[11px]"
            >
              <div className="flex items-center justify-between gap-2 px-2.5 py-2">
                <div className="min-w-0">
                  <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                    MMH3 Hash (Shodan)
                  </div>
                  <div
                    data-testid={`favicon-mmh3-${id}`}
                    className="font-mono text-xs font-medium text-gray-100"
                  >
                    {result.hash}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy('mmh3', String(result.hash))}
                  aria-label="Copy MMH3 hash"
                  className="nodrag shrink-0 rounded border border-gray-700 bg-gray-800 p-1.5 text-gray-300 transition-colors hover:bg-gray-700"
                >
                  {copiedField === 'mmh3' ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              </div>

              <div className="flex items-center justify-between gap-2 px-2.5 py-2">
                <div className="min-w-0 flex-1">
                  <div className="text-[10px] font-medium uppercase tracking-wide text-gray-400">
                    MD5 Hash (Censys)
                  </div>
                  <div
                    data-testid={`favicon-md5-${id}`}
                    className="truncate font-mono text-[11px] text-gray-200"
                    title={result.md5}
                  >
                    {result.md5}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => handleCopy('md5', result.md5)}
                  aria-label="Copy MD5 hash"
                  className="nodrag shrink-0 rounded border border-gray-700 bg-gray-800 p-1.5 text-gray-300 transition-colors hover:bg-gray-700"
                >
                  {copiedField === 'md5' ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </button>
              </div>
            </div>

            {/* Infrastructure Pivot Links */}
            <div className="space-y-1.5">
              <a
                href={buildShodanFaviconUrl(result.hash)}
                target="_blank"
                rel="noopener noreferrer"
                data-testid={`favicon-shodan-pivot-${id}`}
                className="nodrag flex w-full items-center justify-between rounded-md border border-gray-700 bg-gray-800 px-3 py-2 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700"
              >
                <span>Pivot on Shodan</span>
                <ExternalLink className="h-3.5 w-3.5 text-gray-400" />
              </a>

              <a
                href={buildCensysFaviconUrl(result.md5)}
                target="_blank"
                rel="noopener noreferrer"
                data-testid={`favicon-censys-pivot-${id}`}
                className="nodrag flex w-full items-center justify-between rounded-md border border-gray-700 bg-gray-800 px-3 py-2 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700"
              >
                <span>Pivot on Censys</span>
                <ExternalLink className="h-3.5 w-3.5 text-gray-400" />
              </a>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
