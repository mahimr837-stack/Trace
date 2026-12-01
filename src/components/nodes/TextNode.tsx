import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Check,
  ChevronDown,
  ChevronRight,
  FileText,
  Loader2,
  ScanText,
} from 'lucide-react';
import type { TextNodeData } from '../../types/osint';
import {
  countExtractedEntities,
  getUtf8ByteLength,
  MAX_TEXT_EXTRACT_BYTES,
  type TextEntityCategory,
} from '../../utils/textExtract';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

const ENTITY_SECTIONS: ReadonlyArray<{
  key: TextEntityCategory;
  label: string;
}> = [
  { key: 'emails', label: 'Emails' },
  { key: 'ips', label: 'IPs' },
  { key: 'domains', label: 'Domains' },
  { key: 'urls', label: 'URLs' },
  { key: 'cryptos', label: 'Crypto' },
  { key: 'phones', label: 'Phones' },
];

export function TextNode({ id, data, selected }: NodeProps<TextNodeData>) {
  const updateTextNodeData = useCanvasStore((s) => s.updateTextNodeData);
  const runTextExtractForNode = useCanvasStore((s) => s.runTextExtractForNode);
  const selectTextEntityForNode = useCanvasStore(
    (s) => s.selectTextEntityForNode,
  );
  const isExtracting = useCanvasStore((s) => Boolean(s.extractingTextIds[id]));

  const [extractError, setExtractError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [openSections, setOpenSections] = useState<
    Record<TextEntityCategory, boolean>
  >({
    emails: true,
    ips: true,
    domains: true,
    urls: true,
    cryptos: true,
    phones: true,
  });

  const byteCount = getUtf8ByteLength(data.rawText);
  const isOverLimit = byteCount > MAX_TEXT_EXTRACT_BYTES;
  const totalEntities = countExtractedEntities(data.extracted);

  const toggleSection = (key: TextEntityCategory) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleExtract = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isExtracting) return;
    setExtractError(null);
    const res = await runTextExtractForNode(id);
    if (!res.ok && res.error) setExtractError(res.error);
  };

  const handlePillClick = (category: TextEntityCategory, value: string) => {
    selectTextEntityForNode(id, category, value);
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value).catch(() => {});
    }
    const key = `${category}:${value}`;
    setCopiedKey(key);
    setTimeout(() => {
      setCopiedKey((curr) => (curr === key ? null : curr));
    }, 1200);
  };

  return (
    <div
      data-testid={`text-node-${id}`}
      className={`w-[360px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Single Output Handle */}
      <Handle
        id={HANDLE_IDS.TEXT_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <FileText
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateTextNodeData(id, { title: e.target.value })}
          aria-label="Text Extraction node title"
          placeholder="Text & Entity Extractor"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          PARSE
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleExtract} className="space-y-2">
          <div className="space-y-1">
            <div className="flex items-center justify-between text-[10px] text-gray-400">
              <span className="font-medium uppercase tracking-wide">
                Raw Text Input
              </span>
              <span
                className={`font-mono tabular-nums ${
                  isOverLimit ? 'text-red-400' : 'text-gray-500'
                }`}
              >
                {(byteCount / 1024).toFixed(1)} / 50 KB
              </span>
            </div>
            <textarea
              rows={5}
              data-testid={`text-raw-input-${id}`}
              value={data.rawText}
              onChange={(e) => {
                setExtractError(null);
                updateTextNodeData(id, { rawText: e.target.value });
              }}
              placeholder="Paste emails, logs, URLs, IP addresses, crypto wallets, or phone numbers..."
              aria-label="Raw text to extract entities from"
              className="nodrag nowheel w-full resize-y rounded-md border border-gray-700 bg-gray-950 p-2 font-mono text-[11px] leading-relaxed text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={isExtracting || !data.rawText.trim() || isOverLimit}
            data-testid={`text-extract-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isExtracting ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Extracting Entities...</span>
              </>
            ) : (
              <>
                <ScanText className="h-3.5 w-3.5 text-gray-300" />
                <span>Extract Entities</span>
              </>
            )}
          </button>
        </form>

        {extractError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {extractError}
          </div>
        )}

        {/* Empty Extraction State */}
        {data.hasExtracted && !extractError && totalEntities === 0 && (
          <div
            data-testid={`text-empty-${id}`}
            className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
          >
            No recognizable OSINT entities detected in text.
          </div>
        )}

        {/* Collapsible Entity Sections */}
        {data.extracted && totalEntities > 0 && (
          <div
            data-testid={`text-results-${id}`}
            className="space-y-1.5"
          >
            <div className="flex items-center justify-between text-[11px] text-gray-400">
              <span className="font-medium text-gray-300">
                Extracted Entities
              </span>
              <span className="tabular-nums">{totalEntities} total</span>
            </div>

            <div className="nodrag nowheel max-h-64 space-y-1.5 overflow-y-auto pr-0.5">
              {ENTITY_SECTIONS.map(({ key, label }) => {
                const items = data.extracted?.[key] ?? [];
                const isOpen = openSections[key];
                const activeValue = data.selectedByCategory?.[key] ?? items[0];

                return (
                  <div
                    key={key}
                    className="overflow-hidden rounded-md border border-gray-800 bg-gray-950"
                  >
                    <button
                      type="button"
                      onClick={() => toggleSection(key)}
                      data-testid={`text-section-toggle-${key}-${id}`}
                      aria-expanded={isOpen}
                      className="nodrag flex w-full items-center justify-between px-2.5 py-1.5 text-left text-[11px] font-medium text-gray-200 transition-colors hover:bg-gray-900"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        {isOpen ? (
                          <ChevronDown className="h-3 w-3 text-gray-400" />
                        ) : (
                          <ChevronRight className="h-3 w-3 text-gray-400" />
                        )}
                        <span>{label}</span>
                      </span>
                      <span className="font-mono text-[10px] tabular-nums text-gray-400">
                        {items.length}
                      </span>
                    </button>

                    {isOpen && (
                      <div
                        data-testid={`text-section-panel-${key}-${id}`}
                        className="border-t border-gray-800 px-2.5 py-2"
                      >
                        {items.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {items.map((value) => {
                              const pillKey = `${key}:${value}`;
                              const isSelected = activeValue === value;
                              const isCopied = copiedKey === pillKey;

                              return (
                                <button
                                  key={pillKey}
                                  type="button"
                                  onClick={() => handlePillClick(key, value)}
                                  title="Click to select for piping & copy"
                                  data-testid={`text-pill-${key}-${id}`}
                                  className={`nodrag inline-flex max-w-full items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] transition-colors ${
                                    isSelected
                                      ? 'border-gray-500 bg-gray-800 text-gray-100'
                                      : 'border-gray-800 bg-gray-900 text-gray-300 hover:border-gray-600 hover:text-gray-100'
                                  }`}
                                >
                                  <span className="truncate">{value}</span>
                                  {isCopied && (
                                    <Check className="h-2.5 w-2.5 shrink-0 text-gray-300" />
                                  )}
                                </button>
                              );
                            })}
                          </div>
                        ) : (
                          <p className="font-mono text-[10px] text-gray-600">
                            None
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <p className="text-[10px] leading-snug text-gray-500">
              Click any pill to select &amp; copy. Wire output to Identity, Domain, IP, Crypto, or Phone nodes to auto-run.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
