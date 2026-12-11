import { useState, type FormEvent } from 'react';
import { Handle, Position, type NodeProps } from 'reactflow';
import {
  Cloud,
  ExternalLink,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import type { S3NodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

export function S3Node({ id, data, selected }: NodeProps<S3NodeData>) {
  const updateS3NodeData = useCanvasStore((s) => s.updateS3NodeData);
  const runS3ScanForNode = useCanvasStore((s) => s.runS3ScanForNode);
  const analyzeS3PostureForNode = useCanvasStore(
    (s) => s.analyzeS3PostureForNode,
  );
  const isScanning = useCanvasStore((s) => Boolean(s.scanningS3Ids[id]));
  const isAnalyzing = useCanvasStore((s) =>
    Boolean(s.analyzingS3PostureIds[id]),
  );

  const [scanError, setScanError] = useState<string | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const bucketCount = data.results.length;

  const handleScan = async (event?: FormEvent) => {
    event?.preventDefault();
    if (isScanning) return;
    setScanError(null);
    setAiError(null);
    const res = await runS3ScanForNode(id);
    if (!res.ok && res.error) {
      setScanError(res.error);
    }
  };

  const handleAnalyzePosture = async () => {
    if (isAnalyzing || !data.hasScanned) return;
    setAiError(null);
    const res = await analyzeS3PostureForNode(id);
    if (!res.ok && res.error) {
      setAiError(res.error);
    }
  };

  return (
    <div
      data-testid={`s3-node-${id}`}
      className={`w-[350px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Target Handle */}
      <Handle
        id={HANDLE_IDS.S3_IN}
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Source Handle */}
      <Handle
        id={HANDLE_IDS.S3_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <Cloud
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateS3NodeData(id, { title: e.target.value })}
          aria-label="S3 Bucket Scanner node title"
          placeholder="S3 Scanner"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span className="shrink-0 rounded border border-gray-800 bg-gray-950 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-gray-400">
          AWS S3
        </span>
      </div>

      {/* Body */}
      <div className="space-y-3 p-3">
        <form onSubmit={handleScan} className="space-y-2">
          <input
            type="text"
            data-testid={`s3-target-input-${id}`}
            value={data.targetInput}
            onChange={(e) => {
              setScanError(null);
              updateS3NodeData(id, { targetInput: e.target.value });
            }}
            placeholder="netflix or netflix.com"
            aria-label="Company name or domain for S3 bucket scan"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-500 focus:border-gray-500 focus:outline-none"
          />

          <button
            type="submit"
            disabled={isScanning || !data.targetInput.trim()}
            data-testid={`s3-scan-btn-${id}`}
            className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                <span>Scanning S3 Buckets...</span>
              </>
            ) : (
              <>
                <Search className="h-3.5 w-3.5 text-gray-300" />
                <span>Scan S3 Buckets</span>
              </>
            )}
          </button>
        </form>

        {scanError && (
          <div
            role="alert"
            className="rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-[11px] text-red-400"
          >
            {scanError}
          </div>
        )}

        {/* Scan Results */}
        {data.hasScanned && !scanError && (
          <div className="space-y-2">
            {/* Target Overview */}
            <div
              data-testid={`s3-target-summary-${id}`}
              className="flex items-center justify-between gap-2 rounded-md border border-gray-800 bg-gray-950 px-2.5 py-1.5 text-[11px]"
            >
              <span className="truncate text-gray-400">
                Target:{' '}
                <span className="font-mono font-medium text-gray-100">
                  {data.sanitizedTarget || data.targetInput}
                </span>
              </span>
              <span className="shrink-0 font-mono text-[10px] tabular-nums text-gray-400">
                {bucketCount} found
              </span>
            </div>

            {bucketCount > 0 ? (
              <ul
                data-testid={`s3-results-list-${id}`}
                className="nodrag nowheel max-h-60 divide-y divide-gray-800 overflow-y-auto rounded-md border border-gray-800 bg-gray-950"
              >
                {data.results.map((bucket) => (
                  <li
                    key={bucket.bucketName}
                    className="flex items-center justify-between gap-2 px-2.5 py-2"
                  >
                    <a
                      href={bucket.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={bucket.url}
                      className="nodrag inline-flex min-w-0 flex-1 items-center gap-1 font-mono text-[11px] text-gray-100 underline-offset-2 hover:underline"
                    >
                      <span className="truncate">{bucket.bucketName}</span>
                      <ExternalLink className="h-2.5 w-2.5 shrink-0 text-gray-500" />
                    </a>

                    {bucket.status === 'PUBLIC' ? (
                      <span className="shrink-0 animate-pulse rounded border border-red-600 bg-red-950/70 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-red-400">
                        PUBLIC (LISTABLE)
                      </span>
                    ) : (
                      <span className="shrink-0 rounded border border-gray-700 bg-gray-800 px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-gray-400">
                        PRIVATE (403)
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              <div
                data-testid={`s3-empty-${id}`}
                className="rounded-md border border-gray-800 bg-gray-950 px-2.5 py-2 text-[11px] text-gray-400"
              >
                No S3 buckets discovered across standard naming permutations for{' '}
                <span className="font-mono text-gray-300">
                  {data.sanitizedTarget || data.targetInput}
                </span>
                .
              </div>
            )}
          </div>
        )}

        {/* LLM Synthesis: Cloud Exposure Analysis */}
        {data.hasScanned && !scanError && (
          <div className="space-y-2 border-t border-gray-800 pt-2.5">
            <button
              type="button"
              onClick={handleAnalyzePosture}
              disabled={isAnalyzing}
              data-testid={`s3-analyze-btn-${id}`}
              className="nodrag flex w-full items-center justify-center gap-1.5 rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-xs font-medium text-gray-100 transition-colors hover:bg-gray-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isAnalyzing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-gray-300" />
                  <span>Analyzing cloud posture...</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5 text-gray-300" />
                  <span>Analyze Cloud Posture</span>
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
                data-testid={`s3-ai-analysis-${id}`}
                className="space-y-1 rounded-md border border-gray-800 bg-gray-950 p-2.5"
              >
                <div className="flex items-center justify-between text-[10px] text-gray-400">
                  <span className="font-medium uppercase tracking-wide text-gray-300">
                    Cloud Posture Analysis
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
