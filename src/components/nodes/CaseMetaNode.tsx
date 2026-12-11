import { Handle, Position, type NodeProps } from 'reactflow';
import { FolderOpen } from 'lucide-react';
import type { CaseClassification, CaseMetaNodeData } from '../../types/osint';
import { HANDLE_IDS } from '../../utils/osintGraph';
import { useCanvasStore } from '../../store/useCanvasStore';

const CLASSIFICATIONS: readonly CaseClassification[] = [
  'UNCLASSIFIED',
  'CONFIDENTIAL',
  'SECRET',
  'TOP SECRET',
] as const;

function getClassificationBadgeClass(level: CaseClassification): string {
  switch (level) {
    case 'TOP SECRET':
      return 'border-red-700 bg-red-950/80 text-red-400';
    case 'SECRET':
      return 'border-red-800 bg-red-950/60 text-red-400';
    case 'CONFIDENTIAL':
      return 'border-amber-800 bg-amber-950/60 text-amber-400';
    case 'UNCLASSIFIED':
    default:
      return 'border-gray-700 bg-gray-950 text-gray-300';
  }
}

export function CaseMetaNode({
  id,
  data,
  selected,
}: NodeProps<CaseMetaNodeData>) {
  const updateCaseMetaNodeData = useCanvasStore(
    (s) => s.updateCaseMetaNodeData,
  );

  const badgeClass = getClassificationBadgeClass(data.classification);

  return (
    <div
      data-testid={`case-meta-node-${id}`}
      className={`w-[340px] rounded-xl border bg-gray-900 text-gray-100 transition-colors ${
        selected ? 'border-gray-500' : 'border-gray-700'
      }`}
    >
      {/* Single Output Handle */}
      <Handle
        id={HANDLE_IDS.CASE_META_OUT}
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-gray-500 !bg-gray-900"
      />

      {/* Header */}
      <div className="flex items-center gap-2 border-b border-gray-800 px-3 py-2">
        <FolderOpen
          className="h-3.5 w-3.5 shrink-0 text-gray-400"
          aria-hidden="true"
        />
        <input
          type="text"
          value={data.title}
          onChange={(e) => updateCaseMetaNodeData(id, { title: e.target.value })}
          aria-label="Case Metadata node title"
          placeholder="Case Metadata"
          className="nodrag min-w-0 flex-1 bg-transparent text-xs font-medium text-gray-100 placeholder-gray-500 focus:outline-none"
        />
        <span
          data-testid={`case-classification-badge-${id}`}
          className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wide ${badgeClass}`}
        >
          {data.classification}
        </span>
      </div>

      {/* Body */}
      <div className="space-y-2.5 p-3">
        <div className="space-y-1">
          <label
            htmlFor={`case-id-${id}`}
            className="block text-[10px] font-medium uppercase tracking-wide text-gray-400"
          >
            Case ID / Name
          </label>
          <input
            id={`case-id-${id}`}
            data-testid={`case-id-input-${id}`}
            type="text"
            value={data.caseId}
            onChange={(e) =>
              updateCaseMetaNodeData(id, { caseId: e.target.value })
            }
            placeholder="CASE-2026-001 / Operation Meridian"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 placeholder-gray-600 focus:border-gray-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor={`case-analyst-${id}`}
            className="block text-[10px] font-medium uppercase tracking-wide text-gray-400"
          >
            Analyst Name
          </label>
          <input
            id={`case-analyst-${id}`}
            data-testid={`case-analyst-input-${id}`}
            type="text"
            value={data.analystName}
            onChange={(e) =>
              updateCaseMetaNodeData(id, { analystName: e.target.value })
            }
            placeholder="Lead OSINT Analyst"
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs text-gray-100 placeholder-gray-600 focus:border-gray-500 focus:outline-none"
          />
        </div>

        <div className="space-y-1">
          <label
            htmlFor={`case-classification-${id}`}
            className="block text-[10px] font-medium uppercase tracking-wide text-gray-400"
          >
            Classification
          </label>
          <select
            id={`case-classification-${id}`}
            data-testid={`case-classification-select-${id}`}
            value={data.classification}
            onChange={(e) =>
              updateCaseMetaNodeData(id, {
                classification: e.target.value as CaseClassification,
              })
            }
            className="nodrag w-full rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 font-mono text-xs text-gray-100 focus:border-gray-500 focus:outline-none"
          >
            {CLASSIFICATIONS.map((level) => (
              <option key={level} value={level}>
                {level}
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-1">
          <label
            htmlFor={`case-desc-${id}`}
            className="block text-[10px] font-medium uppercase tracking-wide text-gray-400"
          >
            Target Description
          </label>
          <textarea
            id={`case-desc-${id}`}
            data-testid={`case-desc-input-${id}`}
            rows={3}
            value={data.targetDescription}
            onChange={(e) =>
              updateCaseMetaNodeData(id, { targetDescription: e.target.value })
            }
            placeholder="Scope, target identifiers, and investigative objectives..."
            className="nodrag nowheel w-full resize-none rounded-md border border-gray-700 bg-gray-950 px-2.5 py-1.5 text-xs leading-relaxed text-gray-100 placeholder-gray-600 focus:border-gray-500 focus:outline-none"
          />
        </div>

        <div className="border-t border-gray-800 pt-2 text-[10px] text-gray-500">
          Connect right handle to a <span className="text-gray-300">ReportNode</span>{' '}
          to prepend attribution metadata to the dossier.
        </div>
      </div>
    </div>
  );
}
