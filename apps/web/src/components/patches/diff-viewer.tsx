import { FileCode2 } from "lucide-react";

type DiffLineKind = "meta" | "hunk" | "add" | "del" | "ctx";

type ParsedDiffLine = {
  index: number;
  kind: DiffLineKind;
  text: string;
};

function classifyDiffLine(line: string): DiffLineKind {
  if (
    line.startsWith("diff --git ") ||
    line.startsWith("--- ") ||
    line.startsWith("+++ ") ||
    line.startsWith("index ")
  ) {
    return "meta";
  }
  if (line.startsWith("@@ ")) return "hunk";
  if (line.startsWith("+")) return "add";
  if (line.startsWith("-")) return "del";
  return "ctx";
}

function parseDiffLines(diffText: string): ParsedDiffLine[] {
  return diffText.split("\n").map((line, index) => ({
    index,
    kind: classifyDiffLine(line),
    text: line,
  }));
}

const LINE_STYLE: Record<DiffLineKind, string> = {
  meta: "bg-surface-2 text-text-muted font-semibold",
  hunk: "bg-accent/10 text-accent font-medium",
  add: "bg-success/10 text-success",
  del: "bg-critical/10 text-critical",
  ctx: "text-text",
};

export function DiffViewer({
  diffText,
  filesChanged,
}: {
  diffText: string | null | undefined;
  filesChanged?: readonly string[];
}) {
  if (!diffText || !diffText.trim()) {
    return (
      <div className="rounded-lg border border-border bg-bg p-4 text-xs text-text-muted">
        No patch diff is available yet. When Blue Agent completes generation, the validated unified
        diff will appear here.
      </div>
    );
  }

  const lines = parseDiffLines(diffText);

  return (
    <div
      data-testid="patch-diff-viewer"
      className="min-w-0 overflow-hidden rounded-lg border border-border bg-bg"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-2 px-4 py-2 text-xs text-text-muted">
        <span className="inline-flex items-center gap-1.5 font-medium text-text">
          <FileCode2 aria-hidden="true" className="size-3.5 text-accent" />
          Sanitized Unified Diff
        </span>
        {filesChanged && filesChanged.length > 0 ? (
          <span>
            {filesChanged.length} {filesChanged.length === 1 ? "file" : "files"}:{` `}
            <code className="font-mono text-text">{filesChanged.join(", ")}</code>
          </span>
        ) : null}
      </div>

      <div
        tabIndex={0}
        role="region"
        aria-label="Unified diff"
        className="max-w-full overflow-x-auto"
      >
        <pre className="m-0 py-2 font-mono text-xs leading-relaxed">
          {lines.map((line) => (
            <div
              key={line.index}
              className={`grid grid-cols-[3rem_minmax(0,1fr)] px-3 py-0.5 ${LINE_STYLE[line.kind]}`}
            >
              <span
                aria-hidden="true"
                className="select-none pr-3 text-right text-text-muted tabular-nums"
              >
                {line.index + 1}
              </span>
              <span className="whitespace-pre">{line.text || " "}</span>
            </div>
          ))}
        </pre>
      </div>
    </div>
  );
}
