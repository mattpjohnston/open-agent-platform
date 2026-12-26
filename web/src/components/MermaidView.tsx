import { For, Show, createEffect, createMemo, createSignal } from "solid-js";

export interface MermaidNodeSelection {
  id: string;
  label: string;
}

export interface MermaidViewProps {
  source: string;
  onSelectNode?: (node: MermaidNodeSelection) => void;
}

interface ParsedFlowNode {
  id: string;
  label: string;
  shape: "rect" | "round" | "diamond" | "circle";
  col: number;
  row: number;
  x: number;
  y: number;
  w: number;
  h: number;
}

interface ParsedFlowEdge {
  from: string;
  to: string;
  label: string;
  dashed: boolean;
}

interface ParsedSeqParticipant {
  id: string;
  label: string;
  x: number;
}

interface ParsedSeqMessage {
  from: string;
  to: string;
  label: string;
  dashed: boolean;
  y: number;
}

type ParsedDiagram =
  | {
      kind: "flow";
      direction: "TD" | "LR";
      nodes: ParsedFlowNode[];
      edges: ParsedFlowEdge[];
      width: number;
      height: number;
    }
  | {
      kind: "sequence";
      participants: ParsedSeqParticipant[];
      messages: ParsedSeqMessage[];
      width: number;
      height: number;
    };

function parseNodeToken(raw: string): {
  id: string;
  label?: string;
  shape?: ParsedFlowNode["shape"];
} {
  const s = raw.trim();
  const circle = /^([A-Za-z0-9_.-]+)\(\((.+)\)\)$/.exec(s);
  if (circle) {
    return { id: circle[1], label: stripQuotes(circle[2]), shape: "circle" };
  }
  const rect = /^([A-Za-z0-9_.-]+)\[(.+)\]$/.exec(s);
  if (rect) {
    return { id: rect[1], label: stripQuotes(rect[2]), shape: "rect" };
  }
  const round = /^([A-Za-z0-9_.-]+)\((.+)\)$/.exec(s);
  if (round) {
    return { id: round[1], label: stripQuotes(round[2]), shape: "round" };
  }
  const diamond = /^([A-Za-z0-9_.-]+)\{(.+)\}$/.exec(s);
  if (diamond) {
    return { id: diamond[1], label: stripQuotes(diamond[2]), shape: "diamond" };
  }
  const bare = /^([A-Za-z0-9_.-]+)$/.exec(s);
  if (bare) {
    return { id: bare[1] };
  }
  return { id: s.replace(/[^A-Za-z0-9_.-]/g, "_") || "node", label: s, shape: "rect" };
}

function stripQuotes(val: string): string {
  const t = val.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

export function parseMermaidDiagram(rawSource: string): ParsedDiagram {
  const lines = rawSource
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "" && !l.startsWith("%%"));

  const first = (lines[0] ?? "").toLowerCase();
  if (first.startsWith("sequencediagram")) {
    const partMap = new Map<string, ParsedSeqParticipant>();
    const partOrder: string[] = [];
    const ensurePart = (id: string, label?: string): void => {
      if (!partMap.has(id)) {
        partMap.set(id, { id, label: label || id, x: 0 });
        partOrder.push(id);
      } else if (label) {
        const cur = partMap.get(id);
        if (cur) cur.label = label;
      }
    };
    const messages: ParsedSeqMessage[] = [];
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      const partMatch = /^(?:participant|actor)\s+([A-Za-z0-9_.-]+)(?:\s+as\s+(.+))?$/i.exec(line);
      if (partMatch) {
        ensurePart(partMatch[1], partMatch[2]?.trim());
        continue;
      }
      const msgMatch =
        /^([A-Za-z0-9_.-]+)\s*(-->>|->>|-->|->)\s*([A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(line);
      if (msgMatch) {
        const [, from, arrow, to, label] = msgMatch;
        ensurePart(from);
        ensurePart(to);
        messages.push({
          from,
          to,
          label: label.trim(),
          dashed: arrow.startsWith("--"),
          y: 78 + messages.length * 46,
        });
      }
    }
    const spacing = 170;
    const participants = partOrder.map((id, idx) => {
      const p = partMap.get(id)!;
      return { ...p, x: 96 + idx * spacing };
    });
    const width = Math.max(360, participants.length * spacing + 48);
    const height = Math.max(160, 108 + messages.length * 46);
    return { kind: "sequence", participants, messages, width, height };
  }

  let direction: "TD" | "LR" = "TD";
  let startIdx = 0;
  const header = /^(?:flowchart|graph)\s+(TD|TB|LR|RL|BT)\b/i.exec(lines[0] ?? "");
  if (header) {
    startIdx = 1;
    const dir = header[1].toUpperCase();
    direction = dir === "LR" || dir === "RL" ? "LR" : "TD";
  }

  const nodeMap = new Map<string, ParsedFlowNode>();
  const nodeOrder: string[] = [];
  const edges: ParsedFlowEdge[] = [];

  const ensureNode = (tok: string): string => {
    const parsed = parseNodeToken(tok);
    const existing = nodeMap.get(parsed.id);
    if (!existing) {
      nodeMap.set(parsed.id, {
        id: parsed.id,
        label: parsed.label ?? parsed.id,
        shape: parsed.shape ?? "rect",
        col: 0,
        row: 0,
        x: 0,
        y: 0,
        w: 148,
        h: 42,
      });
      nodeOrder.push(parsed.id);
    } else {
      if (parsed.label) existing.label = parsed.label;
      if (parsed.shape) existing.shape = parsed.shape;
    }
    return parsed.id;
  };

  const edgeRe = /^(.+?)\s*(-->|-\.->|==>)\s*(?:\|([^|]+)\|\s*)?(.+)$/;
  for (let i = startIdx; i < lines.length; i++) {
    const line = lines[i].replace(/;+$/, "").trim();
    if (!line || line.startsWith("subgraph") || line === "end" || line.startsWith("classDef")) {
      continue;
    }
    const m = edgeRe.exec(line);
    if (m) {
      const fromId = ensureNode(m[1]);
      const toId = ensureNode(m[4]);
      edges.push({
        from: fromId,
        to: toId,
        label: (m[3] ?? "").trim(),
        dashed: m[2] === "-.->",
      });
    } else {
      ensureNode(line);
    }
  }

  // Deterministic topological layering (BFS from roots).
  const indeg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const id of nodeOrder) {
    indeg.set(id, 0);
    adj.set(id, []);
  }
  for (const e of edges) {
    adj.get(e.from)?.push(e.to);
    indeg.set(e.to, (indeg.get(e.to) ?? 0) + 1);
  }
  const layer = new Map<string, number>();
  const queue: string[] = [];
  for (const id of nodeOrder) {
    if ((indeg.get(id) ?? 0) === 0) {
      layer.set(id, 0);
      queue.push(id);
    }
  }
  if (queue.length === 0 && nodeOrder.length > 0) {
    layer.set(nodeOrder[0], 0);
    queue.push(nodeOrder[0]);
  }
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    const curL = layer.get(cur) ?? 0;
    for (const nxt of adj.get(cur) ?? []) {
      const nextL = Math.min(curL + 1, nodeOrder.length);
      if (!layer.has(nxt)) {
        layer.set(nxt, nextL);
        queue.push(nxt);
      }
    }
  }
  for (const id of nodeOrder) {
    if (!layer.has(id)) {
      layer.set(id, 0);
    }
  }

  const groups = new Map<number, string[]>();
  for (const id of nodeOrder) {
    const l = layer.get(id) ?? 0;
    const arr = groups.get(l) ?? [];
    arr.push(id);
    groups.set(l, arr);
  }

  const nodeW = 152;
  const nodeH = 44;
  const gapX = 48;
  const gapY = 56;
  const pad = 28;
  let maxX = 320;
  let maxY = 140;

  for (const [l, ids] of groups.entries()) {
    ids.forEach((id, pos) => {
      const n = nodeMap.get(id)!;
      n.w = nodeW;
      n.h = nodeH;
      if (direction === "LR") {
        n.col = l;
        n.row = pos;
        n.x = pad + l * (nodeW + gapX);
        n.y = pad + pos * (nodeH + gapY);
      } else {
        n.col = pos;
        n.row = l;
        n.x = pad + pos * (nodeW + gapX);
        n.y = pad + l * (nodeH + gapY);
      }
      maxX = Math.max(maxX, n.x + n.w + pad);
      maxY = Math.max(maxY, n.y + n.h + pad);
    });
  }

  const nodes = nodeOrder.map((id) => nodeMap.get(id)!);
  return { kind: "flow", direction, nodes, edges, width: maxX, height: maxY };
}

export function MermaidView(props: MermaidViewProps) {
  const [selectedId, setSelectedId] = createSignal("");
  const parsed = createMemo(() => parseMermaidDiagram(props.source));

  createEffect(
    () => props.source,
    () => {
      setSelectedId("");
    },
  );

  const handleSelect = (id: string, label: string): void => {
    setSelectedId(id);
    props.onSelectNode?.({ id, label });
  };

  return (
    <div class="mermaid-box" data-testid="mermaid-view">
      <div class="mermaid-header">
        <span class="mono muted">Mermaid SVG (click node to attach context)</span>
        <Show when={selectedId()}>
          <span class="pill pill-accent pill-mono" data-testid="mermaid-selected-node">
            Selected: {selectedId()}
          </span>
        </Show>
      </div>

      <Show
        when={parsed().kind === "flow"}
        fallback={(() => {
          const seq = () => {
            const d = parsed();
            return d.kind === "sequence"
              ? d
              : { participants: [], messages: [], width: 360, height: 160 };
          };
          const partById = createMemo(() => {
            const m = new Map<string, ParsedSeqParticipant>();
            for (const p of seq().participants) m.set(p.id, p);
            return m;
          });
          return (
            <svg
              class="mermaid-svg"
              viewBox={`0 0 ${seq().width} ${seq().height}`}
              role="group"
              aria-label="Mermaid sequence diagram"
            >
              <For each={seq().participants}>
                {(p) => {
                  const active = () => selectedId() === p.id;
                  return (
                    <g
                      class={`mermaid-node${active() ? " selected" : ""}`}
                      role="button"
                      tabindex="0"
                      aria-label={`Mermaid participant ${p.label}`}
                      data-mermaid-node={p.id}
                      onClick={() => handleSelect(p.id, p.label)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter" || ev.key === " ") {
                          ev.preventDefault();
                          handleSelect(p.id, p.label);
                        }
                      }}
                    >
                      <line
                        class="mermaid-lifeline"
                        x1={p.x}
                        y1={46}
                        x2={p.x}
                        y2={seq().height - 16}
                      />
                      <rect
                        class="mermaid-node-rect"
                        x={p.x - 62}
                        y={14}
                        width={124}
                        height={32}
                        rx={5}
                      />
                      <text class="mermaid-node-text" x={p.x} y={34} text-anchor="middle">
                        {p.label.slice(0, 18)}
                      </text>
                    </g>
                  );
                }}
              </For>
              <For each={seq().messages}>
                {(m) => {
                  const fromP = () => partById().get(m.from);
                  const toP = () => partById().get(m.to);
                  return (
                    <Show when={fromP() && toP()}>
                      <g class="mermaid-edge">
                        <line
                          class={`mermaid-edge-line${m.dashed ? " dashed" : ""}`}
                          x1={fromP()!.x}
                          y1={m.y}
                          x2={toP()!.x}
                          y2={m.y}
                        />
                        <text
                          class="mermaid-edge-label"
                          x={(fromP()!.x + toP()!.x) / 2}
                          y={m.y - 6}
                          text-anchor="middle"
                        >
                          {m.label}
                        </text>
                      </g>
                    </Show>
                  );
                }}
              </For>
            </svg>
          );
        })()}
      >
        {(() => {
          const flow = () => {
            const d = parsed();
            return d.kind === "flow"
              ? d
              : { direction: "TD" as const, nodes: [], edges: [], width: 320, height: 140 };
          };
          const nodeById = createMemo(() => {
            const m = new Map<string, ParsedFlowNode>();
            for (const n of flow().nodes) m.set(n.id, n);
            return m;
          });
          return (
            <svg
              class="mermaid-svg"
              viewBox={`0 0 ${flow().width} ${flow().height}`}
              role="group"
              aria-label="Mermaid flowchart diagram"
            >
              <For each={flow().edges}>
                {(e) => {
                  const a = () => nodeById().get(e.from);
                  const b = () => nodeById().get(e.to);
                  const highlighted = () =>
                    selectedId() !== "" && (e.from === selectedId() || e.to === selectedId());
                  return (
                    <Show when={a() && b()}>
                      {(() => {
                        const x1 = () =>
                          flow().direction === "LR" ? a()!.x + a()!.w : a()!.x + a()!.w / 2;
                        const y1 = () =>
                          flow().direction === "LR" ? a()!.y + a()!.h / 2 : a()!.y + a()!.h;
                        const x2 = () => (flow().direction === "LR" ? b()!.x : b()!.x + b()!.w / 2);
                        const y2 = () => (flow().direction === "LR" ? b()!.y + b()!.h / 2 : b()!.y);
                        return (
                          <g class={`mermaid-edge${highlighted() ? " highlighted" : ""}`}>
                            <line
                              class={`mermaid-edge-line${e.dashed ? " dashed" : ""}`}
                              x1={x1()}
                              y1={y1()}
                              x2={x2()}
                              y2={y2()}
                            />
                            <circle class="mermaid-edge-dot" cx={x2()} cy={y2()} r={3.5} />
                            <Show when={e.label}>
                              <text
                                class="mermaid-edge-label"
                                x={(x1() + x2()) / 2}
                                y={(y1() + y2()) / 2 - 5}
                                text-anchor="middle"
                              >
                                {e.label}
                              </text>
                            </Show>
                          </g>
                        );
                      })()}
                    </Show>
                  );
                }}
              </For>

              <For each={flow().nodes}>
                {(n) => {
                  const active = () => selectedId() === n.id;
                  const rx = () => (n.shape === "round" || n.shape === "circle" ? 18 : 5);
                  return (
                    <g
                      class={`mermaid-node${active() ? " selected" : ""}`}
                      role="button"
                      tabindex="0"
                      aria-label={`Mermaid node ${n.label}`}
                      data-mermaid-node={n.id}
                      onClick={() => handleSelect(n.id, n.label)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter" || ev.key === " ") {
                          ev.preventDefault();
                          handleSelect(n.id, n.label);
                        }
                      }}
                    >
                      <rect
                        class="mermaid-node-rect"
                        x={n.x}
                        y={n.y}
                        width={n.w}
                        height={n.h}
                        rx={rx()}
                      />
                      <text
                        class="mermaid-node-text"
                        x={n.x + n.w / 2}
                        y={n.y + n.h / 2 + 4}
                        text-anchor="middle"
                      >
                        {n.label.slice(0, 22)}
                      </text>
                    </g>
                  );
                }}
              </For>
            </svg>
          );
        })()}
      </Show>
    </div>
  );
}
