import { useEffect, useRef } from 'react';
import { DataSet } from 'vis-data';
import { Network } from 'vis-network/standalone';
import type { Edge, Node } from 'vis-network/standalone';
import type { CaseGraph, GraphEdge, GraphNode } from '../lib/graph';
import type { Artifact } from '../lib/detect';
import { artifactBadges, withBadge } from '../lib/graph';
import './GraphView.css';

// цвета типов узлов совпадают с палитрой кейса
const GROUP_COLORS: Record<GraphNode['kind'], string> = {
  alert: '#e5534b',
  ip: '#8256d0',
  domain: '#2da44e',
  event: '#57606a',
  evidence: '#bf8700',
  hypothesis: '#0969da',
};

// статус гипотезы перекрашивает её узел
const STATUS_COLORS: Record<string, string> = {
  Supported: '#1a7f37',
  Rejected: '#cf222e',
  Unresolved: '#6e7781',
};

// "приглушённый" вид узлов и рёбер, не связанных с выбранным
const DIM_NODE = { background: '#161b22', border: '#30363d', highlight: '#30363d' };
const DIM_FONT = '#484f58';
const DIM_EDGE = { color: '#21262d', highlight: '#21262d' };
const DIM_EDGE_FONT = '#21262d';

const GOLD = '#bf8700';
const NO_SHADOW = { color: 'rgba(0,0,0,0)', size: 0, x: 0, y: 0 };

// конкретные формы опций: color всегда объект, поэтому spread/сравнения
// в diff-логике типобезопасны (Node['color'] в vis - это string | объект)
interface NodeOption {
  id: string;
  label: string;
  shape: 'box' | 'dot';
  color: { background: string; border: string };
  font: { color: string; size: number };
  size: number;
  title: Node['title'];
  // стартовые координаты инкрементальных вставок (vis читает их при add)
  x?: number;
  y?: number;
}

interface EdgeOption {
  id: string;
  from: string;
  to: string;
  label?: string;
  arrows: 'to';
  color: { color: string; highlight: string };
  font: { size: number; color: string };
}

type NodeStyle = { color: NodeOption['color']; font: NodeOption['font']; size: number; shadow?: Node['shadow'] };
type EdgeStyle = { color: EdgeOption['color']; font: EdgeOption['font'] };

// всё состояние сети - в одном ref-объекте: сеть живёт между рендерами,
// а данные (граф/бейджи/выбор) применяются к ней инкрементальными diff-ом
interface GraphState {
  network: Network;
  nodes: DataSet<Node>;
  edges: DataSet<Edge>;
  nodeStyle: Map<string, NodeStyle>;
  edgeStyle: Map<string, EdgeStyle>;
  originalNodeStyle: Map<string, NodeStyle>;
  marked: Set<string>;
  dimmedNodes: Set<string>;
  dimmedEdges: Set<string>;
  eventNodeIds: Set<string>;
  highlighted: string | null;
  graph: CaseGraph;
}

interface Props {
  graph: CaseGraph;
  // артефакты детекторов: их бейджи меняют ТОЛЬКО подписи узлов - применяются
  // дельтой по DataSet, без пересоздания сети (раскладка не сбрасывается,
  // физика не перезапускается при движении порогов)
  artifacts?: Artifact[];
  // выбранные события (буфер evidence) - подсвечиваются золотым свечением
  selectedEventIds?: string[];
  // клик по узлу: id вида 'event:Cabc123', 'ip:8.8.8.8', 'hyp:hyp-1', ...
  onNodeClick?: (rawNodeId: string) => void;
  // клик по пустому месту канваса - снять подсветку и закрыть детали
  onBackgroundClick?: () => void;
}

// всплывающая подсказка vis-network для строки отдаётся как DOM-элемент с
// textContent: содержимое кейса (домены из логов, описание алерта) никогда
// не станет HTML, даже если библиотека где-то вернётся к innerHTML
function safeTitle(text: string): NodeOption['title'] {
  const element = document.createElement('div');
  element.textContent = text;
  return element as unknown as NodeOption['title'];
}

// стабильный id ребра из его концов и подписи: нужен, чтобы diff рёбер
// переживал изменения графа (старые индексные id "плыли" при вставках)
function stableEdgeId(edge: GraphEdge, duplicates: Map<string, number>): string {
  const base = `${edge.from}->${edge.to}${edge.label ? `|${edge.label}` : ''}`;
  const seen = duplicates.get(base) ?? 0;
  duplicates.set(base, seen + 1);
  return seen === 0 ? base : `${base}#${seen}`;
}

function nodeOptionsOf(graph: CaseGraph, artifacts: Artifact[]): NodeOption[] {
  const badges = artifactBadges(artifacts);
  return graph.nodes.map((node) => {
    const label = withBadge(node.label, badges.get(node.id));
    const kindColor = node.status ? STATUS_COLORS[node.status] ?? GROUP_COLORS[node.kind] : GROUP_COLORS[node.kind];
    return {
      id: node.id,
      label,
      shape: node.kind === 'alert' || node.kind === 'hypothesis' || node.kind === 'evidence' ? 'box' : 'dot',
      color: { background: kindColor, border: kindColor },
      font: { color: '#e6edf3', size: 12 },
      // alert - самый крупный узел, гипотезы чуть меньше
      size: node.kind === 'alert' ? 26 : node.kind === 'hypothesis' ? 20 : 12,
      title: safeTitle(node.label),
    };
  });
}

function edgeOptionsOf(graph: CaseGraph): EdgeOption[] {
  const duplicates = new Map<string, number>();
  return graph.edges.map((edge) => ({
    id: stableEdgeId(edge, duplicates),
    from: edge.from,
    to: edge.to,
    label: edge.label,
    arrows: 'to',
    color: { color: '#30363d', highlight: '#58a6ff' },
    font: { size: 10, color: '#6e7781' },
  }));
}

// стартовые координаты инкрементально добавленных узлов: без них vis ставит
// новую ноду в (0,0) и расталкивает весь устоявшийся граф заново. Узел с
// соседями стартует из их центроида, изолированный - правее текущей границы.
function assignInitialPositions(
  added: NodeOption[],
  graph: CaseGraph,
  existingPositions: Record<string, { x: number; y: number }>,
): void {
  if (Object.keys(existingPositions).length === 0) return;

  const neighbors = new Map<string, string[]>();
  for (const edge of graph.edges) {
    (neighbors.get(edge.from) ?? neighbors.set(edge.from, []).get(edge.from)!).push(edge.to);
    (neighbors.get(edge.to) ?? neighbors.set(edge.to, []).get(edge.to)!).push(edge.from);
  }

  const centroid = (ids: string[]): { x: number; y: number } | null => {
    const points = ids.map((id) => existingPositions[id]).filter(Boolean);
    if (points.length === 0) return null;
    return {
      x: points.reduce((sum, p) => sum + p.x, 0) / points.length,
      y: points.reduce((sum, p) => sum + p.y, 0) / points.length,
    };
  };

  const xs = Object.values(existingPositions);
  const rightEdge = Math.max(...xs.map((p) => p.x));

  added.forEach((option, index) => {
    const spot = centroid(neighbors.get(option.id) ?? []);
    if (spot) {
      option.x = spot.x + (index % 4) * 14;
      option.y = spot.y + (index % 3) * 12;
    } else {
      option.x = rightEdge + 300 + (index % 4) * 40;
      option.y = -80 + (index % 5) * 60;
    }
  });
}

// вернуть базовые стили: подсветка снимается дельтой, а не "затемнить всех заново"
function restoreState(state: GraphState): void {
  if (state.dimmedNodes.size === 0 && state.dimmedEdges.size === 0) return;
  state.nodes.update([...state.dimmedNodes].map((id) => ({ id, ...(state.nodeStyle.get(id) ?? {}) })));
  state.edges.update([...state.dimmedEdges].map((id) => ({ id, ...(state.edgeStyle.get(id) ?? {}) })));
  state.dimmedNodes = new Set();
  state.dimmedEdges = new Set();
}

// клик по узлу: тускнеет всё, что не связано с ним напрямую
function highlightState(state: GraphState, nodeId: string): void {
  state.highlighted = nodeId;
  const keep = new Set<string>([nodeId, ...state.network.getConnectedNodes(nodeId).map(String)]);
  const keepEdges = new Set(state.network.getConnectedEdges(nodeId));

  // вернуть яркость: был затемнён прошлым кликом -> попал в новое окружение
  const relight = [...state.dimmedNodes].filter((id) => keep.has(id));
  state.nodes.update(relight.map((id) => ({ id, ...(state.nodeStyle.get(id) ?? {}) })));

  // затемнить: не в окружении и ещё не затемнён (повтор не сбрасывает подсветку)
  const toDim = state.graph.nodes
    .filter((node) => !keep.has(node.id) && !state.dimmedNodes.has(node.id))
    .map((node) => ({ id: node.id, color: DIM_NODE, font: { color: DIM_FONT } }));
  state.nodes.update(toDim);

  const relightEdges = [...state.dimmedEdges].filter((id) => keepEdges.has(id));
  state.edges.update(relightEdges.map((id) => ({ id, ...(state.edgeStyle.get(id) ?? {}) })));

  const edgeIds = state.edges.getIds().map(String);
  const toDimEdges = edgeIds
    .filter((id) => !keepEdges.has(id) && !state.dimmedEdges.has(id))
    .map((id) => ({ id, color: DIM_EDGE, font: { color: DIM_EDGE_FONT } }));
  state.edges.update(toDimEdges);

  state.dimmedNodes = new Set(state.nodes.getIds().map(String).filter((id) => !keep.has(id)));
  state.dimmedEdges = new Set(edgeIds.filter((id) => !keepEdges.has(id)));
}

// золотое свечение событий из буфера evidence: мутируем базу nodeStyle,
// чтобы restore()/highlight() всегда возвращали актуальный вид.
// дим не трогает поле shadow, поэтому свечение видно и сквозь приглушение
function applyMarksState(state: GraphState, selected: string[]): void {
  const next = new Set(
    selected.map((raw) => `event:${raw}`).filter((id) => state.eventNodeIds.has(id)),
  );
  const changed = [...state.marked].filter((id) => !next.has(id))
    .concat([...next].filter((id) => !state.marked.has(id)));
  for (const id of changed) {
    const orig = state.originalNodeStyle.get(id);
    if (!orig) continue;
    const isMarked = next.has(id);
    const style = {
      color: isMarked ? { ...orig.color, border: GOLD } : orig.color,
      font: orig.font,
      shadow: isMarked ? { color: GOLD, size: 10, x: 0, y: 0 } : NO_SHADOW,
    };
    state.nodeStyle.set(id, { color: style.color, font: style.font, size: orig.size, shadow: style.shadow });
    // на затемнённых узлах цвет и шрифт принадлежат диму - меняем только свечение
    if (!state.dimmedNodes.has(id)) state.nodes.update([{ id, ...style }]);
    else state.nodes.update([{ id, shadow: style.shadow }]);
  }
  state.marked = next;
}

export function GraphView({ graph, artifacts = [], selectedEventIds, onNodeClick, onBackgroundClick }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const stateRef = useRef<GraphState | null>(null);

  // последние колбэки - в ref: родитель пересоздаёт их на каждый рендер,
  // но это не должно пересоздавать vis-сеть (иначе физика перезапускается).
  // обновление в эффекте без зависимостей - свежие колбэки после каждого рендера
  const handlersRef = useRef({ onNodeClick, onBackgroundClick });
  useEffect(() => {
    handlersRef.current = { onNodeClick, onBackgroundClick };
  });

  // сеть создаётся один раз за время жизни компонента; смены кейса, гипотез,
  // evidence и порогов детекторов приходят как диффы по DataSet-ам
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const nodes = new DataSet<Node>([]);
    const edges = new DataSet<Edge>([]);

    const network = new Network(container, { nodes, edges }, {
      groups: Object.fromEntries(
        Object.entries(GROUP_COLORS).map(([kind, color]) => [kind, { color: { background: color, border: color } }]),
      ),
      interaction: { hover: true, tooltipDelay: 120 },
      physics: { solver: 'forceAtlas2Based', forceAtlas2Based: { gravitationalConstant: -40 } },
    });

    stateRef.current = {
      network,
      nodes,
      edges,
      nodeStyle: new Map(),
      edgeStyle: new Map(),
      originalNodeStyle: new Map(),
      marked: new Set(),
      dimmedNodes: new Set(),
      dimmedEdges: new Set(),
      eventNodeIds: new Set(),
      highlighted: null,
      graph: { nodes: [], edges: [] },
    };

    network.on('click', (params: { nodes: string[] }) => {
      const state = stateRef.current;
      if (!state) return;
      const nodeId = params.nodes?.[0];
      if (!nodeId) {
        restoreState(state);
        state.highlighted = null;
        handlersRef.current.onBackgroundClick?.();
        return;
      }
      highlightState(state, nodeId);
      handlersRef.current.onNodeClick?.(nodeId);
    });

    return () => {
      network.destroy();
      stateRef.current = null;
    };
  }, []);

  // инкрементальная синхронизация: граф и бейджи артефактов -> diff по DataSet-ам.
  // смена порогов детекторов обычно меняет только подписи (label) - узлы не
  // двигаются, физика не перезапускается; полная пересборка больше не нужна
  useEffect(() => {
    const state = stateRef.current;
    if (!state) return;
    state.graph = graph;

    const nodeOptions = nodeOptionsOf(graph, artifacts);
    const edgeOptions = edgeOptionsOf(graph);

    const desiredNodes = new Map(nodeOptions.map((option) => [option.id, option]));
    const desiredEdges = new Map(edgeOptions.map((option) => [option.id, option]));
    const currentNodes = new Set(state.nodes.getIds().map(String));
    const currentEdges = new Set(state.edges.getIds().map(String));

    const nodesToAdd = nodeOptions.filter((option) => !currentNodes.has(option.id));
    const nodesToRemove = [...currentNodes].filter((id) => !desiredNodes.has(id));
    const edgesToAdd = edgeOptions.filter((option) => !currentEdges.has(option.id));
    const edgesToRemove = [...currentEdges].filter((id) => !desiredEdges.has(id));

    // изменившиеся узлы: подпись (бейджи) или цвет/размер (статус гипотезы)
    const nodesToUpdate: NodeOption[] = [];
    let colorChanged = false;
    for (const option of nodeOptions) {
      if (!currentNodes.has(option.id)) continue;
      const previous = state.nodeStyle.get(option.id);
      const styleChanged =
        !previous ||
        previous.size !== option.size ||
        JSON.stringify(previous.color) !== JSON.stringify(option.color);
      const labelChanged = (state.nodes.get(option.id) as Node | null)?.label !== option.label;
      if (styleChanged || labelChanged) {
        nodesToUpdate.push(option);
      }
      if (styleChanged) colorChanged = true;
    }

    const edgesToUpdate: EdgeOption[] = [];
    for (const option of edgeOptions) {
      if (!currentEdges.has(option.id)) continue;
      const previous = state.edges.get(option.id) as Edge | null;
      if (previous && (previous.label ?? '') !== (option.label ?? '')) {
        edgesToUpdate.push(option);
      }
    }

    const structural =
      nodesToAdd.length > 0 || nodesToRemove.length > 0 ||
      edgesToAdd.length > 0 || edgesToRemove.length > 0 || colorChanged;

    if (structural) {
      restoreState(state); // снимаем дим, пока все узлы ещё существуют
      if (edgesToRemove.length > 0) state.edges.remove(edgesToRemove);
      if (nodesToRemove.length > 0) state.nodes.remove(nodesToRemove);
      if (nodesToAdd.length > 0) {
        // инкрементальная вставка (появились evidence/гипотезы) - новые узлы
        // стартуют возле соседей, чтобы физика не пересобирала весь граф;
        // полная смена кейса - даём vis обычную раскладку с нуля
        if (currentNodes.size > 0 && nodesToAdd.length <= 10) {
          assignInitialPositions(nodesToAdd, graph, state.network.getPositions());
        }
        state.nodes.add(nodesToAdd);
      }
      if (edgesToAdd.length > 0) state.edges.add(edgesToAdd);
    }
    if (nodesToUpdate.length > 0) state.nodes.update(nodesToUpdate);
    if (edgesToUpdate.length > 0) state.edges.update(edgesToUpdate);

    // базовые стили заново - restore()/highlight() работают с актуальной базой
    state.nodeStyle = new Map(
      nodeOptions.map((option) => [option.id, { color: option.color, font: option.font, size: option.size }]),
    );
    state.edgeStyle = new Map(
      edgeOptions.map((option) => [option.id, { color: option.color, font: option.font }]),
    );
    state.originalNodeStyle = new Map(
      nodeOptions.map((option) => [option.id, { color: option.color, font: option.font, size: option.size }]),
    );
    state.eventNodeIds = new Set(graph.nodes.filter((node) => node.kind === 'event').map((node) => node.id));

    if (structural) {
      state.marked = new Set(); // applyMarks восстановит свечение по выбранному буферу
      // вернуть подсветку выбранного узла, если он дожил до нового графа
      if (state.highlighted && desiredNodes.has(state.highlighted)) {
        highlightState(state, state.highlighted);
      } else {
        state.highlighted = null;
      }
    }
  }, [graph, artifacts]);

  // свечение буфера: применяется после каждой синхронизации и при смене выбора
  useEffect(() => {
    const state = stateRef.current;
    if (state) applyMarksState(state, selectedEventIds ?? []);
  }, [selectedEventIds, graph, artifacts]);

  return (
    <section className="panel" aria-label="Graph">
      <h2 className="panel__title">
        Граф расследования <span className="count">{graph.nodes.length} узлов</span>
      </h2>
      <div ref={containerRef} className="graph-view" />
    </section>
  );
}
