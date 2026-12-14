import { useEffect, useRef } from 'react';
import { DataSet } from 'vis-data';
import { Network } from 'vis-network/standalone';
import type { Edge, Node } from 'vis-network/standalone';
import type { CaseGraph, GraphNode } from '../lib/graph';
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

interface Props {
  graph: CaseGraph;
  // выбранные события (буфер evidence) - подсвечиваются золотым свечением
  selectedEventIds?: string[];
  // клик по узлу: id вида 'event:Cabc123', 'ip:8.8.8.8', 'hyp:hyp-1', ...
  onNodeClick?: (rawNodeId: string) => void;
  // клик по пустому месту канваса - снять подсветку и закрыть детали
  onBackgroundClick?: () => void;
}

export function GraphView({ graph, selectedEventIds, onNodeClick, onBackgroundClick }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const applyMarksRef = useRef<((ids: string[]) => void) | null>(null);

  // последние колбэки - в ref: родитель пересоздаёт их на каждый рендер,
  // но это не должно пересоздавать vis-сеть (иначе физика перезапускается).
  // обновление в эффекте без зависимостей - свежие колбэки после каждого рендера
  const handlersRef = useRef({ onNodeClick, onBackgroundClick });
  useEffect(() => {
    handlersRef.current = { onNodeClick, onBackgroundClick };
  });

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const nodeOptions = graph.nodes.map((node) => ({
      id: node.id,
      label: node.label,
      shape: node.kind === 'alert' || node.kind === 'hypothesis' || node.kind === 'evidence' ? 'box' : 'dot',
      color: {
        background: node.status ? STATUS_COLORS[node.status] ?? GROUP_COLORS[node.kind] : GROUP_COLORS[node.kind],
        border: node.status ? STATUS_COLORS[node.status] ?? GROUP_COLORS[node.kind] : GROUP_COLORS[node.kind],
      },
      font: { color: '#e6edf3', size: 12 },
      // alert - самый крупный узел, гипотезы чуть меньше
      size: node.kind === 'alert' ? 26 : node.kind === 'hypothesis' ? 20 : 12,
      title: node.label,
    }));

    const nodes = new DataSet<Node>(nodeOptions);

    const edgeOptions = graph.edges.map((edge, index) => ({
      id: String(index), // явный id - нужен для приглушения рёбер по индексу
      from: edge.from,
      to: edge.to,
      label: edge.label,
      arrows: 'to',
      color: { color: '#30363d', highlight: '#58a6ff' },
      font: { size: 10, color: '#6e7781' },
    }));

    const edges = new DataSet<Edge>(edgeOptions);

    const network = new Network(container, { nodes, edges }, {
      groups: Object.fromEntries(
        Object.entries(GROUP_COLORS).map(([kind, color]) => [kind, { color: { background: color, border: color } }]),
      ),
      interaction: { hover: true, tooltipDelay: 120 },
      physics: { solver: 'forceAtlas2Based', forceAtlas2Based: { gravitationalConstant: -40 } },
    });

    // исходные стили - чтобы снять подсветку без пересборки графа;
    // shadow - в базе: свечение буфера переживает restore()/highlight()
    type NodeBaseStyle = { color: Node['color']; font: Node['font']; shadow?: Node['shadow'] };
    const nodeStyle = new Map<string, NodeBaseStyle>(
      nodeOptions.map((option) => [String(option.id), { color: option.color, font: option.font }]),
    );
    const edgeStyle = new Map(edgeOptions.map((option) => [String(option.id), { color: option.color, font: option.font }]));

    // что затемнено прямо сейчас: подсветка переключается дельтой,
    // а не "затемнить всех заново" - иначе стили накапливаются между кликами
    let dimmedNodes = new Set<string>();
    let dimmedEdges = new Set<string>();

    // золотое свечение событий из буфера evidence: мутируем базу nodeStyle,
    // чтобы restore()/highlight() всегда возвращали актуальный вид.
    // дим не трогает поле shadow, поэтому свечение видно и сквозь приглушение
    const GOLD = '#bf8700';
    const NO_SHADOW = { color: 'rgba(0,0,0,0)', size: 0, x: 0, y: 0 };
    const eventNodeIds = new Set(graph.nodes.filter((node) => node.kind === 'event').map((node) => node.id));
    const originalNodeStyle = new Map(nodeOptions.map((option) => [String(option.id), { color: option.color, font: option.font }]));
    const marked = new Set<string>();

    const applyMarks = (selected: string[]): void => {
      const next = new Set(selected.map((raw) => `event:${raw}`).filter((id) => eventNodeIds.has(id)));
      const changed = [...marked].filter((id) => !next.has(id)).concat([...next].filter((id) => !marked.has(id)));
      for (const id of changed) {
        const orig = originalNodeStyle.get(id);
        if (!orig) continue;
        const isMarked = next.has(id);
        const style = {
          color: isMarked ? { ...orig.color, border: GOLD } : orig.color,
          font: orig.font,
          shadow: isMarked ? { color: GOLD, size: 10, x: 0, y: 0 } : NO_SHADOW,
        };
        nodeStyle.set(id, { color: style.color, font: style.font, shadow: style.shadow });
        // на затемнённых узлах цвет и шрифт принадлежат диму - меняем только свечение
        if (!dimmedNodes.has(id)) nodes.update([{ id, ...style }]);
        else nodes.update([{ id, shadow: style.shadow }]);
      }
      marked.clear();
      next.forEach((id) => marked.add(id));
    };
    applyMarksRef.current = applyMarks;

    const restore = (): void => {
      if (dimmedNodes.size === 0 && dimmedEdges.size === 0) return;
      nodes.update([...dimmedNodes].map((id) => ({ id, ...(nodeStyle.get(id) ?? {}) })));
      edges.update([...dimmedEdges].map((id) => ({ id, ...(edgeStyle.get(id) ?? {}) })));
      dimmedNodes = new Set();
      dimmedEdges = new Set();
    };

    // клик по узлу: тускнеет всё, что не связано с ним напрямую
    const highlight = (nodeId: string): void => {
      const keep = new Set<string>([nodeId, ...network.getConnectedNodes(nodeId).map(String)]);
      const keepEdges = new Set(network.getConnectedEdges(nodeId));

      // вернуть яркость: был затемнён прошлым кликом -> попал в новое окружение
      const relight = [...dimmedNodes].filter((id) => keep.has(id));
      nodes.update(relight.map((id) => ({ id, ...(nodeStyle.get(id) ?? {}) })));

      // затемнить: не в окружении и ещё не затемнён (повтор не сбрасывает подсветку)
      const toDim = graph.nodes
        .filter((node) => !keep.has(node.id) && !dimmedNodes.has(node.id))
        .map((node) => ({ id: node.id, color: DIM_NODE, font: { color: DIM_FONT } }));
      nodes.update(toDim);

      const relightEdges = [...dimmedEdges].filter((id) => keepEdges.has(id));
      edges.update(relightEdges.map((id) => ({ id, ...(edgeStyle.get(id) ?? {}) })));

      const toDimEdges = graph.edges
        .map((_, index) => String(index))
        .filter((id) => !keepEdges.has(id) && !dimmedEdges.has(id))
        .map((id) => ({ id, color: DIM_EDGE, font: { color: DIM_EDGE_FONT } }));
      edges.update(toDimEdges);

      dimmedNodes = new Set(graph.nodes.filter((node) => !keep.has(node.id)).map((node) => node.id));
      dimmedEdges = new Set(
        graph.edges.map((_, index) => String(index)).filter((id) => !keepEdges.has(id)),
      );
    };

    network.on('click', (params: { nodes: string[] }) => {
      const nodeId = params.nodes?.[0];
      if (!nodeId) {
        restore();
        handlersRef.current.onBackgroundClick?.();
        return;
      }
      highlight(nodeId);
      handlersRef.current.onNodeClick?.(nodeId);
    });

    return () => {
      network.destroy();
    };
    // сеть живёт, пока не сменится кейс: колбэки читаются из handlersRef
  }, [graph]);

  // свечение буфера: применяется после создания сети и при каждом изменении выбора
  useEffect(() => {
    applyMarksRef.current?.(selectedEventIds ?? []);
  }, [selectedEventIds, graph]);

  return (
    <section className="panel" aria-label="Graph">
      <h2 className="panel__title">
        Граф расследования <span className="count">{graph.nodes.length} узлов</span>
      </h2>
      <div ref={containerRef} className="graph-view" />
    </section>
  );
}
