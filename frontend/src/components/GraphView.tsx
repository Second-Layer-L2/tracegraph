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
  // клик по узлу: id вида 'event:Cabc123', 'ip:8.8.8.8', 'hyp:hyp-1', ...
  onNodeClick?: (rawNodeId: string) => void;
  // клик по пустому месту канваса - снять подсветку и закрыть детали
  onBackgroundClick?: () => void;
}

export function GraphView({ graph, onNodeClick, onBackgroundClick }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);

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

    // исходные стили - чтобы снять подсветку без пересборки графа
    const nodeStyle = new Map(nodeOptions.map((option) => [String(option.id), { color: option.color, font: option.font }]));
    const edgeStyle = new Map(edgeOptions.map((option) => [String(option.id), { color: option.color, font: option.font }]));

    const restore = (): void => {
      nodes.update([...nodeStyle].map(([id, style]) => ({ id, ...style })));
      edges.update([...edgeStyle].map(([id, style]) => ({ id, ...style })));
    };

    // клик по узлу: тускнеет всё, что не связано с ним напрямую
    const highlight = (nodeId: string): void => {
      const keep = new Set<string>([nodeId, ...network.getConnectedNodes(nodeId).map(String)]);
      const dimmed = graph.nodes.filter((node) => !keep.has(node.id));
      nodes.update(dimmed.map((node) => ({ id: node.id, color: DIM_NODE, font: { color: DIM_FONT } })));

      const keepEdges = new Set(network.getConnectedEdges(nodeId));
      const dimEdges = graph.edges
        .map((_, index) => String(index))
        .filter((id) => !keepEdges.has(id))
        .map((id) => ({ id, color: DIM_EDGE, font: { color: DIM_EDGE_FONT } }));
      edges.update(dimEdges);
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

  return (
    <section className="panel" aria-label="Graph">
      <h2 className="panel__title">
        Граф расследования <span className="count">{graph.nodes.length} узлов</span>
      </h2>
      <div ref={containerRef} className="graph-view" />
    </section>
  );
}
