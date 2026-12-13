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

interface Props {
  graph: CaseGraph;
  onNodeClick?: (rawNodeId: string) => void;
}

export function GraphView({ graph, onNodeClick }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const nodes = new DataSet<Node>(
      graph.nodes.map((node) => ({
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
      })),
    );

    const edges = new DataSet<Edge>(
      graph.edges.map((edge) => ({
        from: edge.from,
        to: edge.to,
        label: edge.label,
        arrows: 'to',
        color: { color: '#30363d', highlight: '#58a6ff' },
        font: { size: 10, color: '#6e7781' },
      })),
    );

    const network = new Network(container, { nodes, edges }, {
      groups: Object.fromEntries(
        Object.entries(GROUP_COLORS).map(([kind, color]) => [kind, { color: { background: color, border: color } }]),
      ),
      interaction: { hover: true, tooltipDelay: 120 },
      physics: { solver: 'forceAtlas2Based', forceAtlas2Based: { gravitationalConstant: -40 } },
    });

    // клик по гипотезе активирует её в правой колонке
    network.on('click', (params: { nodes: string[] }) => {
      const nodeId = params.nodes?.[0];
      if (nodeId && onNodeClick?.(nodeId)) {
        network.selectNodes([nodeId]);
      }
    });

    return () => {
      network.destroy();
    };
  }, [graph, onNodeClick]);

  return (
    <section className="panel" aria-label="Graph">
      <h2 className="panel__title">
        Граф расследования <span className="count">{graph.nodes.length} узлов</span>
      </h2>
      <div ref={containerRef} className="graph-view" />
    </section>
  );
}
