import type { CaseData, HypothesisStatus } from '../types';

export type NodeKind = 'alert' | 'ip' | 'domain' | 'event' | 'evidence' | 'hypothesis';

export interface GraphNode {
  id: string;   // префикс вида разделяет одинаковые raw-id: 'ip:8.8.8.8', 'event:Cabc123'
  label: string;
  kind: NodeKind;
  status?: HypothesisStatus; // только у гипотез - красим по статусу
}

export interface GraphEdge {
  from: string;
  to: string;
  label?: string;
}

export interface CaseGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

// длинные подписи ломают раскладку графа - обрезаем
const shorten = (text: string, limit = 28): string =>
  text.length > limit ? `${text.slice(0, limit - 1)}…` : text;

const eventIdOf = (rawId: string): string => `event:${rawId}`;
const evidenceIdOf = (rawId: string): string => `evidence:${rawId}`;
const ipIdOf = (ip: string): string => `ip:${ip}`;
const domainIdOf = (domain: string): string => `domain:${domain}`;

export function buildGraph(caseData: CaseData): CaseGraph {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const seenNodeIds = new Set<string>();

  const addNode = (node: GraphNode): void => {
    if (seenNodeIds.has(node.id)) return;
    seenNodeIds.add(node.id);
    nodes.push(node);
  };

  // IP-узлы уникальны по Set-у идентификаторов
  const addIp = (ip: string): string | null => {
    if (!ip) return null;
    addNode({ id: ipIdOf(ip), label: ip, kind: 'ip' });
    return ipIdOf(ip);
  };

  // 1. alert - точка входа расследования
  addNode({ id: 'alert', label: shorten(caseData.alert.title), kind: 'alert' });
  const alertSrcId = addIp(caseData.alert.src_ip);
  if (alertSrcId) edges.push({ from: 'alert', to: alertSrcId, label: 'src' });
  addIp(caseData.alert.dst_ip);

  // события, существующие в кейсе, - чтобы не строить рёбра в никуда
  const knownEventIds = new Set(caseData.events.map((event) => event.id));

  // 2. события: ip(src) -> событие -> ip(dst); dns-события ведут к домену
  for (const event of caseData.events) {
    const node = eventIdOf(event.id);
    addNode({ id: node, label: eventLabel(event), kind: 'event' });

    const srcId = addIp(event.src_ip);
    if (srcId) edges.push({ from: srcId, to: node });

    const dstId = addIp(event.dst_ip);
    if (dstId) edges.push({ from: node, to: dstId });

    if (event.type === 'dns' && event.query) {
      addNode({ id: domainIdOf(event.query), label: shorten(event.query), kind: 'domain' });
      edges.push({ from: node, to: domainIdOf(event.query) });
    }
  }

  // 3. доказательства - к своим событиям
  for (const evidence of caseData.evidence) {
    const node = evidenceIdOf(evidence.id);
    addNode({ id: node, label: shorten(evidence.description || evidence.id), kind: 'evidence' });
    for (const rawId of evidence.event_ids) {
      if (knownEventIds.has(rawId)) {
        edges.push({ from: eventIdOf(rawId), to: node, label: 'evidence' });
      }
    }
  }

  // 4. гипотезы - опираются на доказательства
  for (const hypothesis of caseData.hypotheses) {
    addNode({
      id: `hyp:${hypothesis.id}`,
      label: shorten(hypothesis.title),
      kind: 'hypothesis',
      status: hypothesis.status,
    });
    for (const rawId of hypothesis.evidence_ids) {
      if (seenNodeIds.has(evidenceIdOf(rawId))) {
        edges.push({ from: evidenceIdOf(rawId), to: `hyp:${hypothesis.id}` });
      }
    }
  }

  return { nodes, edges };
}

function eventLabel(event: CaseData['events'][number]): string {
  if (event.type === 'dns') {
    return shorten(event.query ?? 'dns query');
  }
  const port = event.dst_port ? `:${event.dst_port}` : '';
  return shorten(`${event.dst_ip}${port}`);
}
