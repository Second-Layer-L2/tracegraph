import type { CaseData, HypothesisStatus } from '../types';
import type { Artifact } from './detect';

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

// регистрируемый домен: последние две метки ("k7fp2.dnsflick.net" -> "dnsflick.net").
// упрощение: .co.uk и прочие публичные суффиксы не учитываем - для демо хватает двух меток
export function registrableDomain(query: string): string {
  const labels = query.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  return labels.slice(-2).join('.');
}

// детект вынесен в lib/detect.ts: runDetectors(caseData, settings) возвращает
// артефакты (beacon/dns_tunnel/dga). Сам граф строится ТОЛЬКО из данных кейса:
// бейджи артефактов меняют подписи узлов, но не топологию, поэтому они
// накладываются в GraphView отдельным diff-ом - смена порогов больше не
// пересоздаёт vis-сеть и не сбрасывает раскладку.

export function buildGraph(caseData: CaseData): CaseGraph {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const seenNodeIds = new Set<string>();

  const addNode = (node: GraphNode): void => {
    if (seenNodeIds.has(node.id)) return;
    seenNodeIds.add(node.id);
    nodes.push(node);
  };

  // IP-узлы уникальны по Set-у идентификаторов; beacon-период добавляется в
  // GraphView как бейдж (artifactBadges), чтобы пороги не трогали топологию
  const addIp = (ip: string): string | null => {
    if (!ip) return null;
    addNode({ id: ipIdOf(ip), label: ip, kind: 'ip' });
    return ipIdOf(ip);
  };

  // 1. подсчёт запросов на каждый регистрируемый домен,
  //    чтобы показать нагрузку прямо в подписи узла
  const domainCounts = new Map<string, number>();
  for (const event of caseData.events) {
    if (event.type === 'dns' && event.query) {
      const reg = registrableDomain(event.query);
      domainCounts.set(reg, (domainCounts.get(reg) ?? 0) + 1);
    }
  }

  // 2. alert - точка входа расследования
  addNode({ id: 'alert', label: shorten(caseData.alert.title), kind: 'alert' });
  const alertSrcId = addIp(caseData.alert.src_ip);
  if (alertSrcId) edges.push({ from: 'alert', to: alertSrcId, label: 'src' });
  addIp(caseData.alert.dst_ip);

  // события, существующие в кейсе, - чтобы не строить рёбра в никуда
  const knownEventIds = new Set(caseData.events.map((event) => event.id));

  // 3. события: ip(src) -> событие -> ip(dst); dns-события ведут к агрегированному домену
  for (const event of caseData.events) {
    const node = eventIdOf(event.id);
    addNode({ id: node, label: eventLabel(event), kind: 'event' });

    const srcId = addIp(event.src_ip);
    if (srcId) edges.push({ from: srcId, to: node });

    const dstId = addIp(event.dst_ip);
    if (dstId) edges.push({ from: node, to: dstId });

    if (event.type === 'dns' && event.query) {
      const reg = registrableDomain(event.query);
      const count = domainCounts.get(reg) ?? 1;
      // предупреждение детектора - бейдж второй строкой, накладывается в GraphView
      const label = count > 1 ? `${reg} (+${count})` : reg;
      addNode({ id: domainIdOf(reg), label: shorten(label), kind: 'domain' });
      edges.push({ from: node, to: domainIdOf(reg) });
    }
  }

  // 4. доказательства - к своим событиям
  for (const evidence of caseData.evidence) {
    const node = evidenceIdOf(evidence.id);
    addNode({ id: node, label: shorten(evidence.description || evidence.id), kind: 'evidence' });
    for (const rawId of evidence.event_ids) {
      if (knownEventIds.has(rawId)) {
        edges.push({ from: eventIdOf(rawId), to: node, label: 'evidence' });
      }
    }
  }

  // 5. гипотезы - опираются на доказательства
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

// ---------- бейджи артефактов ------------------------------------------------

// id узла графа -> вторая строка подписи ('≈1m' для beacon-IP, '⚠ dns-туннель'
// для домена). Ключ артефакта совпадает с id узла ('ip:...', 'domain:...').
export function artifactBadges(artifacts: Artifact[]): Map<string, string> {
  const badges = new Map<string, string>();
  for (const artifact of artifacts) {
    if (artifact.kind === 'beacon' && artifact.period) {
      badges.set(artifact.key, artifact.period);
    } else if (artifact.kind === 'dns_tunnel' || artifact.kind === 'dga') {
      const mark = artifact.kind === 'dns_tunnel' ? 'dns-туннель' : 'dga';
      badges.set(artifact.key, `⚠ ${mark}`);
    }
  }
  return badges;
}

// подпись узла с бейджем второй строкой (обрезается той же shorten-логикой)
export function withBadge(label: string, badge?: string): string {
  if (!badge) return label;
  return shorten(`${label}\n${badge}`);
}

function eventLabel(event: CaseData['events'][number]): string {
  if (event.type === 'dns') {
    return shorten(event.query ?? 'dns query');
  }
  const port = event.dst_port ? `:${event.dst_port}` : '';
  return shorten(`${event.dst_ip}${port}`);
}
