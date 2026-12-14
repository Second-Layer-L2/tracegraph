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

// регистрируемый домен: последние две метки ("k7fp2.dnsflick.net" -> "dnsflick.net").
// упрощение: .co.uk и прочие публичные суффиксы не учитываем - для демо хватает двух меток
export function registrableDomain(query: string): string {
  const labels = query.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  return labels.slice(-2).join('.');
}

// beacon-период: >=5 conn-событий к одному dst с регулярными интервалами.
// Возвращает строку вида "≈1m"/"≈30s" или null, если поведение не beacon.
// Регулярность меряем MAD-ом (медианное отклонение): рваные интервалы - не beacon
function beaconPeriod(times: number[]): string | null {
  if (times.length < 5) return null;
  const intervals: number[] = [];
  for (let i = 1; i < times.length; i++) {
    intervals.push((times[i] - times[i - 1]) / 1000);
  }
  const sorted = [...intervals].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)];
  const deviations = intervals.map((x) => Math.abs(x - median)).sort((a, b) => a - b);
  const mad = deviations[Math.floor(deviations.length / 2)];
  if (median < 5 || median > 3600) return null; // не beacon: слишком часто или редко
  if (mad > median / 3) return null; // интервалы рваные - это не beacon
  return median >= 60 ? `≈${Math.round(median / 60)}m` : `≈${Math.round(median)}s`;
}

export function buildGraph(caseData: CaseData): CaseGraph {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const seenNodeIds = new Set<string>();

  // beacon-периоды по dst IP: conn-события группируем и меряем интервалы
  const connTimesByDst = new Map<string, number[]>();
  for (const event of caseData.events) {
    if (event.type !== 'conn') continue;
    const ms = Date.parse(event.timestamp);
    if (Number.isNaN(ms)) continue;
    const list = connTimesByDst.get(event.dst_ip) ?? [];
    list.push(ms);
    connTimesByDst.set(event.dst_ip, list);
  }
  const beaconByIp = new Map<string, string>();
  for (const [ip, times] of connTimesByDst) {
    const period = beaconPeriod(times);
    if (period) beaconByIp.set(ip, period);
  }

  const addNode = (node: GraphNode): void => {
    if (seenNodeIds.has(node.id)) return;
    seenNodeIds.add(node.id);
    nodes.push(node);
  };

  // IP-узлы уникальны по Set-у идентификаторов; beacon-период - второй строкой
  const addIp = (ip: string): string | null => {
    if (!ip) return null;
    const period = beaconByIp.get(ip);
    addNode({ id: ipIdOf(ip), label: period ? `${ip}\n${period}` : ip, kind: 'ip' });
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
      const label = count > 1 ? shorten(`${reg} (+${count})`) : shorten(reg);
      addNode({ id: domainIdOf(reg), label, kind: 'domain' });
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

function eventLabel(event: CaseData['events'][number]): string {
  if (event.type === 'dns') {
    return shorten(event.query ?? 'dns query');
  }
  const port = event.dst_port ? `:${event.dst_port}` : '';
  return shorten(`${event.dst_ip}${port}`);
}
