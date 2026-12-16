import type { CaseData, CaseEvent } from '../types';
import { registrableDomain } from './graph';

// ----------------------------------------------------------------------------
// Детект артефактов: три эвристики над событиями кейса. Все пороги - обычные
// параметры, не константы в коде: аналитик крутит их из панели на странице.
// Работает только с тем, что уже загружено в браузер (conn/dns-события), -
// backend не вызывается и не знает про детект.
// ----------------------------------------------------------------------------

export interface BeaconSettings {
  enabled: boolean;
  minEvents: number;      // минимум conn-событий к одному dst_ip
  minPeriodSec: number;   // медиана интервалов не короче, c
  maxPeriodSec: number;   // и не длиннее, c
  maxJitterRatio: number; // MAD / медиана - допустимая "рваность"
}

export interface DnsTunnelSettings {
  enabled: boolean;
  minQueries: number;     // минимум запросов на регистрируемый домен (гейт объёма)
  maxLabelLength: number; // метка поддомена длиннее - признак туннеля
  minEntropy: number;     // средняя энтропия меток, бит/символ
  minTxtShare: number;    // доля TXT-запросов среди запросов домена
}

export interface DgaSettings {
  enabled: boolean;
  minQueries: number;       // минимум запросов на домен
  minNxdomainRatio: number; // доля NXDOMAIN среди них
}

export interface DetectorSettings {
  beacon: BeaconSettings;
  dnsTunnel: DnsTunnelSettings;
  dga: DgaSettings;
}

export const DEFAULT_SETTINGS: DetectorSettings = {
  beacon: { enabled: true, minEvents: 5, minPeriodSec: 5, maxPeriodSec: 3600, maxJitterRatio: 0.33 },
  dnsTunnel: { enabled: true, minQueries: 5, maxLabelLength: 20, minEntropy: 3.5, minTxtShare: 0.5 },
  dga: { enabled: true, minQueries: 5, minNxdomainRatio: 0.5 },
};

export type ArtifactKind = 'beacon' | 'dns_tunnel' | 'dga';

export const ARTIFACT_KIND_LABELS: Record<ArtifactKind, string> = {
  beacon: 'beacon',
  dns_tunnel: 'dns-туннель',
  dga: 'dga / NXDOMAIN',
};

// key совпадает с id узла графа ('ip:203.0.113.66', 'domain:evil.net') -
// клик по артефакту открывает inspector именно этого узла
export interface Artifact {
  kind: ArtifactKind;
  key: string;
  title: string;
  score: number;        // 0..100 - насколько признаки "в сборе"
  period?: string;      // '≈1m' - только у beacon
  reasons: string[];    // человеческие причины срабатывания
  eventIds: string[];   // события-участники: можно одним кликом в доказательства
}

// ---------- хранение настроек в localStorage (устойчиво к старым версиям) --

const STORAGE_KEY = 'tracegraph.detectors.v1';

const BOUNDS = {
  beacon: {
    minEvents: [2, 1000],
    minPeriodSec: [1, 86400],
    maxPeriodSec: [2, 604800],
    maxJitterRatio: [0.05, 1.5],
  },
  dnsTunnel: {
    minQueries: [2, 10000],
    maxLabelLength: [4, 253],
    minEntropy: [1, 6],
    minTxtShare: [0.05, 1],
  },
  dga: {
    minQueries: [2, 10000],
    minNxdomainRatio: [0.05, 1],
  },
} as const;

// числа из localStorage могут быть чем угодно - приводим к безопасному виду
function clampNumber(raw: unknown, [lo, hi]: readonly [number, number], fallback: number): number {
  const value = typeof raw === 'number' && Number.isFinite(raw) ? raw : fallback;
  return Math.min(hi, Math.max(lo, Math.round(value * 1000) / 1000));
}

export function normalizeSettings(raw: unknown): DetectorSettings {
  const source = (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>;
  const section = (name: string) =>
    (typeof source[name] === 'object' && source[name] !== null ? source[name] : {}) as Record<string, unknown>;

  const beacon = section('beacon');
  const dnsTunnel = section('dnsTunnel');
  const dga = section('dga');

  return {
    beacon: {
      enabled: beacon.enabled !== false,
      minEvents: clampNumber(beacon.minEvents, BOUNDS.beacon.minEvents, DEFAULT_SETTINGS.beacon.minEvents),
      minPeriodSec: clampNumber(beacon.minPeriodSec, BOUNDS.beacon.minPeriodSec, DEFAULT_SETTINGS.beacon.minPeriodSec),
      maxPeriodSec: clampNumber(beacon.maxPeriodSec, BOUNDS.beacon.maxPeriodSec, DEFAULT_SETTINGS.beacon.maxPeriodSec),
      maxJitterRatio: clampNumber(beacon.maxJitterRatio, BOUNDS.beacon.maxJitterRatio, DEFAULT_SETTINGS.beacon.maxJitterRatio),
    },
    dnsTunnel: {
      enabled: dnsTunnel.enabled !== false,
      minQueries: clampNumber(dnsTunnel.minQueries, BOUNDS.dnsTunnel.minQueries, DEFAULT_SETTINGS.dnsTunnel.minQueries),
      maxLabelLength: clampNumber(dnsTunnel.maxLabelLength, BOUNDS.dnsTunnel.maxLabelLength, DEFAULT_SETTINGS.dnsTunnel.maxLabelLength),
      minEntropy: clampNumber(dnsTunnel.minEntropy, BOUNDS.dnsTunnel.minEntropy, DEFAULT_SETTINGS.dnsTunnel.minEntropy),
      minTxtShare: clampNumber(dnsTunnel.minTxtShare, BOUNDS.dnsTunnel.minTxtShare, DEFAULT_SETTINGS.dnsTunnel.minTxtShare),
    },
    dga: {
      enabled: dga.enabled !== false,
      minQueries: clampNumber(dga.minQueries, BOUNDS.dga.minQueries, DEFAULT_SETTINGS.dga.minQueries),
      minNxdomainRatio: clampNumber(dga.minNxdomainRatio, BOUNDS.dga.minNxdomainRatio, DEFAULT_SETTINGS.dga.minNxdomainRatio),
    },
  };
}

export function loadSettings(): DetectorSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    return normalizeSettings(JSON.parse(raw));
  } catch {
    return DEFAULT_SETTINGS; // битый JSON - тихо откатываемся к дефолту
  }
}

export function saveSettings(settings: DetectorSettings): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // приватный режим / переполнение квоты - настройки просто не сохранятся
  }
}

// ---------- математика ------------------------------------------------------

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

function mad(values: number[], center: number): number {
  const deviations = values.map((x) => Math.abs(x - center));
  return median(deviations);
}

// энтропия Шеннона строки, бит/символ: 'aaaa' -> 0, случайная base32 -> ~5
function entropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let result = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    result -= p * Math.log2(p);
  }
  return result;
}

function periodLabel(seconds: number): string {
  return seconds >= 60 ? `≈${Math.round(seconds / 60)}m` : `≈${Math.round(seconds)}s`;
}

function groupTimesByDst(events: CaseEvent[]): Map<string, CaseEvent[]> {
  const groups = new Map<string, CaseEvent[]>();
  for (const event of events) {
    if (event.type !== 'conn') continue;
    const list = groups.get(event.dst_ip) ?? [];
    list.push(event);
    groups.set(event.dst_ip, list);
  }
  return groups;
}

function groupDnsByDomain(events: CaseEvent[]): Map<string, CaseEvent[]> {
  const groups = new Map<string, CaseEvent[]>();
  for (const event of events) {
    if (event.type !== 'dns' || !event.query) continue;
    const reg = registrableDomain(event.query);
    const list = groups.get(reg) ?? [];
    list.push(event);
    groups.set(reg, list);
  }
  return groups;
}

// регистрируемый домен живёт в graph.ts (единственный источник) и реимпортирован
// оттуда; та же логика продублирована в groundtruth.py на бэкенде для скоринга.

// ---------- детекторы -------------------------------------------------------

function detectBeacons(caseData: CaseData, settings: BeaconSettings): Artifact[] {
  if (!settings.enabled) return [];
  const artifacts: Artifact[] = [];

  for (const [ip, events] of groupTimesByDst(caseData.events)) {
    if (events.length < settings.minEvents) continue;

    const times = events
      .map((event) => Date.parse(event.timestamp))
      .filter((ms) => !Number.isNaN(ms))
      .sort((a, b) => a - b);
    if (times.length < settings.minEvents) continue;

    const intervals = [];
    for (let i = 1; i < times.length; i++) intervals.push((times[i] - times[i - 1]) / 1000);

    const center = median(intervals);
    if (center < settings.minPeriodSec || center > settings.maxPeriodSec) continue;

    const jitter = mad(intervals, center);
    if (center > 0 && jitter / center > settings.maxJitterRatio) continue;

    const period = periodLabel(center);
    const jitterRatio = center > 0 ? jitter / center : 0;
    artifacts.push({
      kind: 'beacon',
      key: `ip:${ip}`,
      title: `${ip} — beacon ${period}`,
      score: Math.max(70, Math.round(100 * (1 - jitterRatio))),
      period,
      reasons: [
        `медиана интервалов ≈${Math.round(center)} c по ${times.length} соединениям`,
        `джиттер ±${Math.round(jitter)} c (${Math.round(jitterRatio * 100)}% от медианы)`,
      ],
      eventIds: events.map((event) => event.id),
    });
  }
  return artifacts;
}

function detectDnsTunnels(caseData: CaseData, settings: DnsTunnelSettings): Artifact[] {
  if (!settings.enabled) return [];
  const artifacts: Artifact[] = [];

  for (const [domain, events] of groupDnsByDomain(caseData.events)) {
    const volume = events.length;
    if (volume < settings.minQueries) continue;

    const labels = events.map((event) => (event.query ?? '').split('.')[0]).filter((label) => label.length >= 2);
    if (labels.length === 0) continue;

    const maxLabelLength = Math.max(...labels.map((label) => label.length));
    const meanEntropy = labels.reduce((sum, label) => sum + entropy(label), 0) / labels.length;
    const txtShare = events.filter((event) => event.qtype === 'TXT').length / volume;

    // три независимых признака; объём - обязательный гейт, артефакт отдаём
    // когда в сборе не меньше двух признаков из трёх (60 баллов)
    let score = 0;
    const reasons: string[] = [];
    if (maxLabelLength > settings.maxLabelLength) {
      score += 40;
      reasons.push(`метки поддоменов до ${maxLabelLength} симв (порог ${settings.maxLabelLength})`);
    }
    if (meanEntropy >= settings.minEntropy) {
      score += 30;
      reasons.push(`энтропия меток ≈${meanEntropy.toFixed(1)} бит/симв (порог ${settings.minEntropy})`);
    }
    if (txtShare >= settings.minTxtShare) {
      score += 30;
      reasons.push(`TXT-запросы: ${Math.round(txtShare * 100)}% (порог ${Math.round(settings.minTxtShare * 100)}%)`);
    }
    reasons.push(`запросов на домен: ${volume} (гейт ${settings.minQueries})`);

    if (score >= 60) {
      artifacts.push({
        kind: 'dns_tunnel',
        key: `domain:${domain}`,
        title: `${domain} — DNS-туннель?`,
        score,
        reasons,
        eventIds: events.map((event) => event.id),
      });
    }
  }
  return artifacts;
}

function detectDgaDomains(caseData: CaseData, settings: DgaSettings): Artifact[] {
  if (!settings.enabled) return [];
  const artifacts: Artifact[] = [];

  for (const [domain, events] of groupDnsByDomain(caseData.events)) {
    const volume = events.length;
    if (volume < settings.minQueries) continue;

    const nxdomain = events.filter((event) => event.rcode === 'NXDOMAIN').length;
    const ratio = nxdomain / volume;
    if (ratio < settings.minNxdomainRatio) continue;

    const labels = events.map((event) => (event.query ?? '').split('.')[0]);
    const meanEntropy = labels.reduce((sum, label) => sum + entropy(label), 0) / volume;
    const reasons = [
      `NXDOMAIN: ${Math.round(ratio * 100)}% (${nxdomain} из ${volume}, порог ${Math.round(settings.minNxdomainRatio * 100)}%)`,
      `запросов на домен: ${volume} (гейт ${settings.minQueries})`,
    ];
    if (meanEntropy >= 3.5) { // энтропия - информационный признак, на счёт не влияет
      reasons.push(`энтропия меток ≈${meanEntropy.toFixed(1)} бит/симв`);
    }

    artifacts.push({
      kind: 'dga',
      key: `domain:${domain}`,
      title: `${domain} — DGA/скан поддоменов?`,
      score: Math.round(ratio * 100),
      reasons,
      eventIds: events.map((event) => event.id),
    });
  }
  return artifacts;
}

// ---------- публичная точка входа ------------------------------------------

export function runDetectors(caseData: CaseData, settings: DetectorSettings): Artifact[] {
  const artifacts = [
    ...detectBeacons(caseData, settings.beacon),
    ...detectDnsTunnels(caseData, settings.dnsTunnel),
    ...detectDgaDomains(caseData, settings.dga),
  ];
  return artifacts.sort((a, b) => b.score - a.score);
}
