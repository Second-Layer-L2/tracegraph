import { useMemo, type ReactNode } from 'react';
import type { CaseData, CaseEvent } from '../types';
import type { Artifact } from '../lib/detect';
import { ARTIFACT_KIND_LABELS } from '../lib/detect';
import { registrableDomain } from '../lib/graph';
import './NodeInspector.css';

interface Props {
  nodeId: string | null; // сырой id узла графа: 'event:Cabc123', 'ip:8.8.8.8', 'domain:evil.net', ...
  data: CaseData;
  // артефакты из панели детекта - чтобы показывать бейджи и причины прямо в деталях узла
  artifacts?: Artifact[];
  selectedEventIds: string[];
  onClose: () => void;
  onActivateHypothesis: (id: string) => void;
  onToggleEvent: (id: string) => void;
}

const KIND_LABELS: Record<string, string> = {
  alert: 'Alert',
  ip: 'IP-адрес',
  domain: 'Домен',
  event: 'Событие',
  evidence: 'Доказательство',
  hypothesis: 'Гипотеза',
};

const SEVERITY_LABELS: Record<string, string> = {
  low: 'low',
  medium: 'medium',
  high: 'high',
  critical: 'critical',
};

const fmtTime = (iso: string): string => (iso ? iso.replace('T', ' ').replace('Z', ' UTC') : iso);

const fmtBytes = (value?: number | null): string => {
  if (value === null || value === undefined) return '-';
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
};

const fmtDuration = (value?: number | null): string =>
  value === null || value === undefined ? '-' : `${value.toFixed(2)} s`;

function Row({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="inspector__row">
      <span className="inspector__key">{label}</span>
      <span className="inspector__value mono">{value}</span>
    </div>
  );
}

// детект этого узла (если детектор что-то нашёл): бейдж + счёт + причины
function DetectRows({ artifacts, keyOf }: { artifacts?: Artifact[]; keyOf: string }) {
  const artifact = artifacts?.find((item) => item.key === keyOf);
  if (!artifact) return null;
  return (
    <>
      <Row
        label="детект"
        value={`${ARTIFACT_KIND_LABELS[artifact.kind]}${artifact.period ? ` ${artifact.period}` : ''} · score ${artifact.score}`}
      />
      <div className="inspector__detect">
        {artifact.reasons.map((reason) => (
          <div key={reason}>{reason}</div>
        ))}
      </div>
    </>
  );
}

export function NodeInspector({ nodeId, data, artifacts, selectedEventIds, onClose, onActivateHypothesis, onToggleEvent }: Props) {
  const parsed = useMemo(() => {
    if (!nodeId) return null;
    const index = nodeId.indexOf(':');
    if (index < 0) return null;
    return { kind: nodeId.slice(0, index), raw: nodeId.slice(index + 1) };
  }, [nodeId]);

  const content = useMemo(() => {
    if (!parsed) return null;
    const { kind, raw } = parsed;

    // кнопка «в доказательства»: есть у любого события
    const eventToggle = (event: CaseEvent) => {
      const selected = selectedEventIds.includes(event.id);
      return (
        <button
          className={`btn btn--small ${selected ? 'is-active' : ''}`}
          onClick={() => onToggleEvent(event.id)}
        >
          {selected ? 'убрать из доказательств' : 'в доказательства'}
        </button>
      );
    };

    if (kind === 'event') {
      const event = data.events.find((item) => item.id === raw);
      if (!event) return <p className="inspector__empty">Событие {raw} не найдено в кейсе.</p>;
      return (
        <>
          {event.type === 'conn' ? (
            <>
              <Row label="время" value={fmtTime(event.timestamp)} />
              <Row label="маршрут" value={`${event.src_ip}:${event.src_port ?? '-'} → ${event.dst_ip}:${event.dst_port ?? '-'}`} />
              <Row label="proto/service" value={`${event.proto ?? '-'} / ${event.service ?? '-'}`} />
              <Row label="длительность" value={fmtDuration(event.duration)} />
              <Row label="bytes" value={fmtBytes(event.bytes)} />
            </>
          ) : (
            <>
              <Row label="время" value={fmtTime(event.timestamp)} />
              <Row label="запрос" value={event.query ?? '-'} />
              <Row label="qtype/rcode" value={`${event.qtype ?? '-'} / ${event.rcode ?? '-'}`} />
              <Row label="резолвер" value={event.dst_ip} />
            </>
          )}
          <div className="inspector__actions">{eventToggle(event)}</div>
        </>
      );
    }

    if (kind === 'ip') {
      const related = data.events.filter((event) => event.src_ip === raw || event.dst_ip === raw);
      const conn = related.filter((event) => event.type === 'conn');
      const dns = related.filter((event) => event.type === 'dns');
      const totalBytes = conn.reduce((sum, event) => sum + (event.bytes ?? 0), 0);
      const roles = [
        data.alert.src_ip === raw ? 'src alert' : null,
        data.alert.dst_ip === raw ? 'dst alert' : null,
      ].filter(Boolean).join(', ');
      return (
        <>
          {roles && <Row label="роль" value={roles} />}
          <Row label="события" value={`${conn.length} conn · ${dns.length} dns`} />
          <Row label="исходящий трафик" value={fmtBytes(totalBytes)} />
          <DetectRows artifacts={artifacts} keyOf={`ip:${raw}`} />
          <div className="inspector__list">
            {related.map((event) => (
              <div
                key={event.id}
                className={`inspector__line ${selectedEventIds.includes(event.id) ? 'is-selected' : ''}`}
              >
                <span className="mono">
                  {fmtTime(event.timestamp).slice(11, 19)} {event.type === 'dns' ? event.query : `${event.dst_ip}:${event.dst_port ?? ''}`}
                </span>
                {eventToggle(event)}
              </div>
            ))}
            {related.length === 0 && <p className="inspector__empty">Событий с этим адресом нет.</p>}
          </div>
        </>
      );
    }

    if (kind === 'domain') {
      const queries = data.events.filter(
        (event) => event.type === 'dns' && event.query && registrableDomain(event.query) === raw,
      );
      const nxdomain = queries.filter((event) => event.rcode === 'NXDOMAIN').length;
      return (
        <>
          <Row label="регистрируемый" value={raw} />
          <Row label="запросов" value={queries.length} />
          {nxdomain > 0 && <Row label="NXDOMAIN" value={`${nxdomain} из ${queries.length}`} />}
          <DetectRows artifacts={artifacts} keyOf={`domain:${raw}`} />
          <div className="inspector__list">
            {queries.map((event) => (
              <div
                key={event.id}
                className={`inspector__line ${selectedEventIds.includes(event.id) ? 'is-selected' : ''}`}
              >
                <span className="mono">
                  {event.query} · {event.qtype} · {event.rcode}
                </span>
                {eventToggle(event)}
              </div>
            ))}
          </div>
        </>
      );
    }

    if (kind === 'alert') {
      const alert = data.alert;
      return (
        <>
          <Row label="severity" value={SEVERITY_LABELS[alert.severity] ?? alert.severity} />
          <Row label="время" value={fmtTime(alert.timestamp)} />
          <Row label="src → dst" value={`${alert.src_ip} → ${alert.dst_ip}`} />
          <p className="inspector__text">{alert.description}</p>
        </>
      );
    }

    if (kind === 'evidence') {
      const evidence = data.evidence.find((item) => item.id === raw);
      if (!evidence) return <p className="inspector__empty">Доказательство {raw} не найдено.</p>;
      const linkedHypotheses = data.hypotheses.filter((h) => h.evidence_ids.includes(evidence.id));
      return (
        <>
          <p className="inspector__text">{evidence.description || '(без описания)'}</p>
          <Row label="события" value={evidence.event_ids.join(', ') || '-'} />
          <Row
            label="гипотезы"
            value={linkedHypotheses.map((h) => h.id).join(', ') || 'ни к одной не привязано'}
          />
        </>
      );
    }

    if (kind === 'hyp') {
      const hypothesis = data.hypotheses.find((item) => item.id === raw);
      if (!hypothesis) return <p className="inspector__empty">Гипотеза {raw} не найдена.</p>;
      return (
        <>
          <Row label="статус" value={hypothesis.status} />
          <Row label="доказательства" value={hypothesis.evidence_ids.join(', ') || '-'} />
          {hypothesis.description && <p className="inspector__text">{hypothesis.description}</p>}
          <div className="inspector__actions">
            <button className="btn btn--small" onClick={() => onActivateHypothesis(hypothesis.id)}>
              открыть в колонке
            </button>
          </div>
        </>
      );
    }

    return null;
  }, [parsed, data, artifacts, selectedEventIds, onToggleEvent, onActivateHypothesis]);

  if (!nodeId) {
    return (
      <aside className="inspector inspector--empty" aria-label="Node inspector">
        <p className="inspector__empty">
          Кликни по узлу графа — здесь появятся его детали: поля события, статистика домена,
          события IP-адреса. Кнопка перевода события в доказательства — тоже здесь.
        </p>
      </aside>
    );
  }

  return (
    <aside className="inspector" aria-label="Node inspector">
      <div className="inspector__head">
        <span className="inspector__kind">{KIND_LABELS[parsed?.kind ?? ''] ?? parsed?.kind}</span>
        <span className="inspector__id mono">{parsed?.raw}</span>
        {selectedEventIds.length > 0 && (
          <span className="inspector__buffer mono">
            в буфере: {selectedEventIds.length}
          </span>
        )}
        <button className="btn btn--small" onClick={onClose} aria-label="Закрыть панель">
          ×
        </button>
      </div>
      {content}
    </aside>
  );
}
