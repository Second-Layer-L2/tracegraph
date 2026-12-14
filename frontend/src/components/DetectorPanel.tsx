import { useState } from 'react';
import type {
  Artifact,
  ArtifactKind,
  DetectorSettings,
  DgaSettings,
  BeaconSettings,
  DnsTunnelSettings,
} from '../lib/detect';
import { ARTIFACT_KIND_LABELS, DEFAULT_SETTINGS } from '../lib/detect';
import './DetectorPanel.css';

interface Props {
  settings: DetectorSettings;
  onChange: (next: DetectorSettings) => void;
  artifacts: Artifact[];
  // клик по артефакту: открыть его узел в графе/inspector-е
  onSelectNode: (nodeId: string) => void;
  // все события артефакта - в буфер доказательств
  onAddEvents: (eventIds: string[]) => void;
}

// цвет бейджа по типу артефакта - совпадает с палитрой графа
const KIND_CLASS: Record<ArtifactKind, string> = {
  beacon: 'det__kind--beacon',
  dns_tunnel: 'det__kind--tunnel',
  dga: 'det__kind--dga',
};

// строка "подпись + число": пороги детектора
function Param({ label, value, min, max, step, onValue }: {
  label: string;
  value: number;
  min: number;
  max: number;
  step: number;
  onValue: (value: number) => void;
}) {
  return (
    <label className="det__param">
      <span className="det__param-label">{label}</span>
      <input
        className="input det__param-input"
        type="number"
        value={value}
        min={min}
        max={max}
        step={step}
        onChange={(e) => {
          const parsed = Number(e.target.value);
          if (Number.isFinite(parsed)) onValue(parsed);
        }}
      />
    </label>
  );
}

export function DetectorPanel({ settings, onChange, artifacts, onSelectNode, onAddEvents }: Props) {
  const [open, setOpen] = useState(false); // настройки свернуты по умолчанию

  const setBeacon = (patch: Partial<BeaconSettings>) =>
    onChange({ ...settings, beacon: { ...settings.beacon, ...patch } });
  const setDnsTunnel = (patch: Partial<DnsTunnelSettings>) =>
    onChange({ ...settings, dnsTunnel: { ...settings.dnsTunnel, ...patch } });
  const setDga = (patch: Partial<DgaSettings>) =>
    onChange({ ...settings, dga: { ...settings.dga, ...patch } });

  return (
    <section className="panel det" aria-label="Детект артефактов">
      <h2 className="panel__title">
        Детект артефактов
        <span className="count">{artifacts.length}</span>
        <button
          className="btn btn--small det__toggle"
          onClick={() => setOpen(!open)}
          aria-expanded={open}
        >
          {open ? 'скрыть настройки' : 'настройки'}
        </button>
      </h2>

      {open && (
        <div className="det__settings">
          <div className="det__section">
            <label className="det__section-head">
              <input
                type="checkbox"
                checked={settings.beacon.enabled}
                onChange={(e) => setBeacon({ enabled: e.target.checked })}
              />
              <span>Beacon — периодические соединения к одному адресату</span>
            </label>
            {settings.beacon.enabled && (
              <div className="det__params">
                <Param label="мин. событий" value={settings.beacon.minEvents} min={2} max={1000} step={1}
                  onValue={(v) => setBeacon({ minEvents: v })} />
                <Param label="период от, c" value={settings.beacon.minPeriodSec} min={1} max={86400} step={1}
                  onValue={(v) => setBeacon({ minPeriodSec: v })} />
                <Param label="период до, c" value={settings.beacon.maxPeriodSec} min={2} max={604800} step={1}
                  onValue={(v) => setBeacon({ maxPeriodSec: v })} />
                <Param label="макс. джиттер" value={settings.beacon.maxJitterRatio} min={0.05} max={1.5} step={0.01}
                  onValue={(v) => setBeacon({ maxJitterRatio: v })} />
              </div>
            )}
          </div>

          <div className="det__section">
            <label className="det__section-head">
              <input
                type="checkbox"
                checked={settings.dnsTunnel.enabled}
                onChange={(e) => setDnsTunnel({ enabled: e.target.checked })}
              />
              <span>DNS-туннель — длинные метки поддоменов, энтропия, TXT</span>
            </label>
            {settings.dnsTunnel.enabled && (
              <div className="det__params">
                <Param label="мин. запросов" value={settings.dnsTunnel.minQueries} min={2} max={10000} step={1}
                  onValue={(v) => setDnsTunnel({ minQueries: v })} />
                <Param label="макс. длина метки" value={settings.dnsTunnel.maxLabelLength} min={4} max={253} step={1}
                  onValue={(v) => setDnsTunnel({ maxLabelLength: v })} />
                <Param label="мин. энтропия" value={settings.dnsTunnel.minEntropy} min={1} max={6} step={0.1}
                  onValue={(v) => setDnsTunnel({ minEntropy: v })} />
                <Param label="мин. доля TXT" value={settings.dnsTunnel.minTxtShare} min={0.05} max={1} step={0.05}
                  onValue={(v) => setDnsTunnel({ minTxtShare: v })} />
              </div>
            )}
          </div>

          <div className="det__section">
            <label className="det__section-head">
              <input
                type="checkbox"
                checked={settings.dga.enabled}
                onChange={(e) => setDga({ enabled: e.target.checked })}
              />
              <span>DGA / скан поддоменов — доля NXDOMAIN</span>
            </label>
            {settings.dga.enabled && (
              <div className="det__params">
                <Param label="мин. запросов" value={settings.dga.minQueries} min={2} max={10000} step={1}
                  onValue={(v) => setDga({ minQueries: v })} />
                <Param label="мин. доля NXDOMAIN" value={settings.dga.minNxdomainRatio} min={0.05} max={1} step={0.05}
                  onValue={(v) => setDga({ minNxdomainRatio: v })} />
              </div>
            )}
          </div>

          <div className="det__settings-footer">
            <span className="hint">Пороги хранятся в браузере и применяются сразу.</span>
            <button className="btn btn--small" onClick={() => onChange(DEFAULT_SETTINGS)}>
              Сбросить к дефолту
            </button>
          </div>
        </div>
      )}

      <ul className="det__list">
        {artifacts.map((artifact) => (
          <li key={artifact.key + artifact.kind} className="det__artifact">
            <div className="det__artifact-head">
              <span className={`det__kind ${KIND_CLASS[artifact.kind]}`}>
                {ARTIFACT_KIND_LABELS[artifact.kind]}
              </span>
              <button className="det__target mono" onClick={() => onSelectNode(artifact.key)}>
                {artifact.title}
              </button>
              <span className="det__score mono">{artifact.score}</span>
            </div>
            <ul className="det__reasons">
              {artifact.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
            <div className="det__actions">
              <button className="btn btn--small" onClick={() => onAddEvents(artifact.eventIds)}>
                в доказательства ({artifact.eventIds.length})
              </button>
              <button className="btn btn--small" onClick={() => onSelectNode(artifact.key)}>
                на графе
              </button>
            </div>
          </li>
        ))}
        {artifacts.length === 0 && (
          <li className="det__empty">
            Артефактов не найдено. Детекторы работают по загруженным событиям —
            ослабьте пороги в настройках, если ожидаете находку.
          </li>
        )}
      </ul>
    </section>
  );
}
