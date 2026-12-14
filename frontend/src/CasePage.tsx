import { useEffect, useMemo, useRef, useState } from 'react';
import type { CaseData, Hypothesis, HypothesisStatus } from './types';
import {
  changeHypothesisStatus,
  createEvidence,
  createHypothesis,
  fetchCase,
  linkEvidence,
  unlinkEvidence,
  uploadCaseZip,
} from './lib/api';
import { buildGraph } from './lib/graph';
import { loadSettings, runDetectors, saveSettings, type DetectorSettings } from './lib/detect';
import { exportCaseReport } from './lib/report';
import { AlertCard } from './components/AlertCard';
import { EventsTable } from './components/EventsTable';
import { GraphView } from './components/GraphView';
import { NodeInspector } from './components/NodeInspector';
import { DetectorPanel } from './components/DetectorPanel';
import { HypothesisForm } from './components/HypothesisForm';
import { HypothesesList } from './components/HypothesesList';
import { EvidenceList } from './components/EvidenceList';
import './CasePage.css';

// начальный кейс: ?case=N в адресе -> последний открытый -> заглушка 1
function initialCaseId(): string {
  const fromUrl = new URLSearchParams(window.location.search).get('case');
  if (fromUrl) return fromUrl;
  return localStorage.getItem('tracegraph.caseId') ?? '1';
}

export default function CasePage() {
  const [caseId, setCaseId] = useState<string>(initialCaseId);
  const [caseIdInput, setCaseIdInput] = useState<string>(caseId);
  const [data, setData] = useState<CaseData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [selectedEventIds, setSelectedEventIds] = useState<string[]>([]);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [view, setView] = useState<'table' | 'graph'>('table');
  // пороги детекторов: читаются из localStorage один раз при открытии страницы
  const [detectorSettings, setDetectorSettings] = useState<DetectorSettings>(loadSettings);
  // ненавязчивое сообщение об успехе (загрузка кейса из файла)
  const [notice, setNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadCase = async (id: string) => {
    const trimmed = id.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const loaded = await fetchCase(trimmed);
      setData(loaded);
      setActiveId(loaded.hypotheses[0]?.id ?? null);
      setSelectedEventIds([]);
      setSelectedNode(null);
      localStorage.setItem('tracegraph.caseId', trimmed);
      // URL синхронен с открытым кейсом: ссылку можно скопировать,
      // reload после рестарта снова откроет этот же кейс (?case=N)
      window.history.replaceState(null, '', `?case=${encodeURIComponent(trimmed)}`);
    } catch (loadError) {
      setData(null);
      setError(loadError instanceof Error ? loadError.message : String(loadError));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadCase(caseId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const activeHypothesis = data?.hypotheses.find((h) => h.id === activeId) ?? null;

  const linkedEventIds = new Set(
    (data?.evidence ?? [])
      .filter((ev) => activeHypothesis?.evidence_ids.includes(ev.id))
      .flatMap((ev) => ev.event_ids),
  );

  // артефакты считаются на каждом изменении данных или порогов - тот же список
  // виден в панели, идёт в бейджи графа и в inspector
  const artifacts = useMemo(
    () => (data ? runDetectors(data, detectorSettings) : []),
    [data, detectorSettings],
  );

  // граф строится из данных кейса: пороги детекторов в топологию не входят,
  // поэтому смена настроек НЕ пересоздаёт граф (бейджи применяются в GraphView)
  const graph = useMemo(
    () => (data ? buildGraph(data) : null),
    [data],
  );

  const updateDetectorSettings = (next: DetectorSettings): void => {
    setDetectorSettings(next);
    saveSettings(next); // применяется сразу, настройки живут в localStorage
  };

  // клик по артефакту: показать его узел - переключаем вид и открываем inspector
  const selectArtifactNode = (nodeId: string): void => {
    setView('graph');
    setSelectedNode(nodeId);
  };

  // все события артефакта - в буфер доказательств (без дубликатов)
  const addArtifactEvents = (eventIds: string[]): void =>
    setSelectedEventIds((prev) => [...new Set([...prev, ...eventIds])]);

  // все обработчики идут через API и обновляют стейт ответом сервера
  const run = (action: () => Promise<void>) => {
    action().catch((apiError) => setError(apiError instanceof Error ? apiError.message : String(apiError)));
  };

  const toggleEvent = (id: string) =>
    setSelectedEventIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );

  const createHypothesisAction = (title: string, description: string) =>
    run(async () => {
      if (!data) return;
      const hypothesis: Hypothesis = await createHypothesis(data.id, title, description);
      setData((d) => (d ? { ...d, hypotheses: [...d.hypotheses, hypothesis] } : d));
      setActiveId(hypothesis.id);
    });

  const changeStatus = (id: string, status: HypothesisStatus) =>
    run(async () => {
      if (!data) return;
      const updated: Hypothesis = await changeHypothesisStatus(data.id, id, status);
      setData((d) =>
        d ? { ...d, hypotheses: d.hypotheses.map((h) => (h.id === id ? updated : h)) } : d,
      );
    });

  const createEvidenceAction = (description: string) =>
    run(async () => {
      if (!data) return;
      const evidence = await createEvidence(data.id, description, selectedEventIds);
      setData((d) => (d ? { ...d, evidence: [...d.evidence, evidence] } : d));
      setSelectedEventIds([]);
    });

  const toggleLink = (evidenceId: string) =>
    run(async () => {
      if (!data || !activeHypothesis) return;
      const alreadyLinked = activeHypothesis.evidence_ids.includes(evidenceId);
      const updated: Hypothesis = alreadyLinked
        ? await unlinkEvidence(data.id, activeHypothesis.id, evidenceId)
        : await linkEvidence(data.id, activeHypothesis.id, evidenceId);
      setData((d) =>
        d ? { ...d, hypotheses: d.hypotheses.map((h) => (h.id === updated.id ? updated : h)) } : d,
      );
    });

  const unlink = (hypothesisId: string, evidenceId: string) =>
    run(async () => {
      if (!data) return;
      const updated: Hypothesis = await unlinkEvidence(data.id, hypothesisId, evidenceId);
      setData((d) =>
        d ? { ...d, hypotheses: d.hypotheses.map((h) => (h.id === updated.id ? updated : h)) } : d,
      );
    });

  // экспорт отчёта: берём кейс + артефакты с текущими порогами детекторов,
  // скоринг backend подтягивает сам (если ground truth нет - секция пропускается)
  const exportReport = () =>
    run(async () => {
      if (!data) return;
      await exportCaseReport(data, artifacts);
    });

  // загрузка zip-бандла с диска: создали кейс на backend - сразу открыли
  const uploadZip = (file: File) =>
    run(async () => {
      const created = await uploadCaseZip(file);
      setCaseIdInput(created.id);
      setCaseId(created.id);
      await loadCase(created.id);
      setNotice(`Кейс ${created.id} загружен из файла ${file.name}`);
    });

  const onFilePicked = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) uploadZip(file);
    event.target.value = ''; // выбор того же файла снова должен срабатывать
  };

  // клик по узлу графа: детали - в inspector, гипотеза - активируется в правой колонке
  const handleGraphNodeClick = (nodeId: string): void => {
    setSelectedNode(nodeId);
    if (nodeId.startsWith('hyp:')) {
      const rawId = nodeId.slice('hyp:'.length);
      if (data?.hypotheses.some((h) => h.id === rawId)) {
        setActiveId(rawId);
      }
    }
  };

  // клик по фону канваса - снять подсветку и закрыть детали
  const handleGraphBackgroundClick = (): void => setSelectedNode(null);

  return (
    <div className="page">
      <header className="topbar">
        <span className="topbar__brand">TraceGraph</span>
        <form
          className="topbar__loader"
          onSubmit={(e) => {
            e.preventDefault();
            setCaseId(caseIdInput);
            void loadCase(caseIdInput);
          }}
        >
          <span className="mono">кейс:</span>
          <input
            className="input topbar__input mono"
            value={caseIdInput}
            onChange={(e) => setCaseIdInput(e.target.value)}
            aria-label="ID кейса"
          />
          <button className="btn" type="submit" disabled={loading} title="Открыть кейс по ID">
            Открыть
          </button>
        </form>
        <input
          ref={fileInputRef}
          type="file"
          accept=".zip"
          className="topbar__file"
          onChange={onFilePicked}
          aria-label="Zip-бандл кейса"
        />
        <button
          className="btn"
          onClick={() => fileInputRef.current?.click()}
          disabled={loading}
          title="Загрузить zip-бандл кейса с диска (тот же формат, что у CLI upload)"
        >
          Загрузить
        </button>
        {data && <span className="topbar__case mono">{data.id} · {data.status}</span>}
        <div className="topbar__view" role="group" aria-label="Вид событий">
          <button
            className={`btn btn--view ${view === 'table' ? 'is-active' : ''}`}
            aria-pressed={view === 'table'}
            onClick={() => setView('table')}
          >
            Таблица
          </button>
          <button
            className={`btn btn--view ${view === 'graph' ? 'is-active' : ''}`}
            aria-pressed={view === 'graph'}
            onClick={() => setView('graph')}
          >
            Граф
          </button>
        </div>
        {data && (
          <button
            className="btn topbar__export"
            onClick={exportReport}
            title="Скачать расследование в Markdown: гипотезы, evidence, артефакты, скоринг"
          >
            Экспорт
          </button>
        )}
      </header>

      {error && (
        <div className="banner banner--error" role="alert">
          {error}
        </div>
      )}
      {notice && (
        <div className="banner banner--ok" role="status">
          {notice}
        </div>
      )}
      {loading && <div className="banner">Загрузка кейса…</div>}

      {data && (
        <main className="layout">
          <div className="col">
            <AlertCard alert={data.alert} />
            <DetectorPanel
              settings={detectorSettings}
              onChange={updateDetectorSettings}
              artifacts={artifacts}
              onSelectNode={selectArtifactNode}
              onAddEvents={addArtifactEvents}
            />
            {view === 'table' ? (
              <EventsTable
                events={data.events}
                selectedIds={selectedEventIds}
                linkedIds={linkedEventIds}
                onToggle={toggleEvent}
              />
            ) : (
              graph && (
                <>
                  <GraphView
                    graph={graph}
                    artifacts={artifacts}
                    selectedEventIds={selectedEventIds}
                    onNodeClick={handleGraphNodeClick}
                    onBackgroundClick={handleGraphBackgroundClick}
                  />
                  <NodeInspector
                    nodeId={selectedNode}
                    data={data}
                    artifacts={artifacts}
                    selectedEventIds={selectedEventIds}
                    onClose={() => setSelectedNode(null)}
                    onActivateHypothesis={setActiveId}
                    onToggleEvent={toggleEvent}
                  />
                </>
              )
            )}
          </div>

          <div className="col">
            <HypothesisForm onCreate={createHypothesisAction} />
            <HypothesesList
              hypotheses={data.hypotheses}
              evidence={data.evidence}
              activeId={activeId}
              onSelect={setActiveId}
              onStatusChange={changeStatus}
              onUnlink={unlink}
            />
            <EvidenceList
              evidence={data.evidence}
              activeHypothesis={activeHypothesis}
              selectedCount={selectedEventIds.length}
              onCreate={createEvidenceAction}
              onToggleLink={toggleLink}
            />
          </div>
        </main>
      )}
    </div>
  );
}
