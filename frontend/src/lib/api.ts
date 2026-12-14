import type { Alert, CaseData, CaseEvent, Evidence, Hypothesis } from '../types';

const API = '/api'; // через proxy из vite.config.ts попадаем на FastAPI :8000

// форма ответа backend GET /cases/{id} (см. backend/app/main.py)
interface CaseResponse {
  id: string | number;
  status: string;
  alert: Alert | null;
  events?: CaseEvent[];
  hypotheses?: Hypothesis[];
  evidence?: Evidence[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, init);

  if (!response.ok) {
    // FastAPI ошибки приходят как {"detail": "..."} - достаём текст, чтобы показать пользователю
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body: unknown = await response.json();
      const parsed = body as { detail?: unknown };
      if (typeof parsed.detail === 'string') detail = parsed.detail;
    } catch {
      // тело не JSON - оставляем дефолтное сообщение
    }
    throw new Error(`${detail}`);
  }

  return (await response.json()) as T;
}

const JSON_HEADERS = { 'Content-Type': 'application/json' };

export async function fetchCase(id: string): Promise<CaseData> {
  const raw = await request<CaseResponse>(`/cases/${encodeURIComponent(id)}`);

  if (!raw.alert) {
    // кейс без валидного alert (например встроенная заглушка id=1) не годится для расследования
    throw new Error(`В кейсе ${id} нет alert — загрузи кейс через CLI, например demo-case_001`);
  }

  return {
    id: String(raw.id),
    status: String(raw.status ?? 'unknown'),
    alert: raw.alert,
    events: raw.events ?? [],
    hypotheses: raw.hypotheses ?? [],
    evidence: raw.evidence ?? [],
  };
}

export function createHypothesis(caseId: string, title: string, description: string): Promise<Hypothesis> {
  return request<Hypothesis>(`/cases/${caseId}/hypotheses`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ title, description }),
  });
}

export function changeHypothesisStatus(caseId: string, hypothesisId: string, status: Hypothesis['status']): Promise<Hypothesis> {
  return request<Hypothesis>(`/cases/${caseId}/hypotheses/${hypothesisId}/status`, {
    method: 'PATCH',
    headers: JSON_HEADERS,
    body: JSON.stringify({ status }),
  });
}

export function createEvidence(caseId: string, description: string, eventIds: string[]): Promise<Evidence> {
  return request<Evidence>(`/cases/${caseId}/evidence`, {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ description, event_ids: eventIds }),
  });
}

export function linkEvidence(caseId: string, hypothesisId: string, evidenceId: string): Promise<Hypothesis> {
  return request<Hypothesis>(`/cases/${caseId}/hypotheses/${hypothesisId}/evidence/${evidenceId}`, {
    method: 'POST',
  });
}

export function unlinkEvidence(caseId: string, hypothesisId: string, evidenceId: string): Promise<Hypothesis> {
  return request<Hypothesis>(`/cases/${caseId}/hypotheses/${hypothesisId}/evidence/${evidenceId}`, {
    method: 'DELETE',
  });
}

// форма ответа backend POST /cases/{id}/score
export interface ScoreResponse {
  expected: 'true_positive' | 'false_positive';
  verdict_agreed: boolean;
  investigated: boolean;
  score: number;
  matched_facts: string[];
  missed_facts: string[];
}

export function scoreCase(caseId: string): Promise<ScoreResponse> {
  return request<ScoreResponse>(`/cases/${caseId}/score`, { method: 'POST' });
}

// ответ backend POST /cases (тот же контракт, что печатает CLI upload)
export interface CaseCreated {
  id: string;
  status: string;
}

// загрузка zip-бандла кейса с диска: тело запроса - сам файл,
// backend разворачивает его так же, как архив от CLI
export function uploadCaseZip(file: File): Promise<CaseCreated> {
  return request<CaseCreated>('/cases', {
    method: 'POST',
    headers: { 'Content-Type': 'application/zip' },
    body: file,
  });
}
