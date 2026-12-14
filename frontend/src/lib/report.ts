import type { CaseData, CaseEvent, Evidence, Hypothesis } from '../types';
import type { Artifact } from './detect';
import { scoreCase } from './api';

// ----------------------------------------------------------------------------
// Экспорт расследования в Markdown. Всё, что видно на странице, уезжает в
// один файл: алерт, гипотезы со статусами, привязанный evidence, найденные
// артефакты и скоринг по ground truth (если он есть у кейса).
// Файл собирается в браузере - backend вызывается только за скорингом.
// ----------------------------------------------------------------------------

const STATUS_LABELS: Record<Hypothesis['status'], string> = {
  Supported: 'подтверждена',
  Rejected: 'отвергнута',
  Unresolved: 'не решена',
};

function formatTimestamp(iso: string): string {
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? iso : parsed.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

// id события -> короткая человеческая строка для отчёта
function eventSummary(event: CaseEvent): string {
  const time = formatTimestamp(event.timestamp).slice(0, 16);
  if (event.type === 'dns') {
    return `${event.id} (${time} ${event.src_ip} → DNS ${event.query ?? '?'})`;
  }
  return `${event.id} (${time} ${event.src_ip} → ${event.dst_ip}:${event.dst_port ?? '?'} ${event.service ?? event.proto ?? ''})`;
}

function evidenceLines(evidence: Evidence, eventsById: Map<string, CaseEvent>): string[] {
  const lines: string[] = [];
  if (evidence.description) lines.push(`  - ${evidence.description}`);
  if (evidence.event_ids.length > 0) {
    const shown = evidence.event_ids
      .slice(0, 8)
      .map((id) => {
        const event = eventsById.get(id);
        return event ? eventSummary(event) : id;
      });
    const rest = evidence.event_ids.length - 8;
    const suffix = rest > 0 ? ` … +${rest}` : '';
    lines.push(`  - события: ${shown.join(', ')}${suffix}`);
  }
  return lines;
}

export function buildReport(data: CaseData, artifacts: Artifact[], score: Awaited<ReturnType<typeof scoreCase>> | null): string {
  const eventsById = new Map(data.events.map((event) => [event.id, event]));
  const out: string[] = [];

  out.push(`# TraceGraph — отчёт по кейсу ${data.id}`);
  out.push('');
  out.push(`- Экспорт: ${formatTimestamp(new Date().toISOString())}`);
  out.push(`- Статус кейса: ${data.status}`);
  out.push('');

  out.push('## Алерт');
  out.push('');
  out.push(`- Важность: ${data.alert.severity}`);
  out.push(`- Время: ${formatTimestamp(data.alert.timestamp)}`);
  out.push(`- Источник: ${data.alert.src_ip} → назначение: ${data.alert.dst_ip}`);
  out.push(`- ${data.alert.title}`);
  out.push('');
  out.push(`> ${data.alert.description}`);
  out.push('');

  out.push(`## Гипотезы (${data.hypotheses.length})`);
  out.push('');
  if (data.hypotheses.length === 0) {
    out.push('_Гипотезы не создавались._');
    out.push('');
  }
  for (const [index, hypothesis] of data.hypotheses.entries()) {
    out.push(`### ${index + 1}. ${hypothesis.title} — ${STATUS_LABELS[hypothesis.status]}`);
    if (hypothesis.description) {
      out.push('');
      out.push(hypothesis.description);
    }
    const linked = hypothesis.evidence_ids
      .map((id) => data.evidence.find((ev) => ev.id === id))
      .filter((ev): ev is Evidence => Boolean(ev));
    if (linked.length > 0) {
      out.push('');
      out.push('Доказательства:');
      for (const evidence of linked) {
        out.push(...evidenceLines(evidence, eventsById));
      }
    }
    out.push('');
  }

  if (data.evidence.length > data.hypotheses.reduce((sum, h) => sum + h.evidence_ids.length, 0)) {
    const unlinked = data.evidence.filter(
      (ev) => !data.hypotheses.some((h) => h.evidence_ids.includes(ev.id)),
    );
    out.push(`### Evidence без привязки к гипотезам (${unlinked.length})`);
    out.push('');
    for (const evidence of unlinked) {
      out.push(...evidenceLines(evidence, eventsById));
      out.push('');
    }
  }

  out.push(`## Артефакты детекторов (${artifacts.length})`);
  out.push('');
  if (artifacts.length === 0) {
    out.push('_Детекторы на текущих порогах ничего не нашли._');
    out.push('');
  }
  for (const artifact of artifacts) {
    out.push(`- **${artifact.title}** — score ${artifact.score}`);
    for (const reason of artifact.reasons) {
      out.push(`  - ${reason}`);
    }
    out.push('');
  }

  if (score) {
    out.push('## Скоринг по ground truth');
    out.push('');
    out.push(`- Ожидаемый вердикт кейса: ${score.expected}`);
    out.push(`- Вывод аналитика согласован: ${score.verdict_agreed ? 'да' : 'нет'}`);
    out.push(`- Покрыто фактов: ${score.score}% (совпало ${score.matched_facts.length} из ${score.matched_facts.length + score.missed_facts.length})`);
    if (score.missed_facts.length > 0) {
      out.push('- Не покрытые факты:');
      for (const fact of score.missed_facts) {
        out.push(`  - ${fact}`);
      }
    }
    out.push('');
  }

  return out.join('\n');
}

export function downloadReport(data: CaseData, report: string): void {
  const blob = new Blob([report], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `tracegraph-case-${data.id}-report.md`;
  anchor.click();
  URL.revokeObjectURL(url);
}

// экспорт одной кнопкой: собираем отчёт из текущего состояния страницы
// и сразу скачиваем. Скоринг - необязательная секция: без ground truth
// бэкенд вернёт 404, и отчёт просто выйдет без блока скоринга.
export async function exportCaseReport(data: CaseData, artifacts: Artifact[]): Promise<void> {
  let score: Awaited<ReturnType<typeof scoreCase>> | null = null;
  try {
    score = await scoreCase(data.id);
  } catch {
    score = null; // нет ground truth - экспортируем без скоринга
  }
  downloadReport(data, buildReport(data, artifacts, score));
}
