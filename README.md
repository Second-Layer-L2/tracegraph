<div align="center">

# TraceGraph

**Рабочее место для расследования ИБ-инцидентов**

alert → гипотеза → проверка → доказательство → вывод

![backend](https://img.shields.io/badge/backend-FastAPI_%C2%B7_Python_3.11%2B-009485)
![frontend](https://img.shields.io/badge/frontend-React_19_%C2%B7_TypeScript-087ea8)
![cli](https://img.shields.io/badge/cli-Go_1.26-00add8)
![graph](https://img.shields.io/badge/graph-vis--network-6c5ce7)

</div>

---

TraceGraph — не «ещё один просмотрщик логов». Инструмент фиксирует цепочку
расследования целиком: **alert → гипотеза → проверка → доказательство → статус → вывод**, —
чтобы любой шаг аналитика можно было воспроизвести, показать коллеге и защитить на разборе.

На входе — `alert` и кейс с данными (нормализованные логи Zeek, при необходимости PCAP).
На выходе — сохранённый ход расследования: гипотезы, проверенные факты, обоснованные выводы
и граф, на котором видно, как события, доказательства и гипотезы связаны между собой.

## Возможности

- **Загрузка кейса** — ZIP-архив (`alert.json` + `conn.log` + `dns.log` + `ground_truth.json`),
  потоковая проверка размера, плоская распаковка с защитой от path traversal.
- **Парсинг Zeek-логов** — уважает `#fields`/`#types`-заголовки, `-` превращает в `null`.
- **Таблица событий** — conn и dns события с единым контрактом (`id`, `source`, `type`, ISO-время).
- **Граф расследования** — alert, IP-узлы, домены, события, доказательства и гипотезы на vis-network;
  клик по узлу гипотезы активирует её в колонке.
- **Гипотезы и доказательства** — создание, статусы (Supported / Rejected / Unresolved),
  привязка доказательств к событиям и гипотезам через API.
- **CLI** — `upload` / `status` / `get` из терминала, упаковка кейса в ZIP на лету.
- **Regression-тесты** — демо-кейс должен загружаться и разбираться без ошибок после любых изменений.

## Архитектура

```
        ZIP-кейс: alert.json + conn.log + dns.log + ground_truth.json
                                 │
   CLI (Go) ── upload ───────────┤
   upload/status/get             ▼
                    ┌─────────────────────────────┐
                    │   Backend · FastAPI · :8000 │
                    │   validate -> flat extract  │
                    │   parsers: alert/conn/dns   │
                    │   store: dict (в памяти)    │
                    └──────────────┬──────────────┘
      JSON-контракт (Case/Alert/   │ ▲
      Event/Evidence/Hypothesis)   ▼ │  proxy /api -> :8000
                    ┌─────────────────────────────┐
                    │  Frontend · React+TS · :5173│
                    │  CasePage -> api.ts         │
                    │  buildGraph -> GraphView    │
                    └─────────────────────────────┘
```

```
tracegraph
├── backend         # API кейсов на Python и FastAPI
│   ├── app         # основная логика
│   ├── testdata    # demo-кейсы с описанием/объяснением
│   └── tests       # тесты
│
├── cli             # CLI на Go: загрузка кейсов в backend
│   ├── cmd         # команды: upload, status, get
│   ├── internal    # bundle (упаковка кейса) и client (HTTP-клиент)
│   ├── testdata    # demo-кейс
│   └── tools       # мок-сервер backend для локальной разработки
│
└── frontend
    ├── public
    └── src             # код фронтенда
```

| Слой | Стек | Папка | Ответственность |
|---|---|---|---|
| Backend | Python 3.11+, FastAPI, pydantic | `backend/` | приём ZIP, парсинг, контракт API, гипотезы/доказательства |
| Frontend | React 19, TypeScript, Vite, vis-network | `frontend/` | таблица событий, граф расследования, работа с API |
| CLI | Go 1.26 | `cli/` | загрузка кейсов, статус и состояние из терминала |

## Быстрый старт

### Backend (Python 3.11+)

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt

# отдельная папка загрузок на каждый запуск
CASE_UPLOAD_DIR="$(mktemp -d "$PWD/.uploads/run.XXXXXX")" python -m uvicorn app.main:app
```

API — `http://127.0.0.1:8000`, интерактивная документация — `http://127.0.0.1:8000/docs`.
Проверка: `curl http://127.0.0.1:8000/cases/1` (встроенная заглушка, кейс без alert).

### Frontend (Node 20.19+)

```bash
cd frontend
npm install
npm run dev          # http://localhost:5173, proxy /api → :8000
```

Вверху страницы введи ID кейса или открой `http://localhost:5173/?case=2`.
Переключатель **«Таблица / Граф»**. `src/mockCase.ts` остался как офлайн-пример данных для UI.

### CLI (Go 1.26+, требование `go.mod`)

```bash
cd cli
go build -o tracegraph-cli .                    # Windows: go build -o tracegraph-cli.exe .

go run ./tools/mockserver                       # мок-backend для разработки CLI без Python

./tracegraph-cli upload ../backend/testdata/demo-case_001    # папка кейса (см. «Формат кейса»)
./tracegraph-cli status <case_id>
./tracegraph-cli get <case_id>
```

Адрес backend: флаг `--backend` → env `TRACEGRAPH_BACKEND` → `http://localhost:8000`.
Флаг ставится **перед** аргументом: `./tracegraph-cli upload --backend http://localhost:9000 ./testdata/case_001`.

## API

| Метод | Путь | Что делает |
|---|---|---|
| `POST` | `/cases` | загрузка ZIP-кейса → `{"id", "status": "ready"}` |
| `GET` | `/cases/{id}` | кейс целиком: alert, события, гипотезы, доказательства |
| `GET` | `/cases/{id}/status` | только ID и статус |
| `POST` | `/cases/{id}/hypotheses` | создать гипотезу |
| `PATCH` | `/cases/{id}/hypotheses/{hid}/status` | сменить статус гипотезы |
| `POST` | `/cases/{id}/evidence` | создать доказательство со ссылками на события |
| `POST` | `/cases/{id}/hypotheses/{hid}/evidence/{eid}` | привязать доказательство к гипотезе |
| `DELETE` | `/cases/{id}/hypotheses/{hid}/evidence/{eid}` | отвязать доказательство |

## Формат кейса

ZIP-архив без вложенных папок, четыре файла:

| Файл | Назначение |
|---|---|
| `alert.json` | исходный сигнал: `timestamp`, `description`, `severity` (int), `src_ip`, `dst_ip` |
| `conn.log` | Zeek-лог соединений (`#fields`: ts, uid, id.orig_h/p, id.resp_h/p, proto, service, duration, orig_bytes) |
| `dns.log` | Zeek-лог DNS-запросов (`#fields`: ts, uid, ..., query, qtype_name, rcode_name) |
| `ground_truth.json` | что произошло на самом деле: `scenario`, `verdict`, `facts[]` |

Ограничения загрузки: 12 MB на архив, 10 MB на распакованное содержимое.
`id` события = колонка `uid` из Zeek-лога — по нему привязываются доказательства.
Кейсы и расследования хранятся в памяти процесса и сбрасываются при рестарте backend.

## Демо-кейсы

| Кейс | Сценарий | Severity |
|---|---|---|
| `demo-case_001` (в `backend/testdata/`) | DNS-туннелирование / C2 | high |
| `demo-case_002` | C2 beaconing, биконы каждые 60 c | medium |
| `demo-case_003` | DNS-туннель + exfil 2.3 MB | critical |
| `demo-case_004` | lateral movement, SSH-брутфорс | high |
| `demo-case_005` | false positive — health-check агента | medium |

`demo-case_001` — regression-эталон в репозитории. Кейсы 002–005 поставляются
отдельным архивом `demo-cases/` (ZIP + README со сценариями и false leads).

## Тесты

```bash
cd backend && python -m pytest tests/ -v     # 4 passed: парсинг демо-кейса, workflow гипотез
cd ../cli    && go test ./...
```

## Как мы разрабатываем

- Код попадает в `main` только через Pull Request из отдельной ветки; напрямую в `main` не пишем.
- Перед PR: `go test ./...` в `cli/` и `npm run lint` в `frontend/` должны проходить.
- Форматы данных (Case, Alert, Event, Evidence, Hypothesis) фиксируются в одном общем
  контракте — фронтенд, CLI и парсеры ориентируются на него, расхождений между
  `bytes_sent`/`bytes` и синтетическими id больше не допускается.

## Статус (спринт 1)

**Готово:** CLI `upload`/`status`/`get` с упаковкой кейса; парсеры `alert.json`, `conn.log`,
`dns.log`; backend API с гипотезами и доказательствами (POST/PATCH/DELETE); выровненный
контракт ответов (`id`/`source`/`type`, ISO-время, severity-enum); интерфейс кейса,
подключённый к API; граф расследования на vis-network; regression-тесты backend.

**В работе:** персистентность кейсов (сейчас — память процесса), security-проверки
содержимого загрузок, экспорт отчёта, детектор DNS-туннелирования, docker-compose,
inspector-панель и подсветка окружения узла в графе, скоринг по `ground_truth.json`.

## Лицензия

Copyright (c) 2026 Second Layer L2. Все права защищены.

Код доступен только для просмотра и рецензирования. Копирование, модификация,
распространение и коммерческое использование без письменного разрешения авторов
запрещены. Проект не является open source; выбор open-source лицензии возможен
позже отдельным решением команды.
