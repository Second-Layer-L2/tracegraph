# TraceGraph

Рабочее место для расследования ИБ-инцидентов: на входе — `alert` и набор данных по кейсу
(сетевые логи `Zeek`, при необходимости `PCAP`), на выходе — сохранённый ход расследования аналитика:
гипотезы, проверенные факты и обоснованные выводы.

Смысл проекта — не "ещё один просмотрщик логов", а инструмент, который фиксирует цепочку **alert -> гипотеза -> проверка -> доказательство -> статус -> вывод**, чтобы расследование можно было воспроизвести и показать другому человеку.

## Сценарий работы

1. Открыть кейс (например, `case_001`).
2. Увидеть исходный alert и связанные с ним события.
3. Сформулировать гипотезу («хост обращался к подозрительному домену»).
4. Прикрепить к гипотезе конкретные события как доказательства.
5. Отметить гипотезу: подтверждена / опровергнута / неясна.
6. Сохранить состояние расследования.

## Структура репозитория

```
tracegraph/
├── cli/                 # CLI на Go: загрузка кейсов в backend
│   ├── cmd/             # команды: upload, status, get
│   ├── internal/        # bundle (упаковка кейса) и client (HTTP-клиент)
│   ├── tools/mockserver # мок-сервер backend для локальной разработки
│   └── testdata/case_001
├── backend/app          # API кейсов на Python и FastAPI
└── frontend/            # интерфейс расследования (React + Vite + TypeScript)
    └── src/components/  # AlertCard, EventsTable, HypothesesList, EvidenceList, HypothesisForm
```

## Быстрый старт

### CLI (папка `cli/`)

Требуется [Go](https://go.dev/) 1.22+.

```bash
cd cli
go build -o tracegraph-cli .        # Windows: go build -o tracegraph-cli.exe .

# поднять мок-сервер backend (в отдельном терминале)
go run ./tools/mockserver

# загрузить тестовый кейс
./tracegraph-cli upload ./testdata/case_001

# статус и полное состояние кейса
./tracegraph-cli status <case_id>
./tracegraph-cli get <case_id>
```

Адрес backend определяется так: флаг `--backend` -> переменная окружения `TRACEGRAPH_BACKEND` -> по умолчанию `http://localhost:8000`. Флаг ставится **перед** аргументом:

```bash
./tracegraph-cli upload --backend http://localhost:9000 ./testdata/case_001
```

Папка кейса должна содержать: `alert.json`, `dns.log`, `conn.log`, `ground_truth.json`.

### Frontend (папка `frontend/`)

Требуется Node.js 20+.

```bash
cd frontend
npm install
npm run dev        # дев-сервер Vite
```

Другие команды: `npm run build` (сборка), `npm run preview` (предпросмотр сборки), `npm run lint` (oxlint).

> Интерфейс читает кейс из backend через дев-proxy Vite (`/api` → `http://127.0.0.1:8000`): вверху страницы введи ID загруженного кейса или открой `http://localhost:5173/?case=2`. Переключатель «Таблица / Граф» показывает события или граф расследования. Файл `src/mockCase.ts` остался как пример данных для офлайн-разработки UI.

### Backend (папка `backend/`)

Требуется Python 3.11+. Команды запуска для macOS и Linux:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

# запустить FastAPI с отдельной папкой загрузок
mkdir -p .uploads
CASE_UPLOAD_DIR="$(mktemp -d "$PWD/.uploads/run.XXXXXX")" \
  python -m uvicorn app.main:app
```

API доступно по адресу `http://127.0.0.1:8000`, интерактивная документация — по адресу http://127.0.0.1:8000/docs.

Проверка запуска:

```bash
curl http://127.0.0.1:8000/cases/1
```

- `POST /cases` принимает ZIP-архив и возвращает ID и статус нового кейса.
- `GET /cases/{id}` возвращает кейс: alert, события conn + dns, гипотезы и доказательства.
- `GET /cases/{id}/status` возвращает ID и статус кейса.
- `POST /cases/{id}/hypotheses` создаёт гипотезу; `PATCH /cases/{id}/hypotheses/{hid}/status` меняет статус.
- `POST /cases/{id}/evidence` создаёт доказательство со ссылками на события.
- `POST/DELETE /cases/{id}/hypotheses/{hid}/evidence/{eid}` привязывает и отвязывает доказательство.

`CASE_UPLOAD_DIR` задаёт каталог для распакованных файлов. Команда выше создаёт отдельный каталог внутри `backend/.uploads/` на каждый запуск. Данные кейсов для API хранятся в памяти и сбрасываются при остановке сервера. Распакованные файлы остаются на диске.

### Тесты

```bash
cd backend
python -m pytest tests/ -v       # regression-прогон демо-кейса и workflow гипотез

cd ../cli
go test ./...
```

## Тестовый кейс case_001

Учебный инцидент: хост `10.0.0.5` генерирует аномальные DNS-запросы и попытки соединений с подозрительными адресами (возможно DNS-туннелирование или активность C2). Файлы кейса — `cli/testdata/case_001/`:

- `alert.json` — исходный сигнал, с которого начинается расследование;
- `dns.log`, `conn.log` — нормализованные логи Zeek;
- `ground_truth.json` — что произошло на самом деле (для проверки правильности выводов).

Кейс используется как regression-эталон: после любых изменений он должен загружаться и обрабатываться без ошибок.

## Как мы разрабатываем

- Код попадает в `main` только через Pull Request из отдельной ветки; напрямую в `main` не пишем.
- Перед PR: `go test ./...` в `cli/` и `npm run lint` в `frontend/` должны проходить.
- Форматы данных (Case, Alert, Event, Evidence, Hypothesis) фиксируются в одном общем контракте — фронтенд, CLI и парсеры ориентируются на него.

## Статус (спринт 1)

Готово: CLI `upload`/`status`/`get` с упаковкой кейса, парсеры dns.log, conn.log и alert.json, тесты, backend API с гипотезами и доказательствами (POST/PATCH/DELETE), выровненный контракт ответов (id/source/type, ISO-время, severity-enum), интерфейс кейса, подключённый к API, граф расследования на vis-network (Таблица/Граф, клик по узлу активирует гипотезу), regression-тесты backend (`pytest`), тестовый кейс

В работе: персистентность кейсов (сейчас — память процесса), security-проверки содержимого загрузок, экспорт отчёта, детектор DNS-туннелирования, docker-compose.

## Лицензия

Copyright (c) 2026 Second Layer L2. Все права защищены.

Код доступен только для просмотра и рецензирования. Копирование, модификация, распространение и коммерческое использование без письменного разрешения авторов запрещены. Проект не является open source; выбор open-source лицензии возможен позже отдельным решением команды.
