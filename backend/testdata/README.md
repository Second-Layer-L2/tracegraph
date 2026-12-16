# Демо-кейсы TRACEGRAPH (Sprint 1)

Четыре новых кейса к существующему `demo-case_001` (dns-туннель/C2). Все
проверены загрузкой в backend ветки `feat/graph` (status=ready, поля контракта
на месте, id событий уникальны). Формат ZIP — как у demo-case_001: плоский,
4 файла: `alert.json`, `conn.log`, `dns.log`, `ground_truth.json`.

| Кейс | Сценарий | conn | dns | severity | Что проверяет |
|---|---|---|---|---|---|
| demo-case_002 | C2 beaconing | 9 | 3 | medium | регулярность биконов (шаг 60 c), мелкие равномерные payload'ы |
| demo-case_003 | DNS-туннель + exfil | 3 | 17 | critical | взрыв поддоменов (15 TXT-узлов в графе), NXDOMAIN-соотношение |
| demo-case_004 | Lateral movement (SSH) | 8 | 2 | high | чисто внутренний трафик: доменов почти нет, граф из IP |
| demo-case_005 | False positive | 6 | 3 | medium | гипотеза, которую надо **Rejected** (красный узел графа) |

## Зачем именно такие

- **002**: биконы идут ровно через 60 c (±3 c) в 13:01–13:07 UTC, orig_bytes
  312–590. На графе видно цепочку `keepalive.update-cdn.biz` → `203.0.113.66`;
  в inspector'е (когда сделаешь) равномерность bytes станет очевидной.
- **003**: 15 поддоменов `dnsflick.net` → сейчас это 15 разных domain-узлов.
  Кейс специально «перегружает» граф, чтобы мотивировать агрегацию по
  registrable domain (идея №3 из tracegraph-ideas-next.md).
- **004**: только два DNS-запроса на внутренний резолвер 10.0.0.53, вся история
  — брутфорс SSH (5 отказов) → успешная сессия → SMB. Проверяет, что граф
  читается без доменов.
- **005**: три «проб» портов 8080/8443/9443 — на деле health-check'и агента.
  ground_truth `verdict: false_positive`: правильный исход расследования —
  гипотеза в статусе Rejected.

## Загрузка

```bash
cd tracegraph/backend
curl -s -X POST --data-binary @testdata/demo-case_003.zip \
     -H "Content-Type: application/zip" http://127.0.0.1:8000/cases
# {"id":"4","status":"ready"}
```

или через CLI:

```bash
cd tracegraph/cli && go run ./cmd upload --file ../backend/testdata/demo-case_003.zip
```

и открой `http://localhost:5173/?case=<id>` (id напечатает curl; нумерация
считается от рестарта backend — кейсы в памяти).

Папки `demo-case_00X/` рядом с ZIP — то же содержимое для чтения. Положи
ZIP'ы в `backend/testdata/`, если хочешь гонять их regression-тестами
по образцу `test_regression.py`.

## Где события и как привязывать evidence

`id` события = колонка `uid` из Zeek-лога (например, `Cabc2{3..9}` — биконы,
`Cdns3{2..16}` — туннель). Привязка evidence идёт по этим id — смотри факты в
`ground_truth.json` каждого кейса: там отмечено, какие uid'ы — «палево», какие
— false leads (SMB, office365, wikipedia, RDP).

## Перегенерация

`make_demo_cases.py` в этой папке: правь сценарии/тайминги и запускай
`python make_demo_cases.py` — соберёт ZIP и прогонит валидацию через
TestClient (без поднятого сервера).
