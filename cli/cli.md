# TraceGraph CLI

Command-line tool for uploading case bundles to TraceGraph backend.

## Install

```bash
go build -o tracegraph-cli.exe .
```

## Configuration

Backend URL priority:
1. `--backend` flag
2. `TRACEGRAPH_BACKEND` env var
3. Default: `http://localhost:8000`

## Commands

### upload

Upload a case from a folder or a bare wireshark capture.

```bash
tracegraph-cli upload <folder-or-capture> [--backend <url>]
```

Two forms of `<path>`:

1. **Case folder** must contain:
   - `alert.json` (required)
   - at least one event source: `conn.log`, `dns.log` or a `.pcap`/`.pcapng` capture
   - `ground_truth.json` (optional, needed for scoring)

2. **Bare capture** (`some.pcap` / `some.pcapng`): the CLI attaches a
   synthesized `alert.json` automatically, so the case opens in the web UI
   even without a SIEM alert.

Examples:
```bash
tracegraph-cli upload ./testdata/case_001
# Case created: id=abc-123, status=ready

tracegraph-cli upload ../backend/testdata/demo-case_006-pcap/
# Case created: id=2, status=ready

tracegraph-cli upload ~/Downloads/normal-office.pcap
# Case created: id=7, status=ready   (alert.json synthesized by CLI)
```

Errors go to stderr with exit code 1; a running backend is required
(`dial tcp ...: connect: connection refused` means the backend is down).

### status

Show case status.

```bash
tracegraph-cli status <id> [--backend <url>]
```

Example:
```bash
tracegraph-cli status abc-123
# Case abc-123: status=done
```

### get

Show full case.

```bash
tracegraph-cli get <id> [--backend <url>]
```

Example:
```bash
tracegraph-cli get abc-123
# { ... JSON ... }
```

## Flags

| Flag | Description |
|------|-------------|
| `--backend <url>` | Backend URL. Overrides env var and default. |
| `--help, -h` | Show usage. |

**Note:** Flags must come **before** positional arguments:
```bash
tracegraph-cli upload --backend http://x:9000 ./case_001
```

## Development

Mock server for local testing:
```bash
go run ./tools/mockserver
```

Run tests:
```bash
go test ./...
```
