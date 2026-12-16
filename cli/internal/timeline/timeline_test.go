package timeline

import (
	"strings"
	"testing"
	"time"
)

// минимальный ответ GET /cases/{id}: два события в "неправильном" порядке
func sampleCase() map[string]any {
	return map[string]any{
		"events": []any{
			map[string]any{
				"id":        "Cabc201",
				"timestamp": "2026-10-12T13:01:05Z",
				"type":      "conn",
				"src_ip":    "10.0.0.7",
				"src_port":  51100.0,
				"dst_ip":    "203.0.113.66",
				"dst_port":  443.0,
				"service":   "ssl",
				"duration":  0.5,
				"bytes":     418.0,
			},
			map[string]any{
				"id":        "Cdns101",
				"timestamp": "2026-10-12T13:01:00Z",
				"type":      "dns",
				"query":     "keepalive.update-cdn.biz",
				"qtype":     "A",
				"rcode":     "NOERROR",
			},
			map[string]any{
				"id":        "Cbad",
				"timestamp": "not-a-time",
				"type":      "conn",
			},
		},
	}
}

func TestBuildSortsByTimeAndSkipsBadRows(t *testing.T) {
	entries := Build(sampleCase())

	if len(entries) != 2 {
		t.Fatalf("want 2 entries, got %d (битые строки должны пропускаться)", len(entries))
	}
	if entries[0].ID != "Cdns101" || entries[1].ID != "Cabc201" {
		t.Fatalf("timeline not sorted by time: %s, %s", entries[0].ID, entries[1].ID)
	}
	if entries[0].Time != time.Date(2026, 10, 12, 13, 1, 0, 0, time.UTC) {
		t.Fatalf("parsed time mismatch: %s", entries[0].Time)
	}
}

func TestFormatContainsKeyFields(t *testing.T) {
	out := Format(Build(sampleCase()))

	want := []string{
		"13:01:00  dns   Cdns101  keepalive.update-cdn.biz A/NOERROR",
		"13:01:05  conn  Cabc201  10.0.0.7:51100 -> 203.0.113.66:443 ssl 0.5s 418B",
	}
	for _, line := range want {
		if !strings.Contains(out, line) {
			t.Fatalf("formatted timeline missing line:\n  %q\ngot:\n%s", line, out)
		}
	}
}
