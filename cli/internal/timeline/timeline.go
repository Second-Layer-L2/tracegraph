package timeline

import (
	"fmt"
	"sort"
	"time"
)

// Entry is a single row of the case timeline.
type Entry struct {
	Time   time.Time
	Kind   string // "conn" | "dns"
	ID     string // Zeek uid = event id in the backend contract
	Detail string
}

// Build converts a raw GET /cases/{id} response (map[string]any) into a
// time-sorted timeline. Events with unparsable timestamps are skipped.
func Build(caseData map[string]any) []Entry {
	rawEvents, _ := caseData["events"].([]any)

	entries := make([]Entry, 0, len(rawEvents))
	for _, rawEvent := range rawEvents {
		event, ok := rawEvent.(map[string]any)
		if !ok {
			continue
		}

		moment, err := time.Parse(time.RFC3339, toString(event["timestamp"]))
		if err != nil {
			continue // битое время - строка не попадает в таймлайн
		}

		kind := toString(event["type"])
		detail := ""
		if kind == "dns" {
			detail = fmt.Sprintf("%s %s/%s", toString(event["query"]), toString(event["qtype"]), toString(event["rcode"]))
		} else {
			detail = fmt.Sprintf("%s:%s -> %s:%s %s %s %s",
				toString(event["src_ip"]), portString(event["src_port"]),
				toString(event["dst_ip"]), portString(event["dst_port"]),
				toString(event["service"]), durationString(event["duration"]), bytesString(event["bytes"]))
		}

		entries = append(entries, Entry{
			Time:   moment,
			Kind:   kind,
			ID:     toString(event["id"]),
			Detail: detail,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Time.Before(entries[j].Time)
	})
	return entries
}

// Format renders entries as fixed-width lines: "13:00:04  conn  Cabc201  ...".
func Format(entries []Entry) string {
	var out string
	for _, entry := range entries {
		out += fmt.Sprintf("%s  %-4s  %s  %s\n",
			entry.Time.UTC().Format("15:04:05"), entry.Kind, entry.ID, entry.Detail)
	}
	return out
}

func toString(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return ""
}

func portString(value any) string {
	if n, ok := value.(float64); ok {
		return fmt.Sprintf("%d", int(n))
	}
	return "-"
}

func durationString(value any) string {
	if n, ok := value.(float64); ok {
		return fmt.Sprintf("%.1fs", n)
	}
	return "-"
}

func bytesString(value any) string {
	if n, ok := value.(float64); ok {
		return fmt.Sprintf("%dB", int(n))
	}
	return "-"
}
