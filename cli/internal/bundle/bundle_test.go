package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// writeBundle creates a temp dir with the named files filled with dummy data.
func writeBundle(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte("dummy"), 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func writeValidZeekBundle(t *testing.T) string {
	t.Helper()
	return writeBundle(t, RequiredAlert, "conn.log", "dns.log", "ground_truth.json")
}

func writeValidPcapBundle(t *testing.T) string {
	t.Helper()
	return writeBundle(t, RequiredAlert, "ground_truth.json", "mixed-c2-session.pcap")
}

func TestValidate(t *testing.T) {
	t.Run("valid folder with zeek logs", func(t *testing.T) {
		dir := writeValidZeekBundle(t)
		if err := Validate(dir); err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})

	t.Run("valid folder with pcap capture only", func(t *testing.T) {
		dir := writeValidPcapBundle(t)
		if err := Validate(dir); err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})

	t.Run("valid folder with pcapng capture", func(t *testing.T) {
		dir := writeBundle(t, RequiredAlert, "dga-nxdomain.pcapng")
		if err := Validate(dir); err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})

	t.Run("missing folder", func(t *testing.T) {
		err := Validate("/nonexistent/path/xyz-12345")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("not a directory", func(t *testing.T) {
		tmp := filepath.Join(t.TempDir(), "file.txt")
		if err := os.WriteFile(tmp, []byte("x"), 0644); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if err := Validate(tmp); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("missing alert.json", func(t *testing.T) {
		dir := writeValidZeekBundle(t)
		if err := os.Remove(filepath.Join(dir, RequiredAlert)); err != nil {
			t.Fatalf("setup: %v", err)
		}
		err := Validate(dir)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if got := err.Error(); got != "missing file: alert.json" {
			t.Fatalf("unexpected message: %s", got)
		}
	})

	t.Run("empty alert.json", func(t *testing.T) {
		dir := writeValidZeekBundle(t)
		if err := os.WriteFile(filepath.Join(dir, RequiredAlert), []byte{}, 0644); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if err := Validate(dir); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("no event sources", func(t *testing.T) {
		dir := writeBundle(t, RequiredAlert, "ground_truth.json")
		err := Validate(dir)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if got := err.Error(); got != "no event sources: need conn.log, dns.log or a .pcap/.pcapng capture" {
			t.Fatalf("unexpected message: %s", got)
		}
	})

	t.Run("empty ground truth is rejected", func(t *testing.T) {
		dir := writeValidZeekBundle(t)
		if err := os.WriteFile(filepath.Join(dir, "ground_truth.json"), []byte{}, 0644); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if err := Validate(dir); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("ground truth can be absent", func(t *testing.T) {
		dir := writeBundle(t, RequiredAlert, "conn.log")
		if err := Validate(dir); err != nil {
			t.Fatalf("expected nil, got %v", err)
		}
	})
}

func TestPack(t *testing.T) {
	t.Run("zeek bundle", func(t *testing.T) {
		dir := writeValidZeekBundle(t)
		data, err := Pack(dir)
		if err != nil {
			t.Fatalf("Pack failed: %v", err)
		}
		if len(data) == 0 {
			t.Fatal("Pack returned empty data")
		}

		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("not a valid zip: %v", err)
		}
		if len(zr.File) != 4 {
			t.Fatalf("expected 4 files, got %d", len(zr.File))
		}
	})

	t.Run("pcap bundle packs the capture", func(t *testing.T) {
		dir := writeValidPcapBundle(t)
		data, err := Pack(dir)
		if err != nil {
			t.Fatalf("Pack failed: %v", err)
		}

		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("not a valid zip: %v", err)
		}

		names := make(map[string]bool)
		for _, f := range zr.File {
			names[f.Name] = true
		}
		for _, want := range []string{RequiredAlert, "ground_truth.json", "mixed-c2-session.pcap"} {
			if !names[want] {
				t.Errorf("missing %s in zip", want)
			}
		}
	})

	t.Run("several captures and no ground truth", func(t *testing.T) {
		dir := writeBundle(t, RequiredAlert, "beacon-60s.pcap", "dga-nxdomain.pcapng")
		data, err := Pack(dir)
		if err != nil {
			t.Fatalf("Pack failed: %v", err)
		}

		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("not a valid zip: %v", err)
		}
		if len(zr.File) != 3 {
			t.Fatalf("expected 3 files, got %d", len(zr.File))
		}
	})
}

func TestIsCapture(t *testing.T) {
	for name, want := range map[string]bool{
		"a.pcap":    true,
		"a.pcapng":  true,
		"A.PCAP":    true,
		"a.zip":     false,
		"a.log":     false,
		"pcap":      false,
		"a.pcap.gz": false,
	} {
		if got := IsCapture(name); got != want {
			t.Errorf("IsCapture(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestPackCapture(t *testing.T) {
	t.Run("bare pcap becomes a valid bundle", func(t *testing.T) {
		dir := t.TempDir()
		capture := filepath.Join(dir, "normal-office.pcap")
		if err := os.WriteFile(capture, []byte("pcap-bytes"), 0644); err != nil {
			t.Fatalf("setup: %v", err)
		}

		data, err := PackCapture(capture)
		if err != nil {
			t.Fatalf("PackCapture failed: %v", err)
		}

		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatalf("not a valid zip: %v", err)
		}
		if len(zr.File) != 2 {
			t.Fatalf("expected 2 files, got %d", len(zr.File))
		}

		names := map[string]bool{}
		for _, f := range zr.File {
			names[f.Name] = true
		}
		if !names[RequiredAlert] || !names["normal-office.pcap"] {
			t.Fatalf("zip misses alert.json or capture: %v", names)
		}

		// alert.json обязан парситься как JSON с числовой severity
		alertFile, err := zr.Open(RequiredAlert)
		if err != nil {
			t.Fatalf("open alert: %v", err)
		}
		defer alertFile.Close()
		var alert struct {
			Timestamp   string `json:"timestamp"`
			Description string `json:"description"`
			Severity    int    `json:"severity"`
			SrcIP       string `json:"src_ip"`
			DstIP       string `json:"dst_ip"`
		}
		if err := json.NewDecoder(alertFile).Decode(&alert); err != nil {
			t.Fatalf("alert.json is not valid json: %v", err)
		}
		if alert.Severity != 5 {
			t.Errorf("severity = %d, want 5", alert.Severity)
		}
		if alert.Description == "" || alert.Timestamp == "" {
			t.Errorf("alert.json has empty description/timestamp: %+v", alert)
		}
	})

	t.Run("pcapng is accepted", func(t *testing.T) {
		capture := filepath.Join(t.TempDir(), "dga-nxdomain.pcapng")
		if err := os.WriteFile(capture, []byte("pcapng-bytes"), 0644); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if _, err := PackCapture(capture); err != nil {
			t.Fatalf("PackCapture failed: %v", err)
		}
	})

	t.Run("non-capture file is rejected", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "archive.zip")
		if err := os.WriteFile(file, []byte("zip-bytes"), 0644); err != nil {
			t.Fatalf("setup: %v", err)
		}
		if _, err := PackCapture(file); err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		_, err := PackCapture(filepath.Join(t.TempDir(), "nope.pcap"))
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}
