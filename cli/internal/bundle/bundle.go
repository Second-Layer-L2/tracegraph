package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Контракт бандла повторяет то, что реально принимает backend (POST /cases):
//
//	alert.json                      - обязателен, точка входа кейса
//	conn.log, dns.log               - zeek-логи, источник событий
//	*.pcap, *.pcapng                - wireshark-дампы, альтернативный источник
//	ground_truth.json               - опционален (скоринг не работает без него,
//	                                  но кейс создаётся)
//
// Из источников событий обязателен хотя бы один: zeek-лог или дамп.
var (
	RequiredAlert       = "alert.json"
	eventSourceLogs     = []string{"conn.log", "dns.log"}
	eventSourcePcapExts = []string{".pcap", ".pcapng"}
)

func isPcapExtension(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	for _, wanted := range eventSourcePcapExts {
		if ext == wanted {
			return true
		}
	}
	return false
}

// checkFile checks that a path is an existing non-empty file.
func checkFile(path string) error {
	fileInfo, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return err
		}
		return fmt.Errorf("cannot stat %s: %w", filepath.Base(path), err)
	}
	if fileInfo.IsDir() {
		return fmt.Errorf("%s is a directory, not a file", filepath.Base(path))
	}
	if fileInfo.Size() == 0 {
		return fmt.Errorf("%s is empty", filepath.Base(path))
	}
	return nil
}

// Validate checks that folder contains a valid case bundle.
func Validate(folder string) error {
	folderInfo, err := os.Stat(folder)
	if err != nil {
		return fmt.Errorf("folder not found: %w", err)
	}
	if !folderInfo.IsDir() {
		return fmt.Errorf("%s is not a directory", folder)
	}

	if err := checkFile(filepath.Join(folder, RequiredAlert)); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("missing file: %s", RequiredAlert)
		}
		return err
	}

	// хотя бы один источник событий: zeek-лог или wireshark-дамп
	hasEvents := false
	for _, name := range eventSourceLogs {
		if _, err := os.Stat(filepath.Join(folder, name)); err == nil {
			hasEvents = true
			break
		}
	}
	if !hasEvents {
		entries, readErr := os.ReadDir(folder)
		if readErr != nil {
			return fmt.Errorf("cannot list folder: %w", readErr)
		}
		for _, entry := range entries {
			if !entry.IsDir() && isPcapExtension(entry.Name()) {
				hasEvents = true
				break
			}
		}
	}
	if !hasEvents {
		return fmt.Errorf("no event sources: need conn.log, dns.log or a .pcap/.pcapng capture")
	}

	// ground_truth.json опционален, но если лежит пустым - это явно ошибка
	groundTruth := filepath.Join(folder, "ground_truth.json")
	if _, err := os.Stat(groundTruth); err == nil {
		if err := checkFile(groundTruth); err != nil {
			return err
		}
	}

	return nil
}

// Pack zips the bundle files the same way the backend expects them:
// flat archive, names without folders.
func Pack(folder string) ([]byte, error) {
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	write := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", filepath.Base(path), err)
		}
		w, err := zw.Create(filepath.Base(path))
		if err != nil {
			return fmt.Errorf("zip create %s: %w", filepath.Base(path), err)
		}
		if _, err := w.Write(data); err != nil {
			return fmt.Errorf("zip write %s: %w", filepath.Base(path), err)
		}
		return nil
	}

	// alert.json обязателен (Validate это уже проверил)
	if err := write(filepath.Join(folder, RequiredAlert)); err != nil {
		return nil, err
	}

	// zeek-логи - если есть
	for _, name := range eventSourceLogs {
		if _, err := os.Stat(filepath.Join(folder, name)); err == nil {
			if err := write(filepath.Join(folder, name)); err != nil {
				return nil, err
			}
		}
	}

	// wireshark-дампы - все, что лежат в папке
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, fmt.Errorf("cannot list folder: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !isPcapExtension(entry.Name()) {
			continue
		}
		if err := write(filepath.Join(folder, entry.Name())); err != nil {
			return nil, err
		}
	}

	// ground_truth.json - опционален
	groundTruth := filepath.Join(folder, "ground_truth.json")
	if _, err := os.Stat(groundTruth); err == nil {
		if err := write(groundTruth); err != nil {
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zip close: %w", err)
	}

	return buf.Bytes(), nil
}

// IsCapture reports whether the file name has a wireshark capture extension.
func IsCapture(name string) bool {
	return isPcapExtension(name)
}

// synthesizedAlert mirrors the alert.json contract the backend parses
// (app.parsers.cborfile.Alert: timestamp, description, severity, src_ip, dst_ip).
type synthesizedAlert struct {
	Timestamp   string `json:"timestamp"`
	Description string `json:"description"`
	Severity    int    `json:"severity"`
	SrcIP       string `json:"src_ip"`
	DstIP       string `json:"dst_ip"`
}

// buildAlertJSON synthesizes alert.json for a bare capture upload: backend
// creates the case without it, but the frontend opens only cases with an
// alert, and a raw pcap has no SIEM alert attached.
func buildAlertJSON(captureName string) ([]byte, error) {
	alert := synthesizedAlert{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Description: fmt.Sprintf("Capture upload: %s. Attached by CLI: no SIEM alert was provided for this bundle.", captureName),
		Severity:    5,
		SrcIP:       "unknown",
		DstIP:       "unknown",
	}
	data, err := json.MarshalIndent(alert, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal alert: %w", err)
	}
	return data, nil
}

// PackCapture zips a bare .pcap/.pcapng file with a synthesized alert.json.
func PackCapture(capturePath string) ([]byte, error) {
	if err := checkFile(capturePath); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("file not found: %s", capturePath)
		}
		return nil, err
	}
	if !isPcapExtension(capturePath) {
		return nil, fmt.Errorf("%s is not a .pcap/.pcapng capture", filepath.Base(capturePath))
	}

	alertData, err := buildAlertJSON(filepath.Base(capturePath))
	if err != nil {
		return nil, err
	}

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	alert, err := zw.Create(RequiredAlert)
	if err != nil {
		return nil, fmt.Errorf("zip create %s: %w", RequiredAlert, err)
	}
	if _, err := alert.Write(alertData); err != nil {
		return nil, fmt.Errorf("zip write %s: %w", RequiredAlert, err)
	}

	captureData, err := os.ReadFile(capturePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(capturePath), err)
	}
	capture, err := zw.Create(filepath.Base(capturePath))
	if err != nil {
		return nil, fmt.Errorf("zip create %s: %w", filepath.Base(capturePath), err)
	}
	if _, err := capture.Write(captureData); err != nil {
		return nil, fmt.Errorf("zip write %s: %w", filepath.Base(capturePath), err)
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zip close: %w", err)
	}
	return buf.Bytes(), nil
}
