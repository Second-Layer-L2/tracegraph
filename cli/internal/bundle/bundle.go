package bundle

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
