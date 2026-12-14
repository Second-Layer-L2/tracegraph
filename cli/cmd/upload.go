package cmd

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"tracegraph-cli/internal/bundle"
	"tracegraph-cli/internal/client"
	"tracegraph-cli/internal/config"
)

// runUpload handles the `upload` command.
// The path is either a case folder (alert.json + event sources) or a bare
// .pcap/.pcapng capture - the CLI attaches a synthesized alert.json to it.
func runUpload(args []string) {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	backend := fs.String("backend", "", "backend address")

	mustParse(fs, args)

	path := requireOneArg(fs, "usage: tracegraph-cli upload <folder-or-capture>")

	info, err := os.Stat(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "path not found: %s\n", path)
		os.Exit(1)
	}

	var data []byte
	switch {
	case info.IsDir():
		if err := bundle.Validate(path); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		data, err = bundle.Pack(path)
	case bundle.IsCapture(filepath.Base(path)):
		data, err = bundle.PackCapture(path)
	default:
		fmt.Fprintf(os.Stderr, "%s is neither a case folder nor a .pcap/.pcapng capture (zip archives are uploaded via the web UI)\n", path)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	url := config.BackendURL(*backend)

	created, err := client.UploadCase(url, data)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Printf("Case created: id=%s, status=%s\n", created.ID, created.Status)
}
