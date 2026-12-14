package cmd

import (
	"flag"
	"fmt"
	"os"

	"tracegraph-cli/internal/client"
	"tracegraph-cli/internal/config"
	"tracegraph-cli/internal/timeline"
)

// runTimeline handles the `timeline` command: ASCII-таймлайн событий кейса
// в порядке времени - биконы и туннели видны "ступеньками" ещё до открытия UI.
func runTimeline(args []string) {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	backend := fs.String("backend", "", "backend address")

	mustParse(fs, args)

	id := requireOneArg(fs, "usage: tracegraph-cli timeline <id>")
	url := config.BackendURL(*backend)

	c, err := client.GetCase(url, id)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	fmt.Print(timeline.Format(timeline.Build(*c)))
}
