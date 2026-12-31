package main

import (
	"fmt"
	"io"
)

// runInfoCommand handles every argument except --restore. The server itself
// takes its settings from the environment, so a mistyped argument must not
// start it.
func runInfoCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-version", "version":
			fmt.Fprintln(stdout, "openfieldremote-server", version)
			return 0
		}
	}
	fmt.Fprintln(stderr, "usage: openfieldremote-server\n       openfieldremote-server --version\n       openfieldremote-server --restore FILE.ofb TARGET.db < PASSWORD_FILE\nSettings are read from OPENFIELD_* environment variables.")
	return 2
}
