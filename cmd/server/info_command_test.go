package main

import (
	"bytes"
	"testing"
)

func TestInfoCommand(t *testing.T) {
	for _, c := range []struct {
		args   []string
		code   int
		stdout string
	}{
		{[]string{"--version"}, 0, "openfieldremote-server " + version + "\n"},
		{[]string{"-version"}, 0, "openfieldremote-server " + version + "\n"},
		{[]string{"--help"}, 2, ""},
		{[]string{"--version", "extra"}, 2, ""},
	} {
		var stdout, stderr bytes.Buffer
		if code := runInfoCommand(c.args, &stdout, &stderr); code != c.code || stdout.String() != c.stdout || (code != 0) != (stderr.Len() > 0) {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", c.args, code, stdout.String(), stderr.String())
		}
	}
}
