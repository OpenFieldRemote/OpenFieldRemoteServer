#!/bin/sh
# Print the licenses of everything compiled into the Linux server.
set -eu
echo "openfieldremote-server contains the following software."
printf '\n==== Go standard library ====\n\n'
root=$(go env GOROOT)
if [ -f "$root/LICENSE" ]; then cat "$root/LICENSE"; else cat "$root/../LICENSE"; fi
modules=$(CGO_ENABLED=0 GOOS=linux go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/server | sort -u)
for module in $modules; do
	path=${module%%|*} rest=${module#*|}
	version=${rest%%|*} dir=${rest#*|}
	printf '\n==== %s %s ====\n\n' "$path" "$version"
	found=
	for file in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
		if [ -f "$file" ]; then cat "$file"; echo; found=1; fi
	done
	if [ -z "$found" ]; then echo "no license file for $path" >&2; exit 1; fi
done
