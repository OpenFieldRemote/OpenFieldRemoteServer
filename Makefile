.PHONY: run build server-linux dist test vet fmt

# On macOS, binaries linked by Go itself may lack LC_UUID and do not start.
ifeq ($(shell uname -s),Darwin)
GO_ENV := CGO_ENABLED=1
GO_LINK_FLAGS := -ldflags=-linkmode=external
endif

run:
	$(GO_ENV) go run $(GO_LINK_FLAGS) ./cmd/server

build:
	mkdir -p bin
	$(GO_ENV) go build $(GO_LINK_FLAGS) -o bin/openfieldremote-server ./cmd/server
ifeq ($(shell uname -s),Darwin)
	codesign -s - --force bin/openfieldremote-server # Go can leave it invalid
endif

server-linux:
	mkdir -p bin
	GOOS=linux GOARCH=amd64 GOFLAGS= CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/openfieldremote-server-linux-amd64 ./cmd/server
	GOOS=linux GOARCH=arm64 GOFLAGS= CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/openfieldremote-server-linux-arm64 ./cmd/server

# Release archives. Their names carry the version of the program.
VERSION := $(shell sed -n 's/^const version = "\(.*\)"$$/\1/p' cmd/server/main.go)
dist: server-linux
	test -n "$(VERSION)"
	rm -rf dist
	mkdir -p dist
	sh scripts/notices.sh > dist/THIRD_PARTY_NOTICES.txt
	for arch in amd64 arm64; do \
		name=OpenFieldRemote-server-$(VERSION)-linux-$$arch && dir=dist/$$name && mkdir $$dir && \
		cp bin/openfieldremote-server-linux-$$arch $$dir/openfieldremote-server && \
		cp deploy/env.example deploy/openfieldremote-server.service LICENSE README.md docs/DEPLOY.md docs/DEPLOY.zh-CN.md dist/THIRD_PARTY_NOTICES.txt $$dir/ && \
		tar -C dist -czf $$dir.tar.gz $$name && rm -r $$dir || exit 1; \
	done
	cp deploy/env.example deploy/compose.yaml dist/
	cd dist && rm THIRD_PARTY_NOTICES.txt && (sha256sum * 2>/dev/null || shasum -a 256 *) > ../SHA256SUMS && mv ../SHA256SUMS .

test:
	$(GO_ENV) go test $(GO_LINK_FLAGS) ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal sdk
