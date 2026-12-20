GO      ?= go
BIN     := bin/vibe-vpn
PKG     := ./cmd/vpn
VERSION ?= 0.3.4
PREFIX  ?= /usr/local
DESTDIR ?=

# Reproducible-build knobs. Override on the command line if needed:
#   make build SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)
SOURCE_DATE_EPOCH ?= 0
COMMIT            ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
REPRO_FLAGS       := -trimpath -buildvcs=false
LDFLAGS           := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.buildTime=$(SOURCE_DATE_EPOCH)

export CGO_ENABLED=0
export GOFLAGS ?= -mod=readonly

.PHONY: all build build-windows build-reproducible install vet fmt test cover perf perf-netem integration soak clean run-server run-client

all: build

build:
	$(GO) build $(REPRO_FLAGS) -ldflags "$(LDFLAGS)" -o $(BIN) $(PKG)

# Bit-for-bit identical build given the same toolchain, source tree and
# SOURCE_DATE_EPOCH. Use `make build-reproducible SOURCE_DATE_EPOCH=<git-tag-ts>`.
build-reproducible:
	$(GO) build $(REPRO_FLAGS) -asmflags 'all=-trimpath="$(abspath .)"' -gcflags 'all=-trimpath="$(abspath .)"' -ldflags "$(LDFLAGS) -buildid=" -o $(BIN) $(PKG)

vet:
	$(GO) vet ./...

fmt:
	gofmt -w $$($(GO) list -f '{{.Dir}}' ./... | xargs -I{} find {} -name '*.go')

test:
	$(GO) test -count=1 ./internal/... ./cmd/... ./clients/android/mobile/

cover:
	$(GO) test -count=1 -cover ./internal/... ./cmd/... ./clients/android/mobile/

# Performance gates: AEAD seal+open latency, loopback session pipeline
# throughput and a stateless first-datagram cookie flood with zero state.
# Thresholds are loose enough for shared CI runners and catch large regressions.
perf:
	VPN_PERF_GATE=1 $(GO) test -count=1 -v ./internal/session/ -run '^TestPerfGate'

# Full end-to-end integration test: real TUN devices inside a network
# namespace. Requires root, iproute2, nftables and /dev/net/tun.
integration: build
	sudo env VPN_INTEGRATION=1 VPN_BIN=$$(pwd)/$(BIN) $(GO) test ./test/integration/ -v -count=1

# Real-TUN perf gate with tc netem delay/loss on the veth path (root).
perf-netem: build
	sudo env VPN_PERF_NETEM=1 VPN_BIN=$$(pwd)/$(BIN) $(GO) test ./test/integration/ -run TestPerfNetem -v -count=1

# Long-running reliability soak (root required). Set SOAK_SECONDS to change the
# duration (default 30).
soak: build
	sudo env VPN_SOAK=1 VPN_SOAK_DURATION=$${SOAK_SECONDS:-30} VPN_BIN=$$(pwd)/$(BIN) $(GO) test ./test/integration/ -run TestSoak -v -count=1

# Install the binary, systemd units and example configs.
install: build
	install -d $(DESTDIR)$(PREFIX)/bin \
		$(DESTDIR)$(PREFIX)/lib/systemd/system \
		$(DESTDIR)/etc/vibe-vpn
	install -m 755 $(BIN) $(DESTDIR)$(PREFIX)/bin/vibe-vpn
	sed -e 's|@BIN@|$(PREFIX)/bin/vibe-vpn|' -e 's|@CONFIG@|/etc/vibe-vpn/server.yaml|' \
		deploy/vibe-vpn-server.service > $(DESTDIR)$(PREFIX)/lib/systemd/system/vibe-vpn-server.service
	sed -e 's|@BIN@|$(PREFIX)/bin/vibe-vpn|' -e 's|@CONFIG@|/etc/vibe-vpn/client.yaml|' \
		deploy/vibe-vpn-client.service > $(DESTDIR)$(PREFIX)/lib/systemd/system/vibe-vpn-client.service
	install -m 600 configs/server.yaml.example $(DESTDIR)/etc/vibe-vpn/server.yaml.example
	install -m 600 configs/client.yaml.example $(DESTDIR)/etc/vibe-vpn/client.yaml.example
	@echo "installed. copy configs to /etc/vibe-vpn/ and enable a service:"
	@echo "  sudo systemctl enable --now vibe-vpn-server"

build-windows:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(REPRO_FLAGS) -ldflags "$(LDFLAGS)" -o dist/vibe-vpn.exe ./cmd/vpn

clean:
	rm -rf bin dist

run-server: build
	sudo ./$(BIN) server --config server.yaml

run-client: build
	sudo ./$(BIN) client --config client.yaml
