VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
GOFLAGS := -trimpath
LDFLAGS := -s -w

.PHONY: test build dist integration clean
test:
	go vet ./...
	go test -race ./...

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/saring ./cmd/saring

dist: build
	rm -rf dist/saring-$(VERSION) && mkdir -p dist/saring-$(VERSION)/systemd
	cp dist/saring deploy/install.sh deploy/uninstall.sh deploy/saring.example.yaml README.md dist/saring-$(VERSION)/
	cp deploy/systemd/saring.service dist/saring-$(VERSION)/systemd/
	tar -C dist -czf dist/saring-$(VERSION)-linux-amd64.tar.gz saring-$(VERSION)

# Jalankan di host Debian yang sudah di-install saring (butuh root).
integration:
	sudo sh test/integration/run.sh

clean:
	rm -rf dist
