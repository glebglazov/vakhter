# Builds vakhter and puts it on PATH. `vakhter setup` then copies the binary
# into /usr/local/libexec/vakhter for the daemon; this only installs the
# command you type.
#
#   make                      build ./bin/vakhter
#   sudo make install         install to /usr/local/bin
#   make install PREFIX=~/.local
#
# Build as yourself first if root has no go on its PATH:
#   make && sudo make install

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=
GO      ?= go

BIN     := bin/vakhter
# Every file, not only Go: the approval page embeds its web files.
SOURCES := $(shell find cmd internal -type f -not -name '*_test.go') go.mod go.sum

.PHONY: all build install uninstall test vet clean

all: build

build: $(BIN)

$(BIN): $(SOURCES)
	$(GO) build -trimpath -o $@ ./cmd/vakhter

install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/vakhter

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/vakhter

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
