# Builds vakhter and puts it on PATH. `vakhter setup` then copies the binary
# into /usr/local/libexec/vakhter for the daemon; this only installs the
# command you type.
#
#   make                      build ./bin/vakhter
#   sudo make install         install to /usr/local/bin
#   make install PREFIX=~/.local
#   make deploy               upgrade every gateway: build for its OS/arch,
#                             install, `sudo vakhter setup`, then `vakhter
#                             status`. You type sudo passwords where asked.
#   make deploy GATEWAYS="local user@host"
#   make deploy DRY_RUN=1     print each command, run nothing
#   OP_BIOMETRIC_UNLOCK_ENABLED=false make deploy
#                             type the 1Password password here, not Touch ID
#
# GATEWAYS is `local` (this machine) and ssh hosts. Its default is the
# words in the untracked file deploy.hosts, else $$VAKHTER_GATEWAYS, else
# `local`. Use the full ssh host name that the host key check knows.
#
# Build as yourself first if root has no go on its PATH:
#   make && sudo make install

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=
GO      ?= go

GATEWAYS ?= $(or $(strip $(shell grep -hv '^\#' deploy.hosts 2>/dev/null)),$(VAKHTER_GATEWAYS),local)
DRY_RUN ?=

BIN     := bin/vakhter
# Every file, not only Go: the approval page embeds its web files.
SOURCES := $(shell find cmd internal -type f -not -name '*_test.go') go.mod go.sum

.PHONY: all build install uninstall deploy test app-test sandbox mac-app vet clean

all: build

build: $(BIN)

$(BIN): $(SOURCES)
	$(GO) build -trimpath -o $@ ./cmd/vakhter

install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/vakhter

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/vakhter

deploy:
	GO=$(GO) BINDIR=$(BINDIR) DRY_RUN=$(DRY_RUN) sh scripts/deploy.sh $(GATEWAYS)

test:
	$(GO) test ./...

# A vakhter of its own, apart from the installed one: docs/sandbox.md.
APP ?= iphone
sandbox:
	$(GO) build -tags sandbox -o bin/vakhter-sandbox ./cmd/vakhter
	bin/vakhter-sandbox sandbox --app $(APP)

# The Mac app, with your own Apple team: docs/app.md.
MAC_BUILD := apple/build/mac-release
mac-app:
	xcodebuild -quiet -project apple/Vakhter.xcodeproj -scheme VakhterMac -configuration Release \
		-derivedDataPath $(MAC_BUILD) -allowProvisioningUpdates build
	codesign --verify --strict $(MAC_BUILD)/Build/Products/Release/Vakhter.app
	-pkill -x Vakhter
	rm -rf /Applications/Vakhter.app
	ditto $(MAC_BUILD)/Build/Products/Release/Vakhter.app /Applications/Vakhter.app
	open /Applications/Vakhter.app

# The iPhone and iPad app through TestFlight, with your own Apple team: docs/app.md.
#   make testflight            build and upload the next version
#   make testflight UPLOAD=0   build only
#   make testflight-cut        close the version, so that the next upload gets the next one
IOS_PROJECT := apple/Vakhter.xcodeproj
IOS_SCHEME  := Vakhter
include scripts/ios-testflight.mk

app-test:
	swift test --package-path apple/VakhterKit

vet:
	$(GO) vet ./...

clean:
	rm -rf bin apple/build
