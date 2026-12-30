# Builds vakhter and puts it on PATH. `vakhter setup` then copies the binary
# into /usr/local/libexec/vakhter, and makes /usr/local/bin/vakhter a link to
# that copy.
#
#   make                      build ./bin/vakhter
#   sudo make install         install to /usr/local/bin
#   make install PREFIX=~/.local
#
# To upgrade every computer, run `vakhter upgrade`: docs/using.md.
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

.PHONY: all build install uninstall test app-test sandbox install-mac vet clean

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

# A vakhter of its own, apart from the installed one: docs/sandbox.md.
APP ?= iphone
sandbox:
	$(GO) build -tags sandbox -o bin/vakhter-sandbox ./cmd/vakhter
	bin/vakhter-sandbox sandbox --app $(APP)

# The Mac app, with your own Apple team: docs/app.md.
MAC_BUILD := apple/build/mac-release
install-mac:
	xcodebuild -quiet -project apple/Vakhter.xcodeproj -scheme VakhterMac -configuration Release \
		-derivedDataPath $(MAC_BUILD) -allowProvisioningUpdates build
	codesign --verify --strict $(MAC_BUILD)/Build/Products/Release/Vakhter.app
	-pkill -x Vakhter
	rm -rf /Applications/Vakhter.app
	ditto $(MAC_BUILD)/Build/Products/Release/Vakhter.app /Applications/Vakhter.app
	open /Applications/Vakhter.app

# The iPhone and iPad app, with your own Apple team: docs/app.md.
#   make install-ios           build, and install on a paired device. It replaces a TestFlight app
#   make testflight            build and upload the next version
#   make testflight UPLOAD=0   build only
#   make testflight-cut        close the version, so that the next upload gets the next one
IOS_PROJECT := apple/Vakhter.xcodeproj
IOS_SCHEME  := Vakhter
include scripts/ios-install.mk
include scripts/ios-testflight.mk

app-test:
	swift test --package-path apple/VakhterKit

vet:
	$(GO) vet ./...

clean:
	rm -rf bin apple/build
