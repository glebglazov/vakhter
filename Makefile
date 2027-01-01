# Builds vakhter and puts it on PATH. `vakhter setup` then copies the binary
# into /usr/local/libexec/vakhter, and makes /usr/local/bin/vakhter a link to
# that copy.
#
# make help prints each line that starts with ##, here and in the included files.
#
# To upgrade every computer, run `vakhter upgrade`: docs/using.md.
#
# Build as yourself first if root has no go on its PATH:
#   make build && sudo make install

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=
GO      ?= go

BIN     := bin/vakhter
# Every file, not only Go: the program embeds the web files and the skill.
SOURCES := $(shell find cmd internal skills -type f -not -name '*_test.go') go.mod go.sum

.DEFAULT_GOAL := help
.PHONY: help build install uninstall test app-test sandbox install-mac vet clean

## make help             this list
help:
	@sed -n 's/^## \{0,1\}//p' $(MAKEFILE_LIST)

## make build            build ./bin/vakhter
build: $(BIN)

$(BIN): $(SOURCES)
	$(GO) build -trimpath -o $@ ./cmd/vakhter

## make install          put bin/vakhter in /usr/local/bin, with sudo (PREFIX=~/.local for another folder)
install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/vakhter

## make uninstall        take vakhter out of that folder
uninstall:
	rm -f $(DESTDIR)$(BINDIR)/vakhter

## make test             the Go tests
test:
	$(GO) test ./...

## make sandbox          a vakhter to try things in (APP=none or mac, LEADS=1; docs/sandbox.md)
# A vakhter of its own, apart from the installed one: docs/sandbox.md.
APP ?= iphone
sandbox:
	$(GO) build -tags sandbox -o bin/vakhter-sandbox ./cmd/vakhter
	bin/vakhter-sandbox sandbox --app $(APP) $(if $(LEADS),--leads)

## make install-mac      build the Mac app with your own Apple team, and put it in /Applications (docs/app.md)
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
IOS_PROJECT := apple/Vakhter.xcodeproj
IOS_SCHEME  := Vakhter
include scripts/ios-install.mk
include scripts/ios-testflight.mk

## make app-test         the Swift tests of the apps
app-test:
	swift test --package-path apple/VakhterKit

## make vet              go vet
vet:
	$(GO) vet ./...

## make clean            remove what the builds made
clean:
	rm -rf bin apple/build

# This prints between the two parts of the list: the lines above, and the iOS commands of the included files.
##
## On a device, the app of make install-ios takes the place of a TestFlight app. Its notices then need an Apple key
## for Sandbox, not Production (docs/app.md).
##
