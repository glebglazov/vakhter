# The install-ios target of scripts/ios-install, for any Makefile to include after it sets IOS_PROJECT or
# IOS_WORKSPACE, IOS_SCHEME and IOS_PREPARE. DEVICE, CONFIG, LAUNCH and TEAM come from the make command line. The name
# has the platform, so that it leaves `install` to the repo, for a command-line tool or another app.
#
# `make help` of the repo prints the lines that start with ##.
## make install-ios      a Release build on your iPhone or iPad: it lists the paired devices and asks
##                       (DEVICE=<id, name or all>, CONFIG=Debug, LAUNCH=0, TEAM=<team id>; scripts/ios-install)
.PHONY: install-ios
install-ios:
	@IOS_PROJECT='$(IOS_PROJECT)' IOS_WORKSPACE='$(IOS_WORKSPACE)' IOS_SCHEME='$(IOS_SCHEME)' IOS_PREPARE='$(IOS_PREPARE)' \
	 DEVICE='$(DEVICE)' CONFIG='$(CONFIG)' LAUNCH='$(LAUNCH)' TEAM='$(TEAM)' scripts/ios-install
