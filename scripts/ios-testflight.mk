# The testflight target of scripts/ios-testflight, for any Makefile to include after it sets IOS_PROJECT or
# IOS_WORKSPACE, IOS_SCHEME and IOS_PREPARE. VERSION, UPLOAD and TEAM come from the make command line.
.PHONY: testflight
testflight:
	@IOS_PROJECT='$(IOS_PROJECT)' IOS_WORKSPACE='$(IOS_WORKSPACE)' IOS_SCHEME='$(IOS_SCHEME)' IOS_PREPARE='$(IOS_PREPARE)' \
	 VERSION='$(VERSION)' UPLOAD='$(UPLOAD)' TEAM='$(TEAM)' scripts/ios-testflight
