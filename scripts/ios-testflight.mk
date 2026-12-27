# The testflight targets of scripts/ios-testflight, for any Makefile to include after it sets IOS_PROJECT or
# IOS_WORKSPACE, IOS_SCHEME and IOS_PREPARE. UPLOAD, NEXT and TEAM come from the make command line. VERSION is passed
# on only so that the script can refuse it.
.PHONY: testflight testflight-cut
testflight:
	@IOS_PROJECT='$(IOS_PROJECT)' IOS_WORKSPACE='$(IOS_WORKSPACE)' IOS_SCHEME='$(IOS_SCHEME)' IOS_PREPARE='$(IOS_PREPARE)' \
	 VERSION='$(VERSION)' UPLOAD='$(UPLOAD)' TEAM='$(TEAM)' scripts/ios-testflight
testflight-cut:
	@NEXT='$(NEXT)' scripts/ios-testflight cut
