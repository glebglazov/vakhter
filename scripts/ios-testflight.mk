# The testflight targets of scripts/ios-testflight, for any Makefile to include after it sets IOS_PROJECT or
# IOS_WORKSPACE, IOS_SCHEME and IOS_PREPARE. UPLOAD, NEXT and TEAM come from the make command line. VERSION is passed
# on only so that the script can refuse it. IOS_TESTFLIGHT_UPLOAD and IOS_TESTFLIGHT_RUN belong to one computer, so they
# come from its environment. The top of scripts/ios-testflight explains them.
#
# `make help` of the repo prints the lines that start with ##.
## make testflight       the next version of the iOS app to App Store Connect and TestFlight (UPLOAD=0 builds only;
##                       scripts/ios-testflight)
## make testflight-cut   closes that version, so that the next upload gets the next one (NEXT=<x.y.z> chooses it)
.PHONY: testflight testflight-cut
testflight:
	@IOS_PROJECT='$(IOS_PROJECT)' IOS_WORKSPACE='$(IOS_WORKSPACE)' IOS_SCHEME='$(IOS_SCHEME)' IOS_PREPARE='$(IOS_PREPARE)' \
	 VERSION='$(VERSION)' UPLOAD='$(UPLOAD)' TEAM='$(TEAM)' \
	 IOS_TESTFLIGHT_UPLOAD='$(IOS_TESTFLIGHT_UPLOAD)' $(IOS_TESTFLIGHT_RUN) scripts/ios-testflight
testflight-cut:
	@NEXT='$(NEXT)' scripts/ios-testflight cut
