import Foundation
import Testing
import VakhterKit

@Test func aTestFlightBuildKnowsItsEnd() {
    #expect(testFlightEnd("2027-03-27") == Date(timeIntervalSince1970: 1_806_105_600))
}

@Test(arguments: [nil, "", "$(TESTFLIGHT_ENDS)", "soon", "2027-13-45", "2027-03-27 and more"])
func aBuildFromXcodeHasNoTestFlightEnd(text: String?) {
    #expect(testFlightEnd(text) == nil)
}
