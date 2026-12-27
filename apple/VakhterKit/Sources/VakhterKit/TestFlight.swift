import Foundation

/// The day when Apple stops a TestFlight build. scripts/ios-testflight writes it
/// into Info.plist as 2027-03-27, and a build from Xcode has an empty text there.
/// It is the start of that day in UTC, so the app never says a day too late.
public func testFlightEnd(_ text: String?) -> Date? {
    guard let text, text.wholeMatch(of: /\d{4}-\d{2}-\d{2}/) != nil else { return nil }
    return try? Date(text, strategy: .iso8601.year().month().day())
}
