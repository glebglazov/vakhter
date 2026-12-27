import Foundation

/// The files of a policy folder by their paths, as the gateways hash and run them.
public typealias PolicyFiles = [String: Data]

/// A gateway that kept its key and got another name.
public struct Rename: Codable, Hashable, Sendable {
    public let from, to: String

    /// The gateways of the newest roster that an older version lists with the
    /// same key and another name.
    public static func all(in chain: Chain) -> [Rename] {
        var out: [Rename] = []
        for now in chain.roster.gateways {
            for v in chain.versions.reversed() {
                guard let old = v.roster.gateways.first(where: { $0.key == now.key && $0.name != now.name }) else { continue }
                let r = Rename(from: old.name, to: now.name)
                if !out.contains(r) { out.append(r) }
            }
        }
        return out
    }
}

/// The text of a policy change that the owner signs: a diff of the files, for
/// every gateway. Go has the same in internal/sharedpolicy and internal/textdiff,
/// and the tests of both read the same examples.
///
/// It works on bytes and not on String, for Swift says that two strings are equal
/// when their letters are written in two ways, and this text must show each change.
public enum PolicyText {
    typealias Bytes = [UInt8]

    /// No old files: all of `next`.
    public static func lines(from old: PolicyFiles?, to next: PolicyFiles, renames: [Rename] = []) -> [String] {
        var from = (old ?? [:]).mapValues { Bytes($0) }
        let to = next.mapValues { Bytes($0) }
        var out: [String] = []
        for r in renames {
            let (a, b) = (Bytes(r.from.utf8), Bytes(r.to.utf8))
            // The line is the whole truth only when each old name becomes the new one.
            guard has(a, in: from), !has(b, in: from), !has(a, in: to), has(b, in: to) else { continue }
            from = from.mapValues { replace(a, in: $0, with: b).text }
            out.append("The computer “\(r.from)” is “\(r.to)” now, with the same key. Each “\(r.from)” in the files becomes “\(r.to)”.")
        }
        return out + unified(from, to)
    }

    private static func has(_ word: Bytes, in files: [String: Bytes]) -> Bool {
        files.values.contains { replace(word, in: $0, with: []).found }
    }

    /// Replaces a word where it stands alone: with no letter, digit, dash or
    /// underscore at either side.
    private static func replace(_ word: Bytes, in text: Bytes, with: Bytes) -> (text: Bytes, found: Bool) {
        func inWord(_ c: UInt8) -> Bool {
            switch c {
            case UInt8(ascii: "-"), UInt8(ascii: "_"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"): true
            default: false
            }
        }
        var out = Bytes(), found = false, i = 0
        while i < text.count {
            let end = i + word.count
            if !word.isEmpty, end <= text.count, text[i] == word[0], i == 0 || !inWord(text[i - 1]),
               end == text.count || !inWord(text[end]), text[i..<end].elementsEqual(word) {
                out += with
                (found, i) = (true, end)
            } else {
                out.append(text[i])
                i += 1
            }
        }
        return (out, found)
    }

    // MARK: The diff

    private static let context = 3
    private static let maxCells = 4_000_000

    static func unified(_ old: [String: Bytes], _ next: [String: Bytes]) -> [String] {
        var out: [String] = []
        for p in Set(old.keys).union(next.keys).sorted(by: { $0.utf8.lexicographicallyPrecedes($1.utf8) }) {
            let (o, n) = (old[p], next[p])
            if o == n { continue }
            let name = escape(Bytes(p.utf8))
            out.append("--- " + (o == nil ? "/dev/null" : "a/" + name))
            out.append("+++ " + (n == nil ? "/dev/null" : "b/" + name))
            out += hunks(split(o ?? []), split(n ?? []))
        }
        return out
    }

    private static func split(_ text: Bytes) -> [String] {
        if text.isEmpty { return [] }
        let newline = UInt8(ascii: "\n")
        let body = text.last == newline ? text.dropLast() : text[...]
        return body.split(separator: newline, omittingEmptySubsequences: false).map { escape(Bytes($0)) }
    }

    /// Writes each character that would not show as itself as \u{HEX}.
    static func escape(_ text: Bytes) -> String {
        var out = String.UnicodeScalarView()
        for c in String(decoding: text, as: UTF8.self).unicodeScalars {
            if isShown(c) { out.append(c) } else { out.append(contentsOf: "\\u{\(String(c.value, radix: 16))}".unicodeScalars) }
        }
        return String(out)
    }

    private static func isShown(_ c: Unicode.Scalar) -> Bool {
        if c == " " || c == "\t" { return true }
        // The last ones count as print and show as nothing. Go has the same in internal/textdiff.
        switch c.value {
        case 0xFFFD, 0x034F, 0x115F...0x1160, 0x17B4...0x17B5, 0x180B...0x180F, 0x2800, 0x3164, 0xFE00...0xFE0F, 0xFFA0,
             0xE0100...0xE01EF: return false
        default: break
        }
        return switch c.properties.generalCategory {
        case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator, .spaceSeparator: false
        default: true
        }
    }

    private struct Op { let kind: Character; let text: String }

    /// The lines that stay, go and come, from a longest common subsequence.
    private static func script(_ a: [String], _ b: [String]) -> [Op] {
        if a.count * b.count > maxCells { return a.map { Op(kind: "-", text: $0) } + b.map { Op(kind: "+", text: $0) } }
        var ids: [Bytes: Int32] = [:]
        func id(_ line: String) -> Int32 {
            let key = Bytes(line.utf8)
            if let known = ids[key] { return known }
            let new = Int32(ids.count)
            ids[key] = new
            return new
        }
        let x = a.map(id), y = b.map(id), width = b.count + 1
        var lcs = [Int32](repeating: 0, count: (a.count + 1) * width)
        for i in stride(from: a.count - 1, through: 0, by: -1) {
            for j in stride(from: b.count - 1, through: 0, by: -1) {
                lcs[i * width + j] = x[i] == y[j]
                    ? lcs[(i + 1) * width + j + 1] + 1 : max(lcs[(i + 1) * width + j], lcs[i * width + j + 1])
            }
        }
        var out: [Op] = [], i = 0, j = 0
        while i < a.count || j < b.count {
            if i < a.count, j < b.count, x[i] == y[j] {
                out.append(Op(kind: " ", text: a[i]))
                (i, j) = (i + 1, j + 1)
            } else if i < a.count, j == b.count || lcs[(i + 1) * width + j] >= lcs[i * width + j + 1] {
                out.append(Op(kind: "-", text: a[i]))
                i += 1
            } else {
                out.append(Op(kind: "+", text: b[j]))
                j += 1
            }
        }
        return out
    }

    private static func hunks(_ a: [String], _ b: [String]) -> [String] {
        let ops = script(a, b)
        var out: [String] = [], start = 0
        while let first = ops[start...].firstIndex(where: { $0.kind != " " }) {
            var last = first
            for k in first..<ops.count {
                if ops[k].kind != " " { last = k } else if k - last > 2 * context { break }
            }
            let from = max(first - context, start), end = min(last + context + 1, ops.count)
            func head(_ other: Character) -> String {
                span(ops[..<from].count { $0.kind != other }, ops[from..<end].count { $0.kind != other })
            }
            out.append("@@ -\(head("+")) +\(head("-")) @@")
            out += ops[from..<end].map { String($0.kind) + $0.text }
            start = end
        }
        return out
    }

    /// A range as git writes it: with no lines, it names the line before.
    private static func span(_ start: Int, _ n: Int) -> String { n == 0 ? "\(start),0" : "\(start + 1),\(n)" }
}
