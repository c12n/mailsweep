@preconcurrency import Foundation
import Network

/// Minimal IMAP4rev1 client over TLS: LOGIN, LIST, SELECT, UID SEARCH,
/// UID FETCH headers, and trash via UID MOVE.
///
/// Trash safety (the critical fix in 1.0.1): a bare EXPUNGE permanently
/// deletes EVERY \Deleted-flagged message in the folder, including ones
/// other clients flagged. This client never sends it.
/// - If the server advertises MOVE, UID MOVE is used and any failure is
///   reported. There is no fallback.
/// - Otherwise the message is copied to Trash and flagged \Deleted, and
///   only then, if the server advertises UIDPLUS, removed with
///   UID EXPUNGE <uid> scoped to exactly those UIDs. Without UIDPLUS it
///   stops after COPY + flag: the copy is safely in Trash and the
///   original is flagged deleted for the next client that expunges.
///
/// Concurrency: actor methods are reentrant at suspension points, so all
/// wire operations additionally run through an explicit serial queue.
/// SELECT + SEARCH/FETCH and SELECT + MOVE are single atomic steps, so
/// overlapping calls can never act on the wrong folder.
actor IMAPConnection {
    private let host: String
    private let port: UInt16
    private var connection: NWConnection?
    private var buffer = Data()
    private var tagCounter = 0
    private(set) var capabilities: Set<String> = []

    // Serial queue state (see type comment).
    private var queueBusy = false
    private var queueWaiters: [CheckedContinuation<Void, Never>] = []

    private static let connectTimeout: TimeInterval = 20
    private static let readTimeout: TimeInterval = 30

    init(host: String, port: UInt16 = 993) {
        self.host = host
        self.port = port
    }

    // MARK: - Serialization

    private func acquireQueue() async {
        if !queueBusy {
            queueBusy = true
            return
        }
        await withCheckedContinuation { continuation in
            queueWaiters.append(continuation)
        }
        // Ownership transferred from releaseQueue; queueBusy stays true.
    }

    private func releaseQueue() {
        if queueWaiters.isEmpty {
            queueBusy = false
        } else {
            queueWaiters.removeFirst().resume()
        }
    }

    private func serialized<T>(_ operation: () async throws -> T) async throws -> T {
        await acquireQueue()
        // A cancelled queued operation must not execute once its turn
        // comes: the caller has already given up on it.
        if Task.isCancelled {
            releaseQueue()
            throw CancellationError()
        }
        do {
            let result = try await operation()
            releaseQueue()
            return result
        } catch {
            // Cancellation mid-command poisons the wire: unread
            // response lines stay buffered and the next command
            // would read them as its own, yielding wrong UIDs.
            // Tear the socket down before releasing the queue so
            // the next operation reconnects clean. (Queued-but-
            // never-started cancellation above does not touch the
            // connection: its buffer is still clean.)
            if error is CancellationError {
                disconnectLocked()
            }
            releaseQueue()
            throw error
        }
    }

    // MARK: - Connection

    func connectAndLogin(user: String, password: String) async throws {
        try await serialized {
            do {
                try await self.connectLocked()
                try await self.loginLocked(user: user, password: password)
            } catch {
                // Failed greeting or login: never leave a half-open
                // socket cached for the next attempt.
                self.disconnectLocked()
                throw error
            }
        }
    }

    /// Serialized teardown: waits its turn on the wire queue so it can
    /// never cancel a connection mid-command from another task.
    /// Callers already inside a serialized block use disconnectLocked.
    func disconnect() async {
        await acquireQueue()
        disconnectLocked()
        releaseQueue()
    }

    private func disconnectLocked() {
        connection?.cancel()
        connection = nil
        buffer = Data()
        capabilities = []
    }

    private func connectLocked() async throws {
        try Task.checkCancellation()
        let tls = NWProtocolTLS.Options()
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw MailSweepError.message("Bad IMAP port.")
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        connection = conn

        // NWConnection can sit in .waiting forever when offline, so the
        // connect attempt is bounded by a timeout. Cancellation
        // surfaces as CancellationError, never a bogus network error
        // that lets the caller proceed to the next account.
        do {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            let gate = ResumeGate()
            let timeout = DispatchWorkItem {
                conn.cancel()
                gate.resume(continuation, throwing: MailSweepError.network(
                    "Could not connect to \(self.host). Check your internet connection and try again."))
            }
            DispatchQueue.global().asyncAfter(
                deadline: .now() + Self.connectTimeout, execute: timeout)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    timeout.cancel()
                    gate.resume(continuation)
                case .failed(let error):
                    timeout.cancel()
                    gate.resume(continuation, throwing: MailSweepError.network(
                        "Could not connect to \(self.host): \(error.localizedDescription)"))
                case .cancelled:
                    timeout.cancel()
                    gate.resume(continuation, throwing:
                        MailSweepError.network("Connection cancelled."))
                default:
                    break
                }
            }
            conn.start(queue: DispatchQueue(label: "com.c12n.mailsweep.imap"))
            }
        } onCancel: {
            conn.cancel()
        }
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw error
        }

        // Server greeting; may carry capabilities. Logical line
        // reader so a literal in the greeting cannot desync.
        let greeting = try await readLogicalLine()
        absorbCapabilities(from: greeting)
    }

    private func loginLocked(user: String, password: String) async throws {
        guard Self.isQuotableASCII(user), Self.isQuotableASCII(password) else {
            throw MailSweepError.message(
                "The email address or app password contains non-ASCII characters, which this IMAP sign-in cannot send. Generate a fresh app password (letters and digits only) and try again.")
        }
        do {
            let lines = try await commandLocked(
                "LOGIN \(Self.quoted(user)) \(Self.quoted(password))")
            for line in lines { absorbCapabilities(from: line) }
        } catch let error as MailSweepError {
            // Transport failures are not credential failures: surface
            // them as network errors so the session gets evicted and
            // the user is not told to check a correct password.
            if case .network = error { throw error }
            // Temporary refusals (too many connections, server busy)
            // are not bad passwords: saying so sends the user to
            // regenerate a correct app password.
            let text = (error.errorDescription ?? "").lowercased()
            let temporary = ["temporary", "too many", "try again",
                             "unavailable", "throttl", "rate limit",
                             "server busy", "[limit]", "[unavailable]"]
            if temporary.contains(where: { text.contains($0) }) {
                throw MailSweepError.network(
                    "The mail server temporarily refused sign-in (too many connections or server busy). Wait a few minutes and run Clean again. Your app password was not rejected as wrong.")
            }
            throw MailSweepError.authFailed(
                "Sign-in failed. Check the email address and app password. " +
                "App passwords are generated in your account security settings, " +
                "they are not your normal account password.")
        }
        if let lines = try? await commandLocked("CAPABILITY") {
            for line in lines { absorbCapabilities(from: line) }
        }
    }

    /// Capabilities are read only from a [CAPABILITY ...] response
    /// code or an untagged "* CAPABILITY ..." line. Scanning the whole
    /// line would let greeting text or a subject inject fake
    /// capabilities such as MOVE.
    private func absorbCapabilities(from line: String) {
        let upper = line.uppercased()
        let tokenText: String
        if let open = upper.range(of: "[CAPABILITY"),
           let close = upper.range(of: "]", range: open.upperBound..<upper.endIndex) {
            tokenText = String(upper[open.upperBound..<close.lowerBound])
        } else if upper.hasPrefix("* CAPABILITY") {
            tokenText = String(upper.dropFirst("* CAPABILITY".count))
        } else {
            return
        }
        for token in tokenText.split(separator: " ") {
            capabilities.insert(String(token))
        }
    }

    // MARK: - Atomic operations

    struct FolderInfo {
        var name: String
        var flags: [String]
    }

    func listFolders() async throws -> [FolderInfo] {
        try await serialized { try await self.listFoldersLocked() }
    }

    private func listFoldersLocked() async throws -> [FolderInfo] {
        let lines = try await commandLocked("LIST \"\" \"*\"")
        var folders: [FolderInfo] = []
        for line in lines where line.uppercased().hasPrefix("* LIST") {
            if let folder = Self.parseListLine(line) {
                folders.append(folder)
            }
        }
        return folders
    }

    struct FetchedHeader {
        var uid: Int
        var from: String
        var subject: String
        var date: Date?
    }

    struct ScanResult {
        var uidValidity: Int?
        var headers: [FetchedHeader]
    }

    /// SELECT + UID SEARCH + UID FETCH headers as one atomic step.
    func scanFolder(_ folder: String, sinceDays: Int) async throws -> ScanResult {
        try await serialized {
            let validity = try await self.selectLocked(folder: folder)
            let uids = try await self.searchUIDsLocked(sinceDays: sinceDays)
            let capped = Array(uids.suffix(500))
            let headers = try await self.fetchHeadersLocked(uids: capped)
            return ScanResult(uidValidity: validity, headers: headers)
        }
    }

    /// SELECT + verify UIDVALIDITY + move to trash, atomically. Aborts
    /// without touching anything if UIDVALIDITY changed since the scan
    /// (UIDs would point at different messages) or was never reported.
    func trash(folder: String, expectedUIDValidity: Int?,
               uids: [Int], trashFolder: String) async throws {
        guard !uids.isEmpty else { return }
        try await serialized {
            let validity = try await self.selectLocked(folder: folder)
            guard let expected = expectedUIDValidity, let current = validity else {
                throw MailSweepError.message(
                    "Could not verify the folder safely, so nothing was moved. Run Clean again.")
            }
            guard current == expected else {
                throw MailSweepError.message(
                    "The folder changed since the scan, so nothing was moved. Run Clean again.")
            }
            try await self.moveToTrashLocked(uids: uids, trashFolder: trashFolder)
        }
    }

    private func selectLocked(folder: String) async throws -> Int? {
        guard Self.isQuotableASCII(folder) else {
            throw MailSweepError.message(
                "Folder \"\(folder)\" has non-ASCII characters, which this IMAP client cannot select safely, so nothing was moved.")
        }
        let lines = try await commandLocked("SELECT \(Self.quoted(folder))")
        for line in lines {
            if let validity = Self.parseUIDValidity(line) {
                return validity
            }
        }
        return nil
    }

    static func parseUIDValidity(_ line: String) -> Int? {
        let upper = line.uppercased()
        guard let range = upper.range(of: "UIDVALIDITY") else { return nil }
        let rest = upper[range.upperBound...].drop { $0 == " " }
        let digits = rest.prefix { $0.isNumber }
        return Int(digits)
    }

    private func searchUIDsLocked(sinceDays: Int) async throws -> [Int] {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        // IMAP dates are Gregorian. A device set to Buddhist, Hijri
        // or Japanese calendar would otherwise send a wrong year in
        // SINCE and silently scan the wrong window.
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.dateFormat = "dd-MMM-yyyy"
        let since = formatter.string(
            from: Date().addingTimeInterval(-Double(sinceDays) * 86400))
        let lines = try await commandLocked("UID SEARCH UNDELETED SINCE \(since)")
        var uids: [Int] = []
        for line in lines where line.uppercased().hasPrefix("* SEARCH") {
            let parts = line.split(separator: " ").dropFirst(2)
            uids.append(contentsOf: parts.compactMap { Int($0) })
        }
        return uids
    }

    private func fetchHeadersLocked(uids: [Int]) async throws -> [FetchedHeader] {
        guard !uids.isEmpty else { return [] }
        var results: [FetchedHeader] = []
        let chunkSize = 50
        var index = 0
        while index < uids.count {
            try Task.checkCancellation()
            let chunk = Array(uids[index..<min(index + chunkSize, uids.count)])
            let set = chunk.map(String.init).joined(separator: ",")
            let lines = try await commandLocked(
                "UID FETCH \(set) (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            for line in lines where line.uppercased().contains("FETCH") {
                if let parsed = Self.parseFetchLine(line) {
                    results.append(parsed)
                }
            }
            index += chunkSize
        }
        return results
    }

    /// See the type comment: never a bare EXPUNGE, no fallback after a
    /// failed MOVE, UID EXPUNGE only with UIDPLUS.
    private func moveToTrashLocked(uids: [Int], trashFolder: String) async throws {
        guard Self.isQuotableASCII(trashFolder) else {
            throw MailSweepError.message(
                "The Trash folder name has non-ASCII characters, which this IMAP client cannot use safely, so nothing was moved.")
        }
        let set = uids.map(String.init).joined(separator: ",")
        if capabilities.contains("MOVE") {
            // Failure is reported to the caller. Falling back to
            // COPY + EXPUNGE here is exactly what caused data loss.
            _ = try await commandLocked(
                "UID MOVE \(set) \(Self.quoted(trashFolder))")
            return
        }
        _ = try await commandLocked(
            "UID COPY \(set) \(Self.quoted(trashFolder))")
        _ = try await commandLocked(
            "UID STORE \(set) +FLAGS.SILENT (\\Deleted)")
        if capabilities.contains("UIDPLUS") {
            _ = try await commandLocked("UID EXPUNGE \(set)")
        }
        // Without UIDPLUS, stop here. The copy is in Trash; the original
        // stays flagged \Deleted until a client expunges the folder.
    }

    // MARK: - Wire level (call only inside serialized blocks)

    /// Sends a tagged command and returns untagged response lines
    /// (literals inlined between sentinel markers). Throws on NO/BAD.
    @discardableResult
    private func commandLocked(_ text: String) async throws -> [String] {
        guard connection != nil else {
            throw MailSweepError.network("Not connected.")
        }
        tagCounter += 1
        let tag = "A\(tagCounter)"
        try await send("\(tag) \(text)\r\n")

        var lines: [String] = []
        while true {
            try Task.checkCancellation()
            let line = try await readLogicalLine()
            if line.hasPrefix("\(tag) ") {
                let rest = String(line.dropFirst(tag.count + 1))
                if rest.hasPrefix("OK") {
                    absorbCapabilities(from: line)
                    return lines
                }
                throw MailSweepError.message("IMAP error: \(rest)")
            }
            lines.append(line)
        }
    }

    private func send(_ text: String) async throws {
        guard let conn = connection else {
            throw MailSweepError.network("Not connected.")
        }
        let data = Data(text.utf8)
        do {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            let gate = ResumeGate()
            let timeout = DispatchWorkItem {
                conn.cancel()
                Task { await self.disconnect() }
                gate.resume(continuation, throwing: MailSweepError.network(
                    "The mail server stopped responding. The result is uncertain; check your Trash folder before running Clean again."))
            }
            DispatchQueue.global().asyncAfter(
                deadline: .now() + Self.readTimeout, execute: timeout)
            conn.send(content: data, completion: .contentProcessed { error in
                timeout.cancel()
                if let error = error {
                    gate.resume(continuation, throwing:
                        MailSweepError.network(error.localizedDescription))
                } else {
                    gate.resume(continuation)
                }
            })
            }
        } onCancel: {
            conn.cancel()
        }
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw error
        }
    }

    private func receiveMore() async throws {
        guard let conn = connection else {
            throw MailSweepError.network("Not connected.")
        }
        // Cancellation tears the socket down so an in-flight receive
        // cannot hang past the caller's cancellation.
        let chunk: Data
        do {
        chunk = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
            let gate = ResumeGate()
            let timeout = DispatchWorkItem {
                conn.cancel()
                Task { await self.disconnect() }
                gate.resume(continuation, throwing: MailSweepError.network(
                    "The mail server stopped responding. The result is uncertain; check your Trash folder before running Clean again."))
            }
            DispatchQueue.global().asyncAfter(
                deadline: .now() + Self.readTimeout, execute: timeout)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) {
                data, _, isComplete, error in
                timeout.cancel()
                if let error = error {
                    gate.resume(continuation, throwing:
                        MailSweepError.network(error.localizedDescription))
                } else if let data = data, !data.isEmpty {
                    gate.resume(continuation, returning: data)
                } else if isComplete {
                    gate.resume(continuation, throwing:
                        MailSweepError.network("Server closed the connection."))
                } else {
                    gate.resume(continuation, returning: Data())
                }
            }
            }
        } onCancel: {
            conn.cancel()
        }
        } catch {
            if Task.isCancelled { throw CancellationError() }
            throw error
        }
        buffer.append(chunk)
    }

    private func readLine() async throws -> String {
        while true {
            if let newline = buffer.firstIndex(of: UInt8(ascii: "\n")) {
                let lineData = buffer[..<newline]
                buffer.removeSubrange(...newline)
                var text = String(data: Data(lineData), encoding: .utf8)
                    ?? String(data: Data(lineData), encoding: .isoLatin1) ?? ""
                if text.hasSuffix("\r") { text.removeLast() }
                return text
            }
            try await receiveMore()
        }
    }

    private func readBytes(_ count: Int) async throws -> Data {
        while buffer.count < count {
            try await receiveMore()
        }
        let data = Data(buffer.prefix(count))
        buffer.removeFirst(count)
        return data
    }

    /// Sentinel wrapping literal content so parsers can tell header text
    /// apart from protocol text. A subject containing "UID 1234" must
    /// never be mistaken for the message UID.
    static let literalMark = "\u{1}"

    /// Reads one logical response line, inlining any {n} literals
    /// between sentinel markers.
    private func readLogicalLine() async throws -> String {
        var line = try await readLine()
        while true {
            guard let literalCount = Self.trailingLiteralCount(line) else {
                // A {...} suffix that is not a sane literal length is a
                // protocol error, never something to feed Data.prefix.
                if Self.hasMalformedLiteralMarker(line) {
                    disconnectLocked()
                    throw MailSweepError.network(
                        "The mail server sent a malformed response. The result is uncertain; check your Trash folder before running Clean again.")
                }
                break
            }
            let literal = try await readBytes(literalCount)
            let rawLiteral = String(data: literal, encoding: .utf8)
                ?? String(data: literal, encoding: .isoLatin1) ?? ""
            // A crafted header containing the sentinel character must
            // not be able to spoof protocol text (for example a fake
            // UID) when the server emits BODY before UID.
            let literalText = Self.sanitizeLiteral(rawLiteral)
            line += "\n" + Self.literalMark + literalText + Self.literalMark
            let continuation = try await readLine()
            line += continuation
        }
        return line
    }

    /// Sane upper bound for a header/folder literal. Anything larger is
    /// a malformed or hostile response.
    private static let maxLiteralBytes = 5_000_000

    private static func trailingLiteralCount(_ line: String) -> Int? {
        guard line.hasSuffix("}"), let open = line.lastIndex(of: "{") else { return nil }
        let digits = line[line.index(after: open)..<line.index(before: line.endIndex)]
        // {n} or {n+} (literal-plus). Digits only, bounded: a negative
        // or huge count must never reach Data.prefix/removeFirst.
        let cleaned = digits.hasSuffix("+") ? digits.dropLast() : digits[...]
        guard !cleaned.isEmpty, cleaned.allSatisfy({ $0.isNumber }),
              let count = Int(cleaned), count <= maxLiteralBytes
        else { return nil }
        return count
    }

    static func hasMalformedLiteralMarker(_ line: String) -> Bool {
        guard line.hasSuffix("}"), let open = line.lastIndex(of: "{") else { return false }
        let inside = line[line.index(after: open)..<line.index(before: line.endIndex)]
        // Empty braces are ordinary text (a subject ending in {}),
        // never a disconnect, and so is brace text that does not look
        // like a literal length ({hello}). But anything that starts
        // like a literal length (digit, + or -) and was rejected by
        // trailingLiteralCount is a literal we cannot honor: 13+
        // digits, over the size cap, negative, or digit-led junk like
        // {123abc}. Treating it as text would leave literal bytes in
        // the stream and desync every following command.
        guard let first = inside.first else { return false }
        return first.isNumber || first == "+" || first == "-"
    }

    /// Removes sentinel characters from literal (header) text so it can
    /// never be mistaken for protocol text by the parsers.
    static func sanitizeLiteral(_ text: String) -> String {
        text.replacingOccurrences(of: literalMark, with: " ")
    }

    /// True when a value can go in a 7-bit IMAP quoted string.
    /// Non-ASCII folder names/credentials need UTF8=ACCEPT or
    /// modified UTF-7; sending raw UTF-8 earns a BAD and a
    /// misleading error, so callers fail with a clear message.
    static func isQuotableASCII(_ value: String) -> Bool {
        value.allSatisfy { $0.isASCII }
    }

    static func quoted(_ value: String) -> String {
        // Strip CR/LF first: a folder name or credential containing them
        // must never inject extra IMAP commands.
        let cleaned = value
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
        let escaped = cleaned
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    /// Parses one LIST response. Handles quoted and unquoted folder
    /// names and NIL delimiters:
    ///   * LIST (\HasNoChildren \Junk) "/" "Junk"
    ///   * LIST (\HasNoChildren) "/" INBOX
    ///   * LIST () NIL Deleted Messages
    static func parseListLine(_ line: String) -> FolderInfo? {
        var flags: [String] = []
        var rest = line
        // Folder name sent as a literal: it arrives wrapped in sentinel
        // markers. The literal content is the name; parsing the raw
        // line would corrupt it.
        if line.contains(literalMark) {
            let segments = line.components(separatedBy: literalMark)
            if let open = line.firstIndex(of: "("),
               let close = line.firstIndex(of: ")"), open < close {
                flags = line[line.index(after: open)..<close]
                    .split(separator: " ").map { String($0) }
            }
            let literalName = segments.count > 1
                ? segments[1].trimmingCharacters(in: .whitespacesAndNewlines)
                : ""
            guard !literalName.isEmpty else { return nil }
            return FolderInfo(name: literalName, flags: flags)
        }
        if let open = line.firstIndex(of: "("),
           let close = line.firstIndex(of: ")"), open < close {
            flags = line[line.index(after: open)..<close]
                .split(separator: " ").map { String($0) }
            rest = String(line[line.index(after: close)...])
                .trimmingCharacters(in: .whitespaces)
        } else {
            // No flag list: drop "* LIST".
            rest = String(line.dropFirst("* LIST".count))
                .trimmingCharacters(in: .whitespaces)
        }
        // Skip the hierarchy delimiter: a quoted string or NIL.
        if rest.hasPrefix("\"") {
            guard let end = closingQuoteIndex(in: rest) else { return nil }
            rest = String(rest[rest.index(after: end)...])
                .trimmingCharacters(in: .whitespaces)
        } else if rest.uppercased().hasPrefix("NIL") {
            rest = String(rest.dropFirst(3)).trimmingCharacters(in: .whitespaces)
        }
        guard !rest.isEmpty else { return nil }
        let name: String
        if rest.hasPrefix("\"") {
            guard let end = closingQuoteIndex(in: rest) else { return nil }
            name = unescapeQuoted(String(rest[rest.index(after: rest.startIndex)..<end]))
        } else {
            name = rest
        }
        guard !name.isEmpty else { return nil }
        return FolderInfo(name: name, flags: flags)
    }

    private static func closingQuoteIndex(in text: String) -> String.Index? {
        var index = text.index(after: text.startIndex)
        while index < text.endIndex {
            if text[index] == "\\" {
                index = text.index(after: index)
                if index < text.endIndex { index = text.index(after: index) }
                continue
            }
            if text[index] == "\"" { return index }
            index = text.index(after: index)
        }
        return nil
    }

    private static func unescapeQuoted(_ text: String) -> String {
        var result = ""
        var escaped = false
        for char in text {
            if escaped {
                result.append(char)
                escaped = false
            } else if char == "\\" {
                escaped = true
            } else {
                result.append(char)
            }
        }
        return result
    }

    static func parseFetchLine(_ line: String) -> FetchedHeader? {
        // * 12 FETCH (UID 345 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {210}
        // <literal>From: ... Subject: ... Date: ...</literal>)
        // The UID is parsed only from protocol text outside the literal,
        // so header content can never redirect a trash to another message.
        let segments = line.components(separatedBy: literalMark)
        let protocolText = stride(from: 0, to: segments.count, by: 2)
            .map { segments[$0] }.joined(separator: " ")
        let literalText = stride(from: 1, to: segments.count, by: 2)
            .map { segments[$0] }.joined(separator: "\n")

        // Case-insensitive: servers may emit "uid 123". The word
        // boundary keeps UIDVALIDITY from matching.
        guard let uidRegex = try? NSRegularExpression(
                pattern: #"\bUID\s+(\d+)"#, options: [.caseInsensitive]),
              let match = uidRegex.firstMatch(
                in: protocolText,
                range: NSRange(location: 0, length: (protocolText as NSString).length)),
              let uid = Int((protocolText as NSString)
                .substring(with: match.range(at: 1)))
        else { return nil }

        var fields: [String: String] = [:]
        var currentKey: String?
        // Normalize CRLF first: "\r\n" is one grapheme cluster in Swift,
        // so splitting on "\n" alone never splits real IMAP headers.
        let normalized = literalText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        for rawLine in normalized.split(separator: "\n", omittingEmptySubsequences: false) {
            let text = String(rawLine).trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
            if text.hasPrefix(" ") || text.hasPrefix("\t") {
                if let key = currentKey {
                    fields[key, default: ""] += " " +
                        text.trimmingCharacters(in: .whitespaces)
                }
                continue
            }
            if let colon = text.firstIndex(of: ":") {
                let key = String(text[..<colon]).lowercased()
                if ["from", "subject", "date"].contains(key) {
                    currentKey = key
                    fields[key] = String(text[text.index(after: colon)...])
                        .trimmingCharacters(in: .whitespaces)
                    continue
                }
            }
            currentKey = nil
        }

        return FetchedHeader(
            uid: uid,
            from: fields["from"] ?? "",
            subject: HeaderParsing.decodeMIME(fields["subject"] ?? "(no subject)"),
            date: parseDate(fields["date"] ?? ""))
    }

    private static func parseDate(_ raw: String) -> Date? {
        let cleaned = raw.replacingOccurrences(
            of: #"\s*\([^)]*\)\s*$"#, with: "", options: .regularExpression)
        let formats = [
            "EEE, dd MMM yyyy HH:mm:ss Z",
            "EEE, d MMM yyyy HH:mm:ss Z",
            "dd MMM yyyy HH:mm:ss Z",
            "EEE, dd MMM yyyy HH:mm Z"
        ]
        for format in formats {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.calendar = Calendar(identifier: .gregorian)
            formatter.dateFormat = format
            if let date = formatter.date(from: cleaned) { return date }
        }
        return nil
    }
}

/// Guards a checked continuation against double-resume when a timeout
/// races the real completion.
final class ResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    private func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if resumed { return false }
        resumed = true
        return true
    }

    func resume(_ continuation: CheckedContinuation<Void, Error>) {
        if claim() { continuation.resume() }
    }

    func resume<T>(_ continuation: CheckedContinuation<T, Error>, returning value: T) {
        if claim() { continuation.resume(returning: value) }
    }

    func resume<T>(_ continuation: CheckedContinuation<T, Error>, throwing error: Error) {
        if claim() { continuation.resume(throwing: error) }
    }
}

/// IMAP-backed service for iCloud Mail and Gmail app passwords.
/// Connections are keyed by account identity: a connection opened for
/// one account is never reused for another.
actor IMAPService: MailService {
    let host: String
    private struct Session {
        var connection: IMAPConnection
        var trashFolder: String?
    }
    private var sessions: [UUID: Session] = [:]
    private var opening: [UUID: Task<Session, Error>] = [:]
    private var openingWaiters: [UUID: Int] = [:]

    init(provider: Provider) {
        switch provider {
        case .icloud: host = "imap.mail.me.com"
        default: host = "imap.gmail.com"
        }
    }

    /// Verifies credentials with a real login. Used by the Add Account flow.
    func verify(email: String, appPassword: String) async throws {
        let conn = IMAPConnection(host: host)
        try await conn.connectAndLogin(user: email, password: appPassword)
        await conn.disconnect()
    }

    func disconnect() async {
        // Clear state FIRST: actor reentrancy during the awaits
        // below must not hand a concurrent caller a session whose
        // connection is mid-teardown.
        let tasks = Array(opening.values)
        opening = [:]
        openingWaiters = [:]
        let cached = Array(sessions.values)
        sessions = [:]
        for task in tasks { task.cancel() }
        for session in cached {
            await session.connection.disconnect()
        }
    }

    /// Drops a cached session after a transport failure so the next
    /// operation reconnects instead of reusing a dead socket forever.
    private func evict(accountID: UUID) async {
        if let session = sessions.removeValue(forKey: accountID) {
            await session.connection.disconnect()
        }
        opening[accountID]?.cancel()
        opening[accountID] = nil
        openingWaiters[accountID] = nil
    }

    private func open(account: MailAccount) async throws -> Session {
        if let existing = sessions[account.id] { return existing }
        try Task.checkCancellation()
        // Concurrent first-open shares one connection attempt; actor
        // reentrancy must not leak or overwrite sockets. The shared
        // task is unstructured, so caller cancellation is forwarded
        // explicitly when this is the only waiter: cancelling Clean
        // during connect/login must not stall for the full
        // connect+read timeouts.
        let task: Task<Session, Error>
        if let inFlight = opening[account.id], !inFlight.isCancelled {
            task = inFlight
        } else {
            // A cancelled opening task must never be handed to a
            // fresh caller: it would fail a Clean that was never
            // cancelled. Replace it with a new attempt.
            task = Task<Session, Error> { try await self.openFresh(account: account) }
            opening[account.id] = task
        }
        openingWaiters[account.id, default: 0] += 1
        defer {
            openingWaiters[account.id, default: 1] -= 1
            if openingWaiters[account.id] == 0 {
                openingWaiters[account.id] = nil
                opening[account.id] = nil
            }
        }
        return try await withTaskCancellationHandler {
            try await task.value
        } onCancel: {
            Task { await self.cancelOpeningIfSoleWaiter(accountID: account.id) }
        }
    }

    private func cancelOpeningIfSoleWaiter(accountID: UUID) {
        if (openingWaiters[accountID] ?? 0) <= 1 {
            opening[accountID]?.cancel()
        }
    }

    private func openFresh(account: MailAccount) async throws -> Session {
        let password: String
        switch Keychain.getResult(Keychain.appPasswordKey(accountID: account.id)) {
        case .found(let value):
            password = value
        case .missing:
            throw MailSweepError.authFailed(
                "App password missing. Remove the account and add it again.")
        case .unavailable:
            throw MailSweepError.authFailed(
                "Keychain is locked. Unlock your iPhone and try Clean again.")
        }
        let conn = IMAPConnection(host: host)
        try await conn.connectAndLogin(user: account.email, password: password)
        // Recheck after the await: cancellation, evict or
        // disconnect during connect must not resurrect a session
        // into the cache (or leak the socket).
        if Task.isCancelled {
            await conn.disconnect()
            throw CancellationError()
        }
        let session = Session(connection: conn, trashFolder: nil)
        sessions[account.id] = session
        return session
    }

    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        do {
            return try await fetchHeadersInner(account: account, scanDays: scanDays)
        } catch is CancellationError {
            // Serialized already tore the socket down; evict the
            // cached session too or the next Clean wastes a run
            // on "Not connected.".
            await evict(accountID: account.id)
            throw CancellationError()
        } catch let error as MailSweepError {
            if case .network = error { await evict(accountID: account.id) }
            throw error
        }
    }

    private func fetchHeadersInner(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        var session = try await open(account: account)
        let folders = try await session.connection.listFolders()
        session.trashFolder = Self.pickTrashFolder(folders, provider: account.provider)
        // Write back only if this session is still the cached one:
        // an evict/disconnect during listFolders must not be undone.
        if sessions[account.id]?.connection === session.connection {
            sessions[account.id] = session
        }

        var targets: [(folder: String, display: String)] = [("INBOX", "Inbox")]
        if let junk = Self.pickJunkFolder(folders, provider: account.provider) {
            targets.append((junk, account.provider == .gmail ? "Spam" : "Junk"))
        }

        var all: [MessageHeader] = []
        for target in targets {
            let scan = try await session.connection.scanFolder(
                target.folder, sinceDays: scanDays)
            for item in scan.headers {
                let (name, email) = HeaderParsing.parseFrom(item.from)
                all.append(MessageHeader(
                    id: "\(account.id.uuidString):\(target.folder):\(item.uid)",
                    accountID: account.id,
                    folder: target.display, folderKey: target.folder,
                    fromName: name, fromEmail: email,
                    subject: item.subject, date: item.date,
                    uidValidity: scan.uidValidity))
            }
        }
        return all
    }

    func trash(account: MailAccount, message: MessageHeader) async throws -> Bool {
        do {
            try await trashInner(account: account, message: message)
            return true
        } catch is CancellationError {
            await evict(accountID: account.id)
            throw CancellationError()
        } catch let error as MailSweepError {
            if case .network = error { await evict(accountID: account.id) }
            throw error
        }
    }

    private func trashInner(account: MailAccount, message: MessageHeader) async throws {
        guard message.accountID == account.id else {
            throw MailSweepError.message(
                "Message belongs to a different account; nothing was moved.")
        }
        var session = try await open(account: account)
        // Composite id accountID:folderKey:uid; UID is last field.
        guard let uidText = message.id.split(separator: ":").last,
              let uid = Int(uidText) else {
            throw MailSweepError.message("Bad message id.")
        }
        if session.trashFolder == nil {
            let folders = try await session.connection.listFolders()
            session.trashFolder = Self.pickTrashFolder(folders, provider: account.provider)
            if sessions[account.id]?.connection === session.connection {
                sessions[account.id] = session
            }
        }
        // Fail safe: never guess a trash destination. A folder named
        // "Deleted invoices" is not Trash.
        guard let destination = session.trashFolder else {
            throw MailSweepError.message(
                "Could not find a Trash folder on the server, so nothing was moved.")
        }
        try await session.connection.trash(
            folder: message.folderKey,
            expectedUIDValidity: message.uidValidity,
            uids: [uid], trashFolder: destination)
    }

    /// Exact or special-use-flagged matches only. A "contains" fallback
    /// picked folders like "Not spam" as Junk; that class of mistake is
    /// now impossible, and a missing match fails safe instead.
    private static func pickJunkFolder(_ folders: [IMAPConnection.FolderInfo],
                                       provider: Provider) -> String? {
        if let flagged = folders.first(where: {
            $0.flags.contains { $0.lowercased() == "\\junk" }
        }) { return flagged.name }
        let names = provider == .gmail
            ? ["[Gmail]/Spam", "Spam", "INBOX.Spam", "INBOX/Spam"]
            : ["Junk", "Junk Email", "INBOX.Junk", "INBOX/Junk",
               "INBOX.Junk Email"]
        return exactMatch(folders, names: names)
    }

    private static func pickTrashFolder(_ folders: [IMAPConnection.FolderInfo],
                                        provider: Provider) -> String? {
        if let flagged = folders.first(where: {
            $0.flags.contains { $0.lowercased() == "\\trash" }
        }) { return flagged.name }
        let names = provider == .gmail
            ? ["[Gmail]/Trash", "Trash", "INBOX.Trash", "INBOX/Trash"]
            : ["Deleted Messages", "Trash", "Deleted Items",
               "INBOX.Deleted Messages", "INBOX/Deleted Messages",
               "INBOX.Trash", "INBOX/Trash"]
        return exactMatch(folders, names: names)
    }

    private static func exactMatch(_ folders: [IMAPConnection.FolderInfo],
                                   names: [String]) -> String? {
        for name in names {
            if let match = folders.first(where: {
                $0.name.lowercased() == name.lowercased()
            }) {
                return match.name
            }
        }
        return nil
    }
}
