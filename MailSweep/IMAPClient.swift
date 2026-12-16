import Foundation
import Network

/// Minimal IMAP4rev1 client over TLS: LOGIN, LIST, SELECT, UID SEARCH,
/// UID FETCH headers, UID MOVE (fallback STORE \Deleted + EXPUNGE).
/// Used for iCloud Mail and for Gmail with an app password.
actor IMAPConnection {
    private let host: String
    private let port: UInt16
    private var connection: NWConnection?
    private var buffer = Data()
    private var tagCounter = 0
    private(set) var capabilities: Set<String> = []

    init(host: String, port: UInt16 = 993) {
        self.host = host
        self.port = port
    }

    func connect() async throws {
        let tls = NWProtocolTLS.Options()
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw MailSweepError.message("Bad IMAP port.")
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        connection = conn

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            var resumed = false
            let lock = NSLock()
            func resumeOnce(_ result: Result<Void, Error>) {
                lock.lock()
                defer { lock.unlock() }
                guard !resumed else { return }
                resumed = true
                switch result {
                case .success: continuation.resume()
                case .failure(let error): continuation.resume(throwing: error)
                }
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    resumeOnce(.success(()))
                case .failed(let error):
                    resumeOnce(.failure(MailSweepError.network(
                        "Could not connect to \(self.host): \(error.localizedDescription)")))
                case .cancelled:
                    resumeOnce(.failure(MailSweepError.network("Connection cancelled.")))
                default:
                    break
                }
            }
            conn.start(queue: DispatchQueue(label: "com.c12n.mailsweep.imap"))
        }

        // Server greeting
        _ = try await readLine()
    }

    func disconnect() {
        connection?.cancel()
        connection = nil
        buffer = Data()
    }

    /// Sends a tagged command and returns untagged response lines
    /// (literals inlined). Throws on NO/BAD.
    @discardableResult
    func command(_ text: String) async throws -> [String] {
        guard connection != nil else { throw MailSweepError.network("Not connected.") }
        tagCounter += 1
        let tag = "A\(tagCounter)"
        try await send("\(tag) \(text)\r\n")

        var lines: [String] = []
        while true {
            let line = try await readLogicalLine()
            if line.hasPrefix("\(tag) ") {
                let rest = String(line.dropFirst(tag.count + 1))
                if rest.hasPrefix("OK") {
                    return lines
                }
                throw MailSweepError.message("IMAP error: \(rest)")
            }
            lines.append(line)
        }
    }

    func login(user: String, password: String) async throws {
        do {
            _ = try await command("LOGIN \(Self.quoted(user)) \(Self.quoted(password))")
        } catch {
            throw MailSweepError.authFailed(
                "Sign-in failed. Check the email address and app password. " +
                "App passwords are generated in your account security settings, " +
                "they are not your normal account password.")
        }
        if let lines = try? await command("CAPABILITY") {
            for line in lines where line.uppercased().contains("CAPABILITY") {
                capabilities = Set(line.uppercased().split(separator: " ").map(String.init))
            }
        }
    }

    struct FolderInfo {
        var name: String
        var flags: [String]
    }

    func listFolders() async throws -> [FolderInfo] {
        let lines = try await command("LIST \"\" \"*\"")
        var folders: [FolderInfo] = []
        for line in lines where line.uppercased().hasPrefix("* LIST") {
            // * LIST (\HasNoChildren \Junk) "/" "Junk"
            var flags: [String] = []
            if let open = line.firstIndex(of: "("), let close = line.firstIndex(of: ")"),
               open < close {
                flags = line[line.index(after: open)..<close]
                    .split(separator: " ").map { String($0) }
            }
            if let name = Self.lastQuotedString(in: line) {
                folders.append(FolderInfo(name: name, flags: flags))
            }
        }
        return folders
    }

    func select(folder: String) async throws {
        _ = try await command("SELECT \(Self.quoted(folder))")
    }

    func searchUIDs(sinceDays: Int) async throws -> [Int] {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "dd-MMM-yyyy"
        let since = formatter.string(from: Date().addingTimeInterval(-Double(sinceDays) * 86400))
        let lines = try await command("UID SEARCH SINCE \(since)")
        var uids: [Int] = []
        for line in lines where line.uppercased().hasPrefix("* SEARCH") {
            let parts = line.split(separator: " ").dropFirst(2)
            uids.append(contentsOf: parts.compactMap { Int($0) })
        }
        return uids
    }

    struct FetchedHeader {
        var uid: Int
        var from: String
        var subject: String
        var date: Date?
    }

    func fetchHeaders(uids: [Int]) async throws -> [FetchedHeader] {
        guard !uids.isEmpty else { return [] }
        var results: [FetchedHeader] = []
        let chunkSize = 50
        var index = 0
        while index < uids.count {
            let chunk = Array(uids[index..<min(index + chunkSize, uids.count)])
            let set = chunk.map(String.init).joined(separator: ",")
            let lines = try await command(
                "UID FETCH \(set) (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            for line in lines where line.uppercased().contains("FETCH") {
                if let parsed = Self.parseFetchLine(line) {
                    results.append(parsed)
                }
            }
            index += chunkSize
        }
        return results
    }

    /// Moves UIDs to the trash folder. Uses UID MOVE when available,
    /// otherwise STORE \Deleted + EXPUNGE. Never permanently deletes
    /// anything that was not just flagged by this call.
    func moveToTrash(uids: [Int], trashFolder: String) async throws {
        guard !uids.isEmpty else { return }
        let set = uids.map(String.init).joined(separator: ",")
        if capabilities.contains("MOVE") {
            do {
                _ = try await command("UID MOVE \(set) \(Self.quoted(trashFolder))")
                return
            } catch {
                // Fall through to COPY + STORE + EXPUNGE.
            }
        }
        _ = try await command("UID COPY \(set) \(Self.quoted(trashFolder))")
        _ = try await command("UID STORE \(set) +FLAGS.SILENT (\\Deleted)")
        _ = try await command("EXPUNGE")
    }

    // MARK: - Wire level

    private func send(_ text: String) async throws {
        guard let conn = connection else { throw MailSweepError.network("Not connected.") }
        let data = Data(text.utf8)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error = error {
                    continuation.resume(throwing: MailSweepError.network(error.localizedDescription))
                } else {
                    continuation.resume()
                }
            })
        }
    }

    private func receiveMore() async throws {
        guard let conn = connection else { throw MailSweepError.network("Not connected.") }
        let chunk: Data = try await withCheckedThrowingContinuation { continuation in
            conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                if let error = error {
                    continuation.resume(throwing: MailSweepError.network(error.localizedDescription))
                } else if let data = data, !data.isEmpty {
                    continuation.resume(returning: data)
                } else if isComplete {
                    continuation.resume(throwing: MailSweepError.network("Server closed the connection."))
                } else {
                    continuation.resume(returning: Data())
                }
            }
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

    /// Reads one logical response line, inlining any {n} literals.
    private func readLogicalLine() async throws -> String {
        var line = try await readLine()
        while let literalCount = Self.trailingLiteralCount(line) {
            let literal = try await readBytes(literalCount)
            let literalText = String(data: literal, encoding: .utf8)
                ?? String(data: literal, encoding: .isoLatin1) ?? ""
            line += "\n" + literalText
            let continuation = try await readLine()
            line += continuation
        }
        return line
    }

    private static func trailingLiteralCount(_ line: String) -> Int? {
        guard line.hasSuffix("}"), let open = line.lastIndex(of: "{") else { return nil }
        let digits = line[line.index(after: open)..<line.index(before: line.endIndex)]
        return Int(digits)
    }

    static func quoted(_ value: String) -> String {
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    private static func lastQuotedString(in line: String) -> String? {
        var results: [String] = []
        var current = ""
        var inQuotes = false
        var escaped = false
        for char in line {
            if escaped {
                current.append(char)
                escaped = false
            } else if char == "\\" && inQuotes {
                escaped = true
            } else if char == "\"" {
                if inQuotes { results.append(current); current = "" }
                inQuotes.toggle()
            } else if inQuotes {
                current.append(char)
            }
        }
        return results.last
    }

    private static func parseFetchLine(_ line: String) -> FetchedHeader? {
        // * 12 FETCH (UID 345 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {210}
        // From: ...
        // Subject: ...
        // Date: ...
        //
        // )
        guard let uidRange = line.range(of: "UID ") else { return nil }
        let afterUID = line[uidRange.upperBound...]
        let uidDigits = afterUID.prefix { $0.isNumber }
        guard let uid = Int(uidDigits) else { return nil }

        var fields: [String: String] = [:]
        var currentKey: String?
        for rawLine in line.split(separator: "\n", omittingEmptySubsequences: false) {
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
            formatter.dateFormat = format
            if let date = formatter.date(from: cleaned) { return date }
        }
        return nil
    }
}

/// IMAP-backed service for iCloud Mail and Gmail app passwords.
final class IMAPService: MailService {
    let host: String
    private var connection: IMAPConnection?
    private var trashFolder: String?
    private var selectedFolder: String?

    init(provider: Provider) {
        switch provider {
        case .icloud: host = "imap.mail.me.com"
        default: host = "imap.gmail.com"
        }
    }

    /// Verifies credentials with a real login. Used by the Add Account flow.
    func verify(email: String, appPassword: String) async throws {
        let conn = IMAPConnection(host: host)
        try await conn.connect()
        do {
            try await conn.login(user: email, password: appPassword)
        } catch {
            await conn.disconnect()
            throw error
        }
        await conn.disconnect()
    }

    func disconnect() async {
        await connection?.disconnect()
        connection = nil
        selectedFolder = nil
    }

    private func open(account: MailAccount) async throws -> IMAPConnection {
        if let existing = connection { return existing }
        guard let password = Keychain.get(Keychain.appPasswordKey(accountID: account.id)) else {
            throw MailSweepError.authFailed("App password missing. Remove the account and add it again.")
        }
        let conn = IMAPConnection(host: host)
        try await conn.connect()
        try await conn.login(user: account.email, password: password)
        connection = conn
        return conn
    }

    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        let conn = try await open(account: account)
        let folders = try await conn.listFolders()
        trashFolder = Self.pickTrashFolder(folders, provider: account.provider)

        var targets: [(folder: String, display: String)] = [("INBOX", "Inbox")]
        if let junk = Self.pickJunkFolder(folders, provider: account.provider) {
            targets.append((junk, account.provider == .gmail ? "Spam" : "Junk"))
        }

        var all: [MessageHeader] = []
        for target in targets {
            try await conn.select(folder: target.folder)
            selectedFolder = target.folder
            let uids = try await conn.searchUIDs(sinceDays: scanDays)
            let capped = Array(uids.suffix(500))
            let fetched = try await conn.fetchHeaders(uids: capped)
            for item in fetched {
                let (name, email) = HeaderParsing.parseFrom(item.from)
                all.append(MessageHeader(
                    id: String(item.uid), accountID: account.id,
                    folder: target.display, folderKey: target.folder,
                    fromName: name, fromEmail: email,
                    subject: item.subject, date: item.date))
            }
        }
        return all
    }

    func trash(account: MailAccount, message: MessageHeader) async throws {
        let conn = try await open(account: account)
        guard let uid = Int(message.id) else {
            throw MailSweepError.message("Bad message id.")
        }
        if selectedFolder != message.folderKey {
            try await conn.select(folder: message.folderKey)
            selectedFolder = message.folderKey
        }
        let destination = trashFolder ??
            (account.provider == .gmail ? "[Gmail]/Trash" : "Deleted Messages")
        try await conn.moveToTrash(uids: [uid], trashFolder: destination)
    }

    private static func pickJunkFolder(_ folders: [IMAPConnection.FolderInfo],
                                       provider: Provider) -> String? {
        if let flagged = folders.first(where: {
            $0.flags.contains { $0.lowercased() == "\\junk" }
        }) { return flagged.name }
        let names = provider == .gmail ? ["[Gmail]/Spam", "Spam"] : ["Junk", "Junk Email"]
        for name in names {
            if let match = folders.first(where: { $0.name.lowercased() == name.lowercased() }) {
                return match.name
            }
        }
        return folders.first {
            $0.name.lowercased().contains("junk") || $0.name.lowercased().contains("spam")
        }?.name
    }

    private static func pickTrashFolder(_ folders: [IMAPConnection.FolderInfo],
                                        provider: Provider) -> String? {
        if let flagged = folders.first(where: {
            $0.flags.contains { $0.lowercased() == "\\trash" }
        }) { return flagged.name }
        let names = provider == .gmail
            ? ["[Gmail]/Trash", "Trash"]
            : ["Deleted Messages", "Trash"]
        for name in names {
            if let match = folders.first(where: { $0.name.lowercased() == name.lowercased() }) {
                return match.name
            }
        }
        return folders.first {
            $0.name.lowercased().contains("trash") ||
            $0.name.lowercased().contains("deleted")
        }?.name
    }
}
