import Foundation

/// Gmail API backend (OAuth). Scans Inbox + Spam, trashes via messages.trash.
struct GmailService: MailService {
    private let base = "https://gmail.googleapis.com/gmail/v1/users/me"
    private let maxPerFolder = 500

    func profileEmail(accessToken: String) async throws -> String {
        let data = try await get("\(base)/profile", token: accessToken)
        struct Profile: Decodable { var emailAddress: String }
        return try JSONDecoder().decode(Profile.self, from: data).emailAddress
    }

    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        // On 401 mid-scan: refresh once and retry the scan once.
        try await OAuthSession.withValidToken(provider: .google, accountID: account.id) { token in
            var all: [MessageHeader] = []
            // The Gmail API excludes Spam and Trash by default, so the
            // in:spam query returns nothing unless includeSpamTrash is
            // set. Inbox keeps the default exclusion.
            for (query, folder, includeSpamTrash) in
                [("in:inbox", "Inbox", false), ("in:spam", "Spam", true)] {
                let ids = try await listMessageIDs(
                    token: token, query: "\(query) newer_than:\(scanDays)d",
                    includeSpamTrash: includeSpamTrash)
                let headers = try await fetchMetadata(token: token, ids: ids,
                                                      accountID: account.id, folder: folder)
                all.append(contentsOf: headers)
            }
            return all
        }
    }

    func trash(account: MailAccount, message: MessageHeader) async throws {
        guard message.accountID == account.id else {
            throw MailSweepError.message(
                "Message belongs to a different account; nothing was moved.")
        }
        try await OAuthSession.withValidToken(provider: .google, accountID: account.id) { token in
            do {
                _ = try await post("\(base)/messages/\(message.id)/trash", token: token)
            } catch MailSweepError.httpStatus(404) {
                // Already gone (deleted in another client): the goal
                // state is reached, not a failure.
            }
        }
    }

    // MARK: - Internals

    private func listMessageIDs(token: String, query: String,
                                includeSpamTrash: Bool) async throws -> [String] {
        var ids: [String] = []
        var pageToken: String?
        var seenTokens: Set<String> = []
        var pages = 0
        repeat {
            try Task.checkCancellation()
            pages += 1
            // A repeated cursor or endless empty pages must not loop
            // forever: cap pages and require progress.
            // Page cap on a sparse mailbox stops cleanly with what
            // was collected; only a repeated cursor is an error.
            if pages > 20 { break }
            if let pageToken = pageToken {
                guard seenTokens.insert(pageToken).inserted else {
                    throw MailSweepError.network(
                        "Gmail returned the same page twice. Nothing was changed; run Clean again.")
                }
            }
            var components = URLComponents(string: "\(base)/messages")!
            components.queryItems = [
                URLQueryItem(name: "q", value: query),
                URLQueryItem(name: "maxResults", value: "100"),
                URLQueryItem(name: "includeSpamTrash",
                             value: includeSpamTrash ? "true" : "false")
            ]
            if let pageToken = pageToken {
                components.queryItems?.append(URLQueryItem(name: "pageToken", value: pageToken))
            }
            let data = try await get(components.url!.absoluteString, token: token)
            struct ListResponse: Decodable {
                struct Ref: Decodable { var id: String }
                var messages: [Ref]?
                var nextPageToken: String?
            }
            let decoded = try JSONDecoder().decode(ListResponse.self, from: data)
            ids.append(contentsOf: (decoded.messages ?? []).map { $0.id })
            pageToken = decoded.nextPageToken
        } while pageToken != nil && ids.count < maxPerFolder
        return Array(ids.prefix(maxPerFolder))
    }

    private func fetchMetadata(token: String, ids: [String],
                               accountID: UUID, folder: String) async throws -> [MessageHeader] {
        var results: [MessageHeader] = []
        let chunkSize = 10
        var index = 0
        while index < ids.count {
            try Task.checkCancellation()
            let chunk = Array(ids[index..<min(index + chunkSize, ids.count)])
            let fetched = try await withThrowingTaskGroup(of: MessageHeader?.self) { group in
                for id in chunk {
                    group.addTask {
                        try await self.fetchOne(token: token, id: id,
                                                accountID: accountID, folder: folder)
                    }
                }
                var collected: [MessageHeader] = []
                for try await item in group {
                    if let item = item { collected.append(item) }
                }
                return collected
            }
            results.append(contentsOf: fetched)
            index += chunkSize
        }
        return results
    }

    private func fetchOne(token: String, id: String,
                          accountID: UUID, folder: String) async throws -> MessageHeader? {
        var components = URLComponents(string: "\(base)/messages/\(id)")!
        components.queryItems = [
            URLQueryItem(name: "format", value: "metadata"),
            URLQueryItem(name: "metadataHeaders", value: "From"),
            URLQueryItem(name: "metadataHeaders", value: "Subject"),
            URLQueryItem(name: "metadataHeaders", value: "Date")
        ]
        let data: Data
        do {
            data = try await get(components.url!.absoluteString, token: token)
        } catch MailSweepError.httpStatus(404) {
            // Deleted between list and fetch: skip it, never abort scan.
            return nil
        }
        struct MessageResponse: Decodable {
            struct Payload: Decodable {
                struct Header: Decodable { var name: String; var value: String }
                var headers: [Header]?
            }
            var id: String
            var payload: Payload?
            var internalDate: String?
        }
        let decoded = try JSONDecoder().decode(MessageResponse.self, from: data)
        let headers = decoded.payload?.headers ?? []
        func value(_ name: String) -> String {
            headers.first { $0.name.lowercased() == name.lowercased() }?.value ?? ""
        }
        let (name, email) = HeaderParsing.parseFrom(value("From"))
        var date: Date?
        if let millis = decoded.internalDate, let value = Double(millis) {
            date = Date(timeIntervalSince1970: value / 1000)
        }
        return MessageHeader(
            id: decoded.id, accountID: accountID, folder: folder, folderKey: folder,
            fromName: name, fromEmail: email,
            subject: HeaderParsing.decodeMIME(value("Subject")), date: date)
    }

    private func get(_ urlString: String, token: String) async throws -> Data {
        guard let url = URL(string: urlString) else { throw MailSweepError.message("Bad URL.") }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        return try await perform(request)
    }

    private func post(_ urlString: String, token: String) async throws -> Data {
        guard let url = URL(string: urlString) else { throw MailSweepError.message("Bad URL.") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        return try await perform(request)
    }

    private func perform(_ request: URLRequest) async throws -> Data {
        // 429 / rate-limit 403: back off and retry a few times instead
        // of aborting the whole scan.
        var attempt = 0
        while true {
            attempt += 1
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse else {
                throw MailSweepError.network("No response from Gmail.")
            }
            if http.statusCode == 401 {
                throw MailSweepError.unauthorized
            }
            if http.statusCode == 404 {
                throw MailSweepError.httpStatus(404)
            }
            let bodyText = String(data: data, encoding: .utf8) ?? ""
            let rateLimited = http.statusCode == 429 ||
                (http.statusCode == 403 &&
                 (bodyText.contains("rateLimitExceeded") ||
                  bodyText.contains("userRateLimitExceeded") ||
                  bodyText.contains("quotaExceeded") ||
                  bodyText.contains("dailyLimitExceeded")))
            if rateLimited {
                if attempt <= 3 {
                    // Retry-After is server-controlled input: a
                    // negative, NaN, infinite or huge value must never
                    // reach UInt64(delay * 1e9) (crash) or hang the
                    // clean. Valid values clamp to 1...30 seconds;
                    // anything beyond the cap fails fast as a rate
                    // limit instead of sleeping.
                    var delay = Double(attempt * attempt)
                    if let raw = http.value(forHTTPHeaderField: "Retry-After"),
                       let parsed = Double(raw), parsed.isFinite {
                        if parsed > 30 {
                            throw MailSweepError.rateLimited(
                                "Gmail rate limit reached. Wait a few minutes and run Clean again. Nothing was changed.")
                        }
                        delay = min(max(parsed, 1), 30)
                    }
                    try await Task.sleep(
                        nanoseconds: UInt64(delay * 1_000_000_000))
                    continue
                }
                throw MailSweepError.rateLimited(
                    "Gmail rate limit reached. Wait a few minutes and run Clean again. Nothing was changed.")
            }
            if http.statusCode == 403 {
                // Distinguish quota (handled above) from missing scope:
                // only the latter needs a fresh sign-in.
                throw MailSweepError.authFailed(
                    "Gmail refused access. Mail permission may not have been granted during sign-in. Remove the account and sign in again, leaving the mail permission ticked.")
            }
            guard (200..<300).contains(http.statusCode) else {
                throw MailSweepError.network(
                    "Gmail error \(http.statusCode). \(bodyText.prefix(160))")
            }
            return data
        }
    }
}

/// Shared RFC 5322 header helpers.
enum HeaderParsing {
    /// Splits a From header into name and email. Handles angle form
    /// ("Display Name <user@example.com>"), bare addresses, and
    /// comment form ("alerts@td.com (TD Bank)"), where the comment is
    /// the display name. Comment text must never leak into the email:
    /// "td.com (td bank)" as a domain bypassed the allowlist.
    static func parseFrom(_ raw: String) -> (name: String, email: String) {
        let decoded = decodeMIME(raw).trimmingCharacters(in: .whitespaces)
        // Strip comments BEFORE angle-bracket extraction: a trailing
        // comment containing <...> ("TD Bank <alerts@td.com> (reply
        // <no>)") or a URL must never hijack the email.
        let stripped = stripComments(decoded)
        // Last angle-bracket pair OUTSIDE quotes that contains @:
        // a quoted display name ("John <Johnny> Doe" <john@x.com>)
        // must not hijack the email.
        if let pair = lastAnglePair(stripped) {
            let email = pair.email
            var name = String(stripped[..<pair.open])
                .trimmingCharacters(in: .whitespaces)
            name = name.trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
            if name.isEmpty { name = commentText(decoded) ?? "" }
            return (name, email)
        }
        // Comment form or bare address: remove (comments) first, then
        // take the first token that looks like an address.
        let comment = commentText(decoded)
        let withoutComments = stripComments(decoded)
        for token in withoutComments.split(whereSeparator: { $0.isWhitespace }) {
            let cleaned = token.trimmingCharacters(
                in: CharacterSet(charactersIn: "<>\"' ,;"))
            if cleaned.contains("@") {
                return (comment ?? "", cleaned)
            }
        }
        if withoutComments.contains("@") {
            return (comment ?? "",
                    withoutComments.trimmingCharacters(
                        in: CharacterSet(charactersIn: "<>\"' ")))
        }
        return (decoded, "")
    }

    /// Removes RFC 5322 parenthesized comments (nested, backslash
    /// escapes honored), replacing each with a space.
    private static func stripComments(_ text: String) -> String {
        // Only balanced comments are stripped. An unmatched "("
        // (including one produced by RFC 2047 decoding) is literal
        // text: stripping to end-of-string would delete the email
        // address and bypass the allowlist.
        var result = ""
        var depth = 0
        var comment = ""
        var escaped = false
        var inQuotes = false
        for char in text {
            if depth > 0 {
                comment.append(char)
                if escaped {
                    escaped = false
                    continue
                }
                if char == "\\" {
                    escaped = true
                    continue
                }
                if char == "(" { depth += 1 }
                if char == ")" {
                    depth -= 1
                    if depth == 0 {
                        result.append(" ")
                        comment = ""
                    }
                }
                continue
            }
            if escaped {
                result.append(char)
                escaped = false
                continue
            }
            if char == "\\" {
                escaped = true
                result.append(char)
                continue
            }
            if char == "\"" {
                inQuotes.toggle()
                result.append(char)
                continue
            }
            if !inQuotes && char == "(" {
                depth = 1
                comment = "("
                continue
            }
            result.append(char)
        }
        if depth > 0 {
            // Unbalanced: the "(" was literal text, keep it all.
            result += comment
        }
        return result.trimmingCharacters(in: .whitespaces)
    }

    /// Last <...> pair outside quoted strings whose content
    /// contains "@".
    private static func lastAnglePair(_ text: String)
        -> (open: String.Index, email: String)? {
        var inQuotes = false
        var escaped = false
        var openIndex: String.Index?
        var found: (open: String.Index, email: String)?
        var index = text.startIndex
        while index < text.endIndex {
            let char = text[index]
            if escaped {
                escaped = false
            } else if char == "\\" {
                escaped = true
            } else if char == "\"" {
                inQuotes.toggle()
            } else if !inQuotes && char == "<" {
                openIndex = index
            } else if !inQuotes && char == ">", let open = openIndex {
                let inner = String(text[text.index(after: open)..<index])
                    .trimmingCharacters(in: .whitespaces)
                if inner.contains("@") {
                    found = (open, inner)
                }
                openIndex = nil
            }
            index = text.index(after: index)
        }
        return found
    }

    /// The first parenthesized comment's text, if any.
    private static func commentText(_ text: String) -> String? {
        guard let open = text.firstIndex(of: "(") else { return nil }
        var depth = 0
        var escaped = false
        var content = ""
        for char in text[open...] {
            if escaped {
                if depth >= 1 { content.append(char) }
                escaped = false
                continue
            }
            if char == "\\" { escaped = true; continue }
            if char == "(" {
                depth += 1
                if depth > 1 { content.append(char) }
                continue
            }
            if char == ")" {
                depth -= 1
                if depth == 0 {
                    let trimmed = content.trimmingCharacters(in: .whitespaces)
                    return trimmed.isEmpty ? nil : trimmed
                }
                content.append(char)
                continue
            }
            if depth >= 1 { content.append(char) }
        }
        return nil
    }

    /// Decodes RFC 2047 encoded-words (=?UTF-8?B?...?= / =?UTF-8?Q?...?=).
    /// A real encoded-word pattern is matched, rather than searching for
    /// the next "?=", which broke on subjects starting with an emoji or
    /// containing "?=" inside the payload and left them encoded.
    static func decodeMIME(_ raw: String) -> String {
        guard raw.contains("=?") else { return raw }
        let pattern = #"=\?([^?\s]+)\?([bBqQ])\?([^?\s]*)\?="#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return raw }
        let nsRaw = raw as NSString
        let matches = regex.matches(
            in: raw, range: NSRange(location: 0, length: nsRaw.length))
        guard !matches.isEmpty else { return raw }

        var result = ""
        var cursor = 0
        for match in matches {
            // Text between encoded words: whitespace separating two
            // encoded words is not significant and is dropped.
            var between = nsRaw.substring(
                with: NSRange(location: cursor,
                              length: match.range.location - cursor))
            if cursor > 0 && between.trimmingCharacters(in: .whitespaces).isEmpty {
                between = ""
            }
            result += between
            let charset = nsRaw.substring(with: match.range(at: 1)).lowercased()
            let encoding = nsRaw.substring(with: match.range(at: 2)).lowercased()
            let payload = nsRaw.substring(with: match.range(at: 3))
            if let decoded = decodeWord(payload: payload, encoding: encoding,
                                        charset: charset) {
                result += decoded
            } else {
                result += nsRaw.substring(with: match.range)
            }
            cursor = match.range.location + match.range.length
        }
        result += nsRaw.substring(from: cursor)
        return result
    }

    private static func decodeWord(payload: String, encoding: String, charset: String) -> String? {
        let data: Data?
        if encoding == "b" {
            data = Data(base64Encoded: payload)
        } else if encoding == "q" {
            data = decodeQuotedPrintable(payload.replacingOccurrences(of: "_", with: " "))
        } else {
            data = nil
        }
        guard let bytes = data else { return nil }
        let stringEncoding: String.Encoding
        switch charset {
        case "utf-8": stringEncoding = .utf8
        case "iso-8859-1", "latin1": stringEncoding = .isoLatin1
        case "windows-1252": stringEncoding = .windowsCP1252
        default: stringEncoding = .utf8
        }
        return String(data: bytes, encoding: stringEncoding)
            ?? String(data: bytes, encoding: .utf8)
    }

    private static func decodeQuotedPrintable(_ text: String) -> Data? {
        var bytes: [UInt8] = []
        let chars = Array(text.utf8)
        var i = 0
        while i < chars.count {
            // Soft line break: "=" at end of line joins the next line.
            if chars[i] == UInt8(ascii: "="), i + 1 < chars.count,
               chars[i + 1] == UInt8(ascii: "\n") {
                i += 2
            } else if chars[i] == UInt8(ascii: "="), i + 2 < chars.count,
                      chars[i + 1] == UInt8(ascii: "\r"),
                      chars[i + 2] == UInt8(ascii: "\n") {
                i += 3
            } else if chars[i] == UInt8(ascii: "="), i + 2 < chars.count,
               let hi = hexValue(chars[i + 1]), let lo = hexValue(chars[i + 2]) {
                bytes.append(hi * 16 + lo)
                i += 3
            } else {
                bytes.append(chars[i])
                i += 1
            }
        }
        return Data(bytes)
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return byte - UInt8(ascii: "0")
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return byte - UInt8(ascii: "A") + 10
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return byte - UInt8(ascii: "a") + 10
        default: return nil
        }
    }
}
