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
            for (query, folder) in [("in:inbox", "Inbox"), ("in:spam", "Spam")] {
                let ids = try await listMessageIDs(token: token, query: "\(query) newer_than:\(scanDays)d")
                let headers = try await fetchMetadata(token: token, ids: ids,
                                                      accountID: account.id, folder: folder)
                all.append(contentsOf: headers)
            }
            return all
        }
    }

    func trash(account: MailAccount, message: MessageHeader) async throws {
        try await OAuthSession.withValidToken(provider: .google, accountID: account.id) { token in
            _ = try await post("\(base)/messages/\(message.id)/trash", token: token)
        }
    }

    // MARK: - Internals

    private func listMessageIDs(token: String, query: String) async throws -> [String] {
        var ids: [String] = []
        var pageToken: String?
        repeat {
            var components = URLComponents(string: "\(base)/messages")!
            components.queryItems = [
                URLQueryItem(name: "q", value: query),
                URLQueryItem(name: "maxResults", value: "100")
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
        let data = try await get(components.url!.absoluteString, token: token)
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
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw MailSweepError.network("No response from Gmail.")
        }
        if http.statusCode == 401 {
            throw MailSweepError.unauthorized
        }
        if http.statusCode == 403 {
            throw MailSweepError.authFailed(
                "Gmail refused access. Mail permission may not have been granted during sign-in. Remove the account and sign in again, leaving the mail permission ticked.")
        }
        guard (200..<300).contains(http.statusCode) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw MailSweepError.network("Gmail error \(http.statusCode). \(text.prefix(160))")
        }
        return data
    }
}

/// Shared RFC 5322 header helpers.
enum HeaderParsing {
    /// Splits "Display Name <user@example.com>" into name and email.
    static func parseFrom(_ raw: String) -> (name: String, email: String) {
        let decoded = decodeMIME(raw).trimmingCharacters(in: .whitespaces)
        if let open = decoded.lastIndex(of: "<"), let close = decoded.lastIndex(of: ">"),
           open < close {
            let email = String(decoded[decoded.index(after: open)..<close])
                .trimmingCharacters(in: .whitespaces)
            var name = String(decoded[..<open]).trimmingCharacters(in: .whitespaces)
            name = name.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            return (name, email)
        }
        if decoded.contains("@") {
            return ("", decoded.trimmingCharacters(in: CharacterSet(charactersIn: "<>\"' ")))
        }
        return (decoded, "")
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
            if chars[i] == UInt8(ascii: "="), i + 2 < chars.count,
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
