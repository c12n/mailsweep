import Foundation

/// Microsoft Graph backend (OAuth). Scans Inbox + Junk Email, moves clear
/// scams to Deleted Items. Outlook has no app-password route: Microsoft
/// disabled basic auth, so sign-in is OAuth only.
struct OutlookService: MailService {
    private let base = "https://graph.microsoft.com/v1.0"
    private let maxPerFolder = 500

    func profileEmail(accessToken: String) async throws -> (email: String, name: String) {
        let data = try await get("\(base)/me?$select=mail,userPrincipalName,displayName",
                                 token: accessToken)
        struct Me: Decodable {
            var mail: String?
            var userPrincipalName: String?
            var displayName: String?
        }
        let me = try JSONDecoder().decode(Me.self, from: data)
        // Graph can return mail as "" instead of null: fall back.
        let mail = (me.mail ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let email = mail.isEmpty
            ? (me.userPrincipalName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            : mail
        guard !email.isEmpty else {
            throw MailSweepError.message(
                "Microsoft did not return an email address for this account.")
        }
        return (email, me.displayName ?? email)
    }

    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        // On 401 mid-scan: refresh once and retry the scan once.
        try await OAuthSession.withValidToken(provider: .microsoft, accountID: account.id) { token in
            try await fetchHeaders(token: token, account: account, scanDays: scanDays)
        }
    }

    private func fetchHeaders(token: String, account: MailAccount,
                              scanDays: Int) async throws -> [MessageHeader] {
        let since = ISO8601DateFormatter().string(
            from: Date().addingTimeInterval(-Double(scanDays) * 86400))
        var all: [MessageHeader] = []
        for (folderID, folderName) in [("inbox", "Inbox"), ("junkemail", "Junk")] {
            var url: String? = "\(base)/me/mailFolders/\(folderID)/messages" +
                "?$top=100&$select=id,subject,from,receivedDateTime" +
                "&$orderby=receivedDateTime%20desc" +
                "&$filter=receivedDateTime%20ge%20\(since)"
            var count = 0
            var seenURLs: Set<String> = []
            var pages = 0
            while let current = url, count < maxPerFolder {
                try Task.checkCancellation()
                pages += 1
                // Page cap stops cleanly with collected headers;
                // only a repeated nextLink is a cursor loop.
                if pages > 20 { break }
                guard seenURLs.insert(current).inserted else {
                    throw MailSweepError.network(
                        "Outlook kept returning the same page. Nothing was changed; run Clean again.")
                }
                // The Bearer token only ever goes to Graph over
                // HTTPS, even if a nextLink says otherwise.
                guard let parsed = URL(string: current),
                      parsed.scheme == "https",
                      parsed.host == "graph.microsoft.com" else {
                    throw MailSweepError.network(
                        "Outlook returned an unexpected page link. Nothing was changed; run Clean again.")
                }
                let data = try await get(current, token: token)
                struct Page: Decodable {
                    struct Item: Decodable {
                        struct From: Decodable {
                            struct Address: Decodable { var name: String?; var address: String? }
                            var emailAddress: Address?
                        }
                        var id: String
                        var subject: String?
                        var from: From?
                        var receivedDateTime: String?
                    }
                    var value: [Item]
                    var nextLink: String?
                    enum CodingKeys: String, CodingKey {
                        case value
                        case nextLink = "@odata.nextLink"
                    }
                }
                let page = try JSONDecoder().decode(Page.self, from: data)
                for item in page.value {
                    let date = item.receivedDateTime.flatMap {
                        ISO8601DateFormatter().date(from: $0)
                    }
                    all.append(MessageHeader(
                        id: item.id, accountID: account.id,
                        folder: folderName, folderKey: folderID,
                        fromName: item.from?.emailAddress?.name ?? "",
                        fromEmail: item.from?.emailAddress?.address ?? "",
                        subject: item.subject ?? "(no subject)", date: date))
                    count += 1
                }
                url = page.nextLink
            }
        }
        return all
    }

    func trash(account: MailAccount, message: MessageHeader) async throws -> Bool {
        guard message.accountID == account.id else {
            throw MailSweepError.message(
                "Message belongs to a different account; nothing was moved.")
        }
        return try await OAuthSession.withValidToken(provider: .microsoft, accountID: account.id) { token in
            // urlPathAllowed leaves "/" unescaped, which would split
            // the Graph path. Encode everything except unreserved chars.
            var pathAllowed = CharacterSet.alphanumerics
            pathAllowed.insert(charactersIn: "-._~")
            let encodedID = message.id.addingPercentEncoding(
                withAllowedCharacters: pathAllowed) ?? message.id
            do {
                _ = try await postJSON("\(base)/me/messages/\(encodedID)/move",
                                       token: token,
                                       body: ["destinationId": "deleteditems"])
                return true
            } catch MailSweepError.httpStatus(404) {
                // Already gone: not a failure, not trashed by us.
                return false
            }
        }
    }

    private func get(_ urlString: String, token: String) async throws -> Data {
        guard let url = URL(string: urlString) else { throw MailSweepError.message("Bad URL.") }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        return try await perform(request)
    }

    private func postJSON(_ urlString: String, token: String, body: [String: String]) async throws -> Data {
        guard let url = URL(string: urlString) else { throw MailSweepError.message("Bad URL.") }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        return try await perform(request)
    }

    private func perform(_ request: URLRequest) async throws -> Data {
        // Bounded retries for 429 and transient 5xx / network
        // failures, Retry-After validated like Gmail (finite,
        // clamped 1...30s, beyond cap fails fast). Raw URLError
        // must never escape: it bypassed cleanAll's stop-after-3
        // network rule.
        var attempt = 0
        while true {
            attempt += 1
            var timedRequest = request
            timedRequest.timeoutInterval = 30
            let data: Data
            let response: URLResponse
            do {
                (data, response) = try await URLSession.shared.data(for: timedRequest)
            } catch let error as URLError {
                if error.code == .cancelled || Task.isCancelled {
                    throw CancellationError()
                }
                let transient: [URLError.Code] = [
                    .timedOut, .networkConnectionLost, .notConnectedToInternet,
                    .cannotConnectToHost, .dnsLookupFailed, .resourceUnavailable
                ]
                if transient.contains(error.code) && attempt <= 3 {
                    try await Task.sleep(
                        nanoseconds: UInt64(attempt * attempt) * 1_000_000_000)
                    continue
                }
                throw MailSweepError.network(
                    "Outlook connection problem: \(error.localizedDescription)")
            }
            guard let http = response as? HTTPURLResponse else {
                throw MailSweepError.network("No response from Microsoft Graph.")
            }
            if http.statusCode == 401 {
                throw MailSweepError.unauthorized
            }
            if http.statusCode == 404 {
                throw MailSweepError.httpStatus(404)
            }
            let transientServer = [500, 502, 503, 504].contains(http.statusCode)
            if http.statusCode == 429 || transientServer {
                if attempt <= 3 {
                    var delay = Double(attempt * attempt)
                    if let raw = http.value(forHTTPHeaderField: "Retry-After"),
                       let parsed = Double(raw), parsed.isFinite {
                        if parsed > 30 {
                            if http.statusCode == 429 {
                                throw MailSweepError.rateLimited(
                                    "Outlook rate limit reached. Wait a few minutes and run Clean again. Nothing was changed.")
                            }
                            throw MailSweepError.network(
                                "Outlook is temporarily unavailable (error \(http.statusCode)). Wait a few minutes and run Clean again.")
                        }
                        delay = min(max(parsed, 1), 30)
                    }
                    try await Task.sleep(
                        nanoseconds: UInt64(delay * 1_000_000_000))
                    continue
                }
                if http.statusCode == 429 {
                    throw MailSweepError.rateLimited(
                        "Outlook rate limit reached. Wait a few minutes and run Clean again. Nothing was changed.")
                }
                throw MailSweepError.network(
                    "Outlook is temporarily unavailable (error \(http.statusCode)). Wait a few minutes and run Clean again.")
            }
            if http.statusCode == 403 {
                throw MailSweepError.authFailed(
                    "Microsoft refused access. Mail permission may not have been granted during sign-in. Remove the account and sign in again, leaving the mail permission ticked.")
            }
            guard (200..<300).contains(http.statusCode) else {
                let text = String(data: data, encoding: .utf8) ?? ""
                throw MailSweepError.network("Outlook error \(http.statusCode). \(text.prefix(160))")
            }
            return data
        }
    }
}
