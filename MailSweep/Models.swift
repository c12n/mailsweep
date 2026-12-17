import Foundation

enum Provider: String, Codable, CaseIterable {
    case gmail
    case outlook
    case icloud
    case demo

    var title: String {
        switch self {
        case .gmail: return "Gmail"
        case .outlook: return "Outlook"
        case .icloud: return "iCloud Mail"
        case .demo: return "Demo"
        }
    }

    var symbol: String {
        switch self {
        case .gmail: return "envelope.fill"
        case .outlook: return "envelope.badge.fill"
        case .icloud: return "cloud.fill"
        case .demo: return "sparkles"
        }
    }
}

enum AuthMethod: String, Codable {
    case oauth
    case imapAppPassword
    case demo

    var title: String {
        switch self {
        case .oauth: return "Signed in"
        case .imapAppPassword: return "App password"
        case .demo: return "Demo"
        }
    }
}

struct MailAccount: Identifiable, Codable, Hashable {
    var id: UUID = UUID()
    var provider: Provider
    var authMethod: AuthMethod
    var email: String
    var displayName: String
    var addedAt: Date = Date()
    var lastCleanedAt: Date?
    var lastTrashedCount: Int?
    /// Sign-in completed and tokens are saved, but the profile fetch
    /// has not succeeded yet. Completed automatically before Clean;
    /// no re-sign-in needed.
    var needsProfile: Bool? = nil

    var isDemo: Bool { provider == .demo || authMethod == .demo }
}

struct MessageHeader: Identifiable, Hashable, Sendable {
    var id: String            // provider message id; IMAP: composite
                              // accountID:folderKey:uid (UIDs repeat
                              // across folders and accounts)
    var accountID: UUID
    var folder: String        // display folder, e.g. Inbox / Spam / Junk
    var folderKey: String     // provider folder identifier used for trash calls
    var fromName: String
    var fromEmail: String
    var subject: String
    var date: Date?
    /// IMAP only: UIDVALIDITY of the folder at scan time. Trash re-checks
    /// it after SELECT and aborts if it changed, because UIDs are only
    /// meaningful within one UIDVALIDITY generation.
    var uidValidity: Int? = nil

    var senderDisplay: String {
        if fromName.isEmpty { return fromEmail }
        return "\(fromName) <\(fromEmail)>"
    }
}

enum Verdict: Equatable, Sendable {
    case trash(category: String, reason: String)
    case borderline(reason: String)
    case keep
}

struct ResultItem: Codable, Identifiable, Hashable {
    var id: UUID = UUID()
    var sender: String
    /// Exact sender address, for "Never trash this sender".
    /// Optional for runs saved by older versions.
    var senderEmail: String? = nil
    var subject: String
    var category: String
    var folder: String
}

struct AccountCleanResult: Codable, Identifiable, Hashable {
    var id: UUID = UUID()
    /// Owning account, when known. Lets cleanAll avoid reporting the
    /// same placeholder problem twice (completePendingProfiles plus
    /// the per-account loop). Optional for old saved runs.
    var accountID: UUID? = nil
    var accountEmail: String
    var providerRaw: String
    var scanned: Int = 0
    var trashed: [ResultItem] = []
    /// Messages already gone when trash was attempted (404): not
    /// counted as trashed by this run.
    var alreadyMoved: Int? = nil
    var borderline: [ResultItem] = []
    var error: String?

    var providerTitle: String {
        Provider(rawValue: providerRaw)?.title ?? providerRaw
    }
}

struct CleanRun: Codable, Identifiable, Hashable {
    var id: UUID = UUID()
    var date: Date = Date()
    var results: [AccountCleanResult] = []

    var totalTrashed: Int { results.reduce(0) { $0 + $1.trashed.count } }
    var totalScanned: Int { results.reduce(0) { $0 + $1.scanned } }
    var totalBorderline: Int { results.reduce(0) { $0 + $1.borderline.count } }
    var errorCount: Int { results.filter { $0.error != nil }.count }
}

enum MailSweepError: LocalizedError {
    case message(String)
    case notConfigured(String)
    case authFailed(String)
    case network(String)
    /// HTTP 401 from a mail API: refresh the token once and retry.
    case unauthorized
    /// Refresh token rejected (invalid_grant). The user must sign in
    /// again; the message explains why in plain language.
    case reauthRequired(String)
    /// Raw HTTP status the caller handles itself (for example a Gmail
    /// message deleted between list and fetch returns 404).
    case httpStatus(Int)
    /// Provider rate limit (HTTP 429 / quota). Cleaning stops for
    /// that account instead of hammering the API.
    case rateLimited(String)
    /// Keychain locked/unavailable. Non-destructive: the sign-in is
    /// still saved, so placeholders and tokens must be kept.
    case keychainUnavailable(String)

    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        case .notConfigured(let text): return text
        case .authFailed(let text): return text
        case .network(let text): return text
        case .unauthorized: return "Sign-in expired. Please sign in again."
        case .reauthRequired(let text): return text
        case .httpStatus(let code): return "HTTP \(code)"
        case .rateLimited(let text): return text
        case .keychainUnavailable(let text): return text
        }
    }
}

/// A mail provider backend. Implementations fetch headers and trash messages.
/// Trash always means "move to Trash / Deleted Items", never permanent delete.
protocol MailService {
    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader]
    /// Returns true when this call moved the message, false when it
    /// was already gone (404) and must not be reported as trashed.
    func trash(account: MailAccount, message: MessageHeader) async throws -> Bool
}
