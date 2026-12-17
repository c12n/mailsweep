import Foundation
import SwiftUI

@MainActor
final class AppState: ObservableObject {
    @Published var accounts: [MailAccount] = []
    @Published var scanDays: Int = 30 {
        didSet { UserDefaults.standard.set(scanDays, forKey: "scanDays") }
    }
    @Published var allowlist: [String] = RulesEngine.defaultAllowlist {
        didSet { UserDefaults.standard.set(allowlist, forKey: "allowlist") }
    }
    @Published var activity: [CleanRun] = []
    @Published var isCleaning = false
    @Published var cleaningStatus: String = ""
    @Published var cleaningAccountEmail: String?
    @Published var lastRun: CleanRun?
    @Published var showResults = false

    private let oauthSession = OAuthSession()
    /// Reused IMAP services, one per provider, so sessions are owned
    /// in one place and disconnected after every account clean
    /// instead of a fresh service (and socket) per call.
    private var imapServices: [Provider: IMAPService] = [:]

    init() {
        let defaults = UserDefaults.standard
        if defaults.object(forKey: "scanDays") != nil {
            scanDays = defaults.integer(forKey: "scanDays")
        }
        if let saved = defaults.stringArray(forKey: "allowlist"), !saved.isEmpty {
            // One-time merge of new safety defaults on upgrade, so an
            // allowlist saved by an older version gains newly protected
            // domains. User removals after this merge stick.
            if defaults.bool(forKey: "allowlistMerged108") {
                allowlist = saved
            } else {
                allowlist = Array(Set(saved).union(RulesEngine.defaultAllowlist)).sorted()
                defaults.set(true, forKey: "allowlistMerged108")
            }
        } else {
            // Fresh install already has current defaults; mark the
            // merge done so later user removals stick.
            defaults.set(true, forKey: "allowlistMerged108")
        }
        loadAccounts()
        loadActivity()

        let arguments = ProcessInfo.processInfo.arguments
        if arguments.contains("-demo") || arguments.contains("-demoClean") {
            enableDemoMode()
        }
        if arguments.contains("-selfTest") {
            let failures = RulesSelfTest.run()
            let report = failures.isEmpty
                ? "SELFTEST PASS: \(RulesSelfTest.cases.count) cases"
                : "SELFTEST FAIL:\n" + failures.joined(separator: "\n")
            print(report)
            let docs = FileManager.default.urls(
                for: .documentDirectory, in: .userDomainMask)[0]
            try? report.write(to: docs.appendingPathComponent("selftest.txt"),
                              atomically: true, encoding: .utf8)
        }
    }

    var demoModeOn: Bool { accounts.contains { $0.isDemo } }
    var hasRealAccounts: Bool { accounts.contains { !$0.isDemo } }

    // MARK: - Account management

    /// Primary flow: official Google/Microsoft sign-in page.
    /// Email + password + authenticator happen on their page, never here.
    func connectOAuth(provider: Provider) async throws {
        let oauthProvider: OAuthProvider = provider == .gmail ? .google : .microsoft
        let tokens = try await oauthSession.signIn(provider: oauthProvider)

        // Save tokens BEFORE the profile fetch, under the new
        // account's id, so a transient profile failure cannot discard
        // a completed sign-in. The profile fetch itself retries once.
        var account = MailAccount(provider: provider, authMethod: .oauth,
                                  email: "", displayName: "")
        guard tokens.save(accountID: account.id) else {
            throw MailSweepError.keychainUnavailable(
                "Could not save the sign-in to Keychain. Unlock your iPhone and try again.")
        }
        do {
            let profile = try await Self.fetchProfile(
                provider: provider, oauthProvider: oauthProvider,
                accountID: account.id)
            if accounts.contains(where: {
                $0.provider == provider && $0.needsProfile != true &&
                !$0.email.isEmpty &&
                $0.email.lowercased() == profile.email.lowercased()
            }) {
                OAuthTokens.delete(accountID: account.id)
                throw MailSweepError.message("\(profile.email) is already linked.")
            }
            // Pending placeholders for other mailboxes of this
            // provider are kept: only a placeholder that resolves
            // to this same email is deduplicated, in
            // completePendingProfiles. Deleting provider-wide here
            // destroyed a different mailbox's saved sign-in.
            account.email = profile.email
            account.displayName = profile.name
        } catch let error as MailSweepError {
            if case .message(let text) = error, text.contains("already linked") {
                throw error
            }
            // Auth failures are not transient: keeping them would
            // leave a zombie placeholder that can never complete.
            switch error {
            case .authFailed, .reauthRequired, .unauthorized:
                OAuthTokens.delete(accountID: account.id)
                throw error
            case .notConfigured(let text):
                // Setup problem (for example Gmail API not enabled):
                // keep the sign-in so enabling it finishes setup
                // without signing in again.
                try keepPlaceholder(account, message: text +
                    " Your sign-in is saved; MailSweep will finish setup automatically before the next Clean.")
            default:
                break
            }
            try keepPlaceholder(account)
        } catch {
            // URLError / DecodingError from the profile fetch are
            // transient too: they must not orphan the saved tokens
            // or lose a completed sign-in.
            try keepPlaceholder(account)
        }
        accounts.append(account)
        saveAccounts()
    }

    /// Keeps a completed sign-in whose profile fetch failed: saved
    /// tokens plus a placeholder that completes before the next
    /// Clean. Replaces any older placeholder for the provider.
    private func keepPlaceholder(_ account: MailAccount,
                                 message: String? = nil) throws {
        var placeholder = account
        placeholder.displayName = "Finishing sign-in"
        placeholder.needsProfile = true
        // Multiple placeholders can coexist (different mailboxes of
        // the same provider). Only same-email resolution dedupes.
        accounts.append(placeholder)
        saveAccounts()
        throw MailSweepError.message(message ??
            "Signed in, but fetching your profile failed. Your sign-in is saved; MailSweep will finish setup automatically before the next Clean.")
    }

    /// Profile fetch with one transient retry; withValidToken
    /// refreshes the token once on a 401.
    private static func fetchProfile(provider: Provider,
                                     oauthProvider: OAuthProvider,
                                     accountID: UUID) async throws
        -> (email: String, name: String) {
        try await retryOnce {
            try await OAuthSession.withValidToken(
                provider: oauthProvider, accountID: accountID) { token in
                if provider == .gmail {
                    let email = try await GmailService()
                        .profileEmail(accessToken: token)
                    return (email, email)
                }
                return try await OutlookService()
                    .profileEmail(accessToken: token)
            }
        }
    }

    /// Completes placeholder accounts whose profile fetch failed at
    /// sign-in time, using the saved tokens.
    /// Returns user-facing messages for placeholders that cannot
    /// complete (permanent auth failure removed, setup problem).
    @discardableResult
    func completePendingProfiles() async -> [AccountCleanResult] {
        var problems: [AccountCleanResult] = []
        // Snapshot first: accounts can shrink during the await
        // (account removed, demo toggled), so indices captured
        // before a suspension must never be reused after it.
        let pending = accounts.filter { $0.needsProfile == true }
        for account in pending {
            let oauthProvider: OAuthProvider =
                account.provider == .gmail ? .google : .microsoft
            let profile: (email: String, name: String)
            do {
                profile = try await Self.fetchProfile(
                    provider: account.provider, oauthProvider: oauthProvider,
                    accountID: account.id)
            } catch is CancellationError {
                break // cancelled Clean: stop, keep placeholders
            } catch let error as MailSweepError {
                switch error {
                case .reauthRequired, .authFailed, .unauthorized:
                    // authFailed now means explicit 400/401/403
                    // credential refusal only; transient 429/5xx
                    // and locked Keychain arrive as rateLimited /
                    // network / keychainUnavailable and keep the
                    // placeholder below.
                    // Permanent: tokens are dead (TokenRefresher may
                    // already have wiped them). Remove the zombie
                    // placeholder instead of reporting "still
                    // pending" forever.
                    OAuthTokens.delete(accountID: account.id)
                    accounts.removeAll { $0.id == account.id }
                    saveAccounts()
                    var result = AccountCleanResult(
                        accountID: account.id,
                        accountEmail: account.displayName,
                        providerRaw: account.provider.rawValue)
                    result.error = "A saved sign-in could not be completed and was removed: " +
                        (error.errorDescription ?? "please sign in again.")
                    problems.append(result)
                case .notConfigured:
                    var result = AccountCleanResult(
                        accountID: account.id,
                        accountEmail: account.displayName,
                        providerRaw: account.provider.rawValue)
                    result.error = error.errorDescription
                    problems.append(result)
                default:
                    break // transient: keep placeholder, retry next Clean
                }
                continue
            } catch {
                if Task.isCancelled { break }
                continue // transient network/decoding: keep placeholder
            }
            guard let index = accounts.firstIndex(where: { $0.id == account.id })
            else { continue }
            // Same mailbox already linked: drop the placeholder and
            // its tokens instead of creating a duplicate entry.
            if accounts.contains(where: {
                $0.id != account.id && $0.provider == account.provider &&
                $0.needsProfile != true && !$0.email.isEmpty &&
                $0.email.lowercased() == profile.email.lowercased()
            }) {
                OAuthTokens.delete(accountID: account.id)
                accounts.removeAll { $0.id == account.id }
                saveAccounts()
                continue
            }
            accounts[index].email = profile.email
            accounts[index].displayName = profile.name
            accounts[index].needsProfile = nil
            saveAccounts()
        }
        return problems
    }

    /// One retry for transient profile-fetch failures right after a
    /// successful sign-in.
    private static func retryOnce<T>(_ operation: () async throws -> T) async throws -> T {
        do {
            return try await operation()
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as MailSweepError {
            // Permanent failures never succeed on retry, and a
            // second attempt after reauthRequired (tokens wiped)
            // replaces the real message with a generic one.
            switch error {
            case .reauthRequired, .authFailed, .unauthorized,
                 .notConfigured, .rateLimited, .keychainUnavailable:
                throw error
            default:
                break
            }
            try await Task.sleep(nanoseconds: 1_000_000_000)
            return try await operation()
        } catch {
            try await Task.sleep(nanoseconds: 1_000_000_000)
            return try await operation()
        }
    }

    /// Alternative flow: email + app password over IMAP (Gmail and iCloud).
    func connectIMAP(provider: Provider, email: String, appPassword: String) async throws {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPassword = appPassword.filter { !$0.isWhitespace }
        guard trimmedEmail.contains("@"), !trimmedPassword.isEmpty else {
            throw MailSweepError.message("Enter your email address and an app password.")
        }
        if accounts.contains(where: {
            $0.provider == provider && $0.email.lowercased() == trimmedEmail.lowercased()
        }) {
            throw MailSweepError.message("\(trimmedEmail) is already linked.")
        }
        let service = IMAPService(provider: provider)
        try await service.verify(email: trimmedEmail, appPassword: trimmedPassword)

        let account = MailAccount(provider: provider, authMethod: .imapAppPassword,
                                  email: trimmedEmail, displayName: trimmedEmail)
        guard Keychain.set(trimmedPassword,
                           for: Keychain.appPasswordKey(accountID: account.id)) else {
            throw MailSweepError.authFailed(
                "Could not save the app password to Keychain. Unlock your iPhone and try again.")
        }
        accounts.append(account)
        saveAccounts()
    }

    func removeAccount(_ account: MailAccount) {
        OAuthTokens.delete(accountID: account.id)
        Keychain.delete(Keychain.appPasswordKey(accountID: account.id))
        accounts.removeAll { $0.id == account.id }
        saveAccounts()
    }

    func enableDemoMode() {
        DemoService.shared.reset()
        for demo in DemoService.demoAccounts()
        where !accounts.contains(where: { $0.email == demo.email }) {
            accounts.append(demo)
        }
        saveAccounts()
    }

    func disableDemoMode() {
        accounts.removeAll { $0.isDemo }
        saveAccounts()
    }

    // MARK: - Cleaning

    func service(for account: MailAccount) -> MailService {
        if account.isDemo { return DemoService.shared }
        switch (account.provider, account.authMethod) {
        case (.gmail, .oauth): return GmailService()
        case (.outlook, .oauth): return OutlookService()
        case (.gmail, .imapAppPassword): return imapService(.gmail)
        case (.icloud, _): return imapService(.icloud)
        default: return DemoService.shared
        }
    }

    private func imapService(_ provider: Provider) -> IMAPService {
        if let existing = imapServices[provider] { return existing }
        let created = IMAPService(provider: provider)
        imapServices[provider] = created
        return created
    }

    /// One tap: scan every linked account, trash clear scams, leave the
    /// rest. One account failing never blocks the others.
    func cleanAll() async {
        guard !isCleaning, !accounts.isEmpty else { return }
        isCleaning = true
        cleaningStatus = "Starting..."
        defer {
            isCleaning = false
            cleaningAccountEmail = nil
            cleaningStatus = ""
        }

        let profileProblems = await completePendingProfiles()
        let engine = RulesEngine(allowlist: Set(allowlist.map { $0.lowercased() }))
        var run = CleanRun()

        run.results.append(contentsOf: profileProblems)
        var cancelled = false
        for account in accounts {
            if cancelled || Task.isCancelled { break }
            cleaningAccountEmail = account.email
            cleaningStatus = "Scanning \(account.displayName)..."
            var result = AccountCleanResult(
                accountID: account.id,
                accountEmail: account.email.isEmpty
                    ? account.displayName : account.email,
                providerRaw: account.provider.rawValue)
            let service = service(for: account)
            if account.needsProfile == true {
                // completePendingProfiles may already have reported
                // this placeholder (notConfigured / removed): one
                // result per account, never a blank-email double.
                if !profileProblems.contains(where: { $0.accountID == account.id }) {
                    result.error = "Sign-in saved, profile setup still pending. Check your connection and run Clean again."
                    run.results.append(result)
                }
                continue
            }
            do {
                let headers = try await service.fetchHeaders(account: account, scanDays: scanDays)
                result.scanned = headers.count
                // Classify off the main thread: a thousand headers
                // of phrase matching must not freeze the UI.
                let verdicts = await Task.detached(priority: .userInitiated) {
                    headers.map { engine.classify($0) }
                }.value
                // Trash failures are surfaced by kind, and the account
                // stops instead of hammering: sign-in problems and
                // rate limits will fail every remaining message the
                // same way, and repeated network failures mean the
                // connection is gone.
                var trashFailures = 0
                var consecutiveNetworkFailures = 0
                var stopReason: String?
                for (header, verdict) in zip(headers, verdicts) {
                    if stopReason != nil { break }
                    if Task.isCancelled {
                        cancelled = true
                        stopReason = "Clean was cancelled."
                        break
                    }
                    switch verdict {
                    case .trash(let category, _):
                        cleaningStatus = "Trashing scam mail in \(account.displayName)..."
                        do {
                            let moved = try await service.trash(
                                account: account, message: header)
                            consecutiveNetworkFailures = 0
                            if moved {
                                result.trashed.append(ResultItem(
                                    sender: header.senderDisplay,
                                    senderEmail: header.fromEmail,
                                    subject: header.subject,
                                    category: category,
                                    folder: header.folder))
                            } else {
                                result.alreadyMoved =
                                    (result.alreadyMoved ?? 0) + 1
                            }
                        } catch let error as MailSweepError {
                            trashFailures += 1
                            switch error {
                            case .unauthorized, .reauthRequired, .authFailed:
                                stopReason = "Sign-in needs attention: " +
                                    (error.errorDescription ?? "please sign in again.")
                            case .rateLimited:
                                stopReason = error.errorDescription
                            case .network:
                                consecutiveNetworkFailures += 1
                                if consecutiveNetworkFailures >= 3 {
                                    stopReason = "Connection problems: " +
                                        (error.errorDescription ?? "network error.")
                                }
                            case .message, .notConfigured:
                                // Folder problems (missing Trash,
                                // UIDVALIDITY changed) fail every
                                // remaining message the same way.
                                stopReason = error.errorDescription
                            default:
                                if stopReason == nil {
                                    stopReason = error.errorDescription
                                }
                            }
                        } catch is CancellationError {
                            cancelled = true
                            stopReason = "Clean was cancelled."
                        } catch {
                            trashFailures += 1
                            if stopReason == nil {
                                stopReason = error.localizedDescription
                            }
                        }
                    case .borderline(let reason):
                        result.borderline.append(ResultItem(
                            sender: header.senderDisplay,
                            senderEmail: header.fromEmail,
                            subject: header.subject,
                            category: reason,
                            folder: header.folder))
                    case .keep:
                        break
                    }
                }
                if let stopReason = stopReason {
                    result.error = stopReason +
                        " Stopped this account; \(trashFailures) message(s) could not be moved to trash."
                } else if trashFailures > 0 {
                    result.error = "\(trashFailures) message(s) could not be moved to trash."
                }
                if !cancelled,
                   let index = accounts.firstIndex(where: { $0.id == account.id }) {
                    accounts[index].lastCleanedAt = Date()
                    accounts[index].lastTrashedCount = result.trashed.count
                }
            } catch is CancellationError {
                cancelled = true
                result.error = "Clean was cancelled."
            } catch {
                result.error = error.localizedDescription
            }
            if let imap = service as? IMAPService {
                await imap.disconnect()
            }
            run.results.append(result)
        }

        saveAccounts()
        lastRun = run
        activity.insert(run, at: 0)
        if activity.count > 100 { activity = Array(activity.prefix(100)) }
        saveActivity()
        showResults = true
    }

    // MARK: - Persistence

    private func loadAccounts() {
        guard let data = UserDefaults.standard.data(forKey: "accounts"),
              let decoded = try? JSONDecoder().decode([MailAccount].self, from: data)
        else { return }
        accounts = decoded
    }

    private func saveAccounts() {
        if let data = try? JSONEncoder().encode(accounts) {
            UserDefaults.standard.set(data, forKey: "accounts")
        }
    }

    private var activityURL: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("activity.json")
    }

    private func loadActivity() {
        guard let data = try? Data(contentsOf: activityURL),
              let decoded = try? JSONDecoder().decode([CleanRun].self, from: data)
        else { return }
        activity = decoded
        lastRun = decoded.first
    }

    private func saveActivity() {
        if let data = try? JSONEncoder().encode(activity) {
            try? data.write(to: activityURL, options: .atomic)
        }
    }

    func clearActivity() {
        activity = []
        lastRun = nil
        saveActivity()
    }

    /// Exact-address exemption from the results list. Wins over
    /// every rule, including on personal and Hide My Email domains.
    func neverTrash(senderEmail: String) {
        let email = senderEmail.lowercased()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard email.contains("@"), !allowlist.contains(email) else { return }
        allowlist.append(email)
        allowlist.sort()
    }

    func resetAllowlist() {
        allowlist = RulesEngine.defaultAllowlist
    }
}
