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

    init() {
        let defaults = UserDefaults.standard
        if defaults.object(forKey: "scanDays") != nil {
            scanDays = defaults.integer(forKey: "scanDays")
        }
        if let saved = defaults.stringArray(forKey: "allowlist"), !saved.isEmpty {
            // One-time merge of new safety defaults on upgrade, so an
            // allowlist saved by an older version gains newly protected
            // domains. User removals after this merge stick.
            if defaults.bool(forKey: "allowlistMerged104") {
                allowlist = saved
            } else {
                allowlist = Array(Set(saved).union(RulesEngine.defaultAllowlist)).sorted()
                defaults.set(true, forKey: "allowlistMerged104")
            }
        } else {
            // Fresh install already has current defaults; mark the
            // merge done so later user removals stick.
            defaults.set(true, forKey: "allowlistMerged104")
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
            throw MailSweepError.authFailed(
                "Could not save the sign-in to Keychain. Unlock your iPhone and try again.")
        }
        do {
            let profile = try await Self.fetchProfile(
                provider: provider, oauthProvider: oauthProvider,
                accountID: account.id)
            if accounts.contains(where: {
                $0.provider == provider &&
                $0.email.lowercased() == profile.email.lowercased()
            }) {
                OAuthTokens.delete(accountID: account.id)
                throw MailSweepError.message("\(profile.email) is already linked.")
            }
            account.email = profile.email
            account.displayName = profile.name
        } catch let error as MailSweepError {
            if case .message(let text) = error, text.contains("already linked") {
                throw error
            }
            // Profile fetch failed after a completed sign-in: keep the
            // saved tokens and a placeholder account flagged
            // needsProfile. It completes automatically before the
            // next Clean, with no re-sign-in.
            account.displayName = "Finishing sign-in"
            account.needsProfile = true
            accounts.append(account)
            saveAccounts()
            throw MailSweepError.message(
                "Signed in, but fetching your profile failed. Your sign-in is saved; MailSweep will finish setup automatically before the next Clean.")
        }
        accounts.append(account)
        saveAccounts()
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
    func completePendingProfiles() async {
        for index in accounts.indices where accounts[index].needsProfile == true {
            let account = accounts[index]
            let oauthProvider: OAuthProvider =
                account.provider == .gmail ? .google : .microsoft
            if let profile = try? await Self.fetchProfile(
                provider: account.provider, oauthProvider: oauthProvider,
                accountID: account.id) {
                accounts[index].email = profile.email
                accounts[index].displayName = profile.name
                accounts[index].needsProfile = nil
                saveAccounts()
            }
        }
    }

    /// One retry for transient profile-fetch failures right after a
    /// successful sign-in.
    private static func retryOnce<T>(_ operation: () async throws -> T) async throws -> T {
        do {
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
        case (.gmail, .imapAppPassword): return IMAPService(provider: .gmail)
        case (.icloud, _): return IMAPService(provider: .icloud)
        default: return DemoService.shared
        }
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

        await completePendingProfiles()
        let engine = RulesEngine(allowlist: Set(allowlist.map { $0.lowercased() }))
        var run = CleanRun()

        for account in accounts {
            cleaningAccountEmail = account.email
            cleaningStatus = "Scanning \(account.displayName)..."
            var result = AccountCleanResult(accountEmail: account.email,
                                            providerRaw: account.provider.rawValue)
            let service = service(for: account)
            if account.needsProfile == true {
                result.error = "Sign-in saved, profile setup still pending. Check your connection and run Clean again."
                run.results.append(result)
                continue
            }
            do {
                let headers = try await service.fetchHeaders(account: account, scanDays: scanDays)
                result.scanned = headers.count
                // Trash failures are surfaced by kind, and the account
                // stops instead of hammering: sign-in problems and
                // rate limits will fail every remaining message the
                // same way, and repeated network failures mean the
                // connection is gone.
                var trashFailures = 0
                var consecutiveNetworkFailures = 0
                var stopReason: String?
                for header in headers {
                    if stopReason != nil { break }
                    switch engine.classify(header) {
                    case .trash(let category, _):
                        cleaningStatus = "Trashing scam mail in \(account.displayName)..."
                        do {
                            try await service.trash(account: account, message: header)
                            consecutiveNetworkFailures = 0
                            result.trashed.append(ResultItem(
                                sender: header.senderDisplay,
                                subject: header.subject,
                                category: category,
                                folder: header.folder))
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
                            trashFailures += 1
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
                if let index = accounts.firstIndex(where: { $0.id == account.id }) {
                    accounts[index].lastCleanedAt = Date()
                    accounts[index].lastTrashedCount = result.trashed.count
                }
            } catch is CancellationError {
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

    func resetAllowlist() {
        allowlist = RulesEngine.defaultAllowlist
    }
}
