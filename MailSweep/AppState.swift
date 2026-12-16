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
            if defaults.bool(forKey: "allowlistMerged102") {
                allowlist = saved
            } else {
                allowlist = Array(Set(saved).union(RulesEngine.defaultAllowlist)).sorted()
                defaults.set(true, forKey: "allowlistMerged102")
            }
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

        let email: String
        let displayName: String
        if provider == .gmail {
            email = try await GmailService().profileEmail(accessToken: tokens.accessToken)
            displayName = email
        } else {
            let profile = try await OutlookService().profileEmail(accessToken: tokens.accessToken)
            email = profile.email
            displayName = profile.name
        }

        if accounts.contains(where: {
            $0.provider == provider && $0.email.lowercased() == email.lowercased()
        }) {
            throw MailSweepError.message("\(email) is already linked.")
        }

        let account = MailAccount(provider: provider, authMethod: .oauth,
                                  email: email, displayName: displayName)
        guard tokens.save(accountID: account.id) else {
            throw MailSweepError.authFailed(
                "Could not save the sign-in to Keychain. Unlock your iPhone and try again.")
        }
        accounts.append(account)
        saveAccounts()
    }

    /// Alternative flow: email + app password over IMAP (Gmail and iCloud).
    func connectIMAP(provider: Provider, email: String, appPassword: String) async throws {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPassword = appPassword.replacingOccurrences(of: " ", with: "")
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

        let engine = RulesEngine(allowlist: Set(allowlist.map { $0.lowercased() }))
        var run = CleanRun()

        for account in accounts {
            cleaningAccountEmail = account.email
            cleaningStatus = "Scanning \(account.displayName)..."
            var result = AccountCleanResult(accountEmail: account.email,
                                            providerRaw: account.provider.rawValue)
            let service = service(for: account)
            do {
                let headers = try await service.fetchHeaders(account: account, scanDays: scanDays)
                result.scanned = headers.count
                var trashFailures = 0
                for header in headers {
                    switch engine.classify(header) {
                    case .trash(let category, _):
                        cleaningStatus = "Trashing scam mail in \(account.displayName)..."
                        do {
                            try await service.trash(account: account, message: header)
                            result.trashed.append(ResultItem(
                                sender: header.senderDisplay,
                                subject: header.subject,
                                category: category,
                                folder: header.folder))
                        } catch {
                            trashFailures += 1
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
                if trashFailures > 0 {
                    result.error = "\(trashFailures) message(s) could not be moved to trash."
                }
                if let index = accounts.firstIndex(where: { $0.id == account.id }) {
                    accounts[index].lastCleanedAt = Date()
                    accounts[index].lastTrashedCount = result.trashed.count
                }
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
