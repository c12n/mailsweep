import Foundation

/// Built-in demo mailboxes with realistic sample messages, so the full
/// Clean flow can be tried without linking a real account.
/// Trashing in demo mode only removes the sample from the demo list.
final class DemoService: MailService {
    static let shared = DemoService()

    private var trashedIDs: Set<String> = []

    func reset() { trashedIDs = [] }

    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        try await Task.sleep(nanoseconds: 600_000_000)
        return Self.samples(for: account)
            .filter { !trashedIDs.contains($0.id) }
    }

    func trash(account: MailAccount, message: MessageHeader) async throws {
        try await Task.sleep(nanoseconds: 120_000_000)
        trashedIDs.insert(message.id)
    }

    static func demoAccounts() -> [MailAccount] {
        [
            MailAccount(provider: .demo, authMethod: .demo,
                        email: "demo@gmail.example", displayName: "Demo Gmail"),
            MailAccount(provider: .demo, authMethod: .demo,
                        email: "demo@outlook.example", displayName: "Demo Outlook"),
            MailAccount(provider: .demo, authMethod: .demo,
                        email: "demo@icloud.example", displayName: "Demo iCloud")
        ]
    }

    static func samplesForSelfTest(account: MailAccount) -> [MessageHeader] {
        samples(for: account)
    }

    private static func samples(for account: MailAccount) -> [MessageHeader] {
        let all: [(name: String, email: String, subject: String, folder: String)]
        switch account.displayName {
        case "Demo Outlook":
            all = [
                ("Riviera Spin", "offers@mintpigeon.ink",
                 "Your $500 welcome offer is waiting", "Junk"),
                ("Cloud Support", "alert@zenithdesk.sbs",
                 "Storage blocked: payment failed, photos will be deleted", "Junk"),
                ("Sun Life", "kit@ironharbor.ink",
                 "Your free Medicare kit is ready to claim", "Junk"),
                ("KOHO", "team@support.koho.ca",
                 "Update of KOHO's Cardholder Agreement", "Junk"),
                ("Bandcamp", "noreply@bandcamp.com",
                 "This Friday: one more Bandcamp Friday", "Junk"),
                ("Kraken", "noreply@kraken.com",
                 "Here's your November statement from Kraken", "Inbox"),
                ("Front Gate Tickets", "livemusic@frontgatetickets.com",
                 "Big Valley Jamboree: The Ultimate Gift for $20", "Inbox"),
                ("Patreon", "no-reply@patreon.com",
                 "Your payment was declined", "Inbox"),
                ("Workday", "no-reply@workday.com",
                 "Verify your account", "Inbox"),
                ("American Express", "offers@americanexpress.com",
                 "Your welcome offer details are inside", "Inbox"),
                ("eBay", "ebay@ebay.ca",
                 "You've won the auction", "Inbox")
            ]
        case "Demo iCloud":
            all = [
                ("Rumble", "noreply@rumble.com",
                 "New video from a channel you follow", "Inbox"),
                ("Rumble Inc.", "ir@rumble.com",
                 "Rumble reports third quarter results", "Inbox"),
                ("Winter Safety Kit", "lPVKfYLf@ipclsbgus.us",
                 "Your CAA Winter Safety Kit is waiting!", "Junk"),
                ("Apple", "no_reply@email.apple.com",
                 "Your receipt from Apple", "Inbox"),
                ("Starlink", "no-reply@starlink.com",
                 "Get 50% off Starlink Residential for 6 months", "Junk"),
                ("Literary Circle", "office@literarycircle.example.org",
                 "Circle Reading Log for this week", "Junk"),
                ("Sarah Trumble", "sarah.trumble@gmail.com",
                 "Photos from the weekend", "Inbox")
            ]
        default: // Demo Gmail
            all = [
                ("Spinrise VIP", "vip@lemonriver.xyz",
                 "ACCESS INACTIVE: claim your free spins", "Spam"),
                ("Cloud Storage", "nooreply@bkxncrszshz.us",
                 "Storage Renewal Failed. Update Payment Or Lose Data", "Spam"),
                ("Sobeys Rewards", "prize@roventas.sbs",
                 "You've won a steak sampler, claim your prize", "Spam"),
                ("McAfee Protection", "renew@driftwoodlab.sbs",
                 "Your McAfee subscription renewal failed", "Spam"),
                ("Gift Wrap Desk", "hello@purelygoods.sbs",
                 "Your holiday match gift is waiting", "Spam"),
                ("Javier", "griffo@colegiochilenorte.cl",
                 "Re: Chess tournament registration", "Inbox"),
                ("Twitch", "no-reply@twitch.tv",
                 "Xisuma is live!", "Spam"),
                ("Amazon.ca", "store-news@amazon.ca",
                 "We found something you might like", "Inbox"),
                ("PC Financial", "info@account.pcfinancial.ca",
                 "Your PC Financial Mastercard statement is now available", "Inbox"),
                ("GitHub", "notifications@github.com",
                 "[Provenance-Emu/Provenance] Pre-release alpha build", "Inbox"),
                ("Songkick", "emails@songkick.com",
                 "Just announced: Pete & Bas", "Inbox"),
                ("Daily Operations", "ilioi.daniel@cnsm.ro",
                 "Daily Operations Report", "Spam"),
                ("Neighbourhood Bakery", "hello@neighbourhoodbakery.example",
                 "Weekend sourdough pre-orders are open", "Inbox"),
                ("Canada Revenue Agency", "no-reply@cra-arc.gc.ca",
                 "Your notice of assessment is available", "Inbox"),
                ("Craig Thompson", "craig.thompson@gmail.com",
                 "Lunch on Friday?", "Inbox"),
                ("Crave", "offers@crave.ca",
                 "New shows added this week", "Inbox"),
                ("LinkedIn Job Alerts", "jobalerts-noreply@linkedin.com",
                 "Apple is hiring: job alert for you", "Inbox"),
                ("CIBC", "alerts@cibc.com",
                 "Purchase alert: card used at a grocery store", "Inbox")
            ]
        }
        return all.enumerated().map { index, item in
            MessageHeader(
                id: "demo-\(account.displayName)-\(index)",
                accountID: account.id,
                folder: item.folder, folderKey: item.folder,
                fromName: item.name, fromEmail: item.email,
                subject: item.subject,
                date: Date().addingTimeInterval(-Double(index + 1) * 3600))
        }
    }
}


/// False-positive regression tests from the 1.0.1 external review.
/// Every legitimate case must NOT be trashed; every scam case must be.
/// Run with the -selfTest launch argument; results print to the console
/// and are written to Documents/selftest.txt.
enum RulesSelfTest {
    struct Case {
        var name: String
        var email: String
        var subject: String
        var expectTrash: Bool
    }

    static let cases: [Case] = [
        // Legitimate mail that 1.0.0 could trash. None may be trashed.
        Case(name: "Canada Revenue Agency", email: "no-reply@cra-arc.gc.ca",
             subject: "Your notice of assessment is available", expectTrash: false),
        Case(name: "CRA", email: "donotreply@cra-arc.gc.ca",
             subject: "CRA account alert: new mail", expectTrash: false),
        Case(name: "Craig Thompson", email: "craig.thompson@gmail.com",
             subject: "Lunch on Friday?", expectTrash: false),
        Case(name: "Crave", email: "offers@crave.ca",
             subject: "Minecraft movie and new shows this week", expectTrash: false),
        Case(name: "LinkedIn Job Alerts", email: "jobalerts-noreply@linkedin.com",
             subject: "Apple is hiring: job alert for you", expectTrash: false),
        Case(name: "CIBC", email: "alerts@cibc.com",
             subject: "Purchase alert: card used at a grocery store", expectTrash: false),
        Case(name: "Patreon", email: "no-reply@patreon.com",
             subject: "Your payment was declined", expectTrash: false),
        Case(name: "Workday", email: "no-reply@workday.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "American Express", email: "offers@americanexpress.com",
             subject: "Your welcome offer details are inside", expectTrash: false),
        Case(name: "eBay", email: "ebay@ebay.ca",
             subject: "You've won the auction", expectTrash: false),
        Case(name: "Sarah Trumble", email: "sarah.trumble@gmail.com",
             subject: "Photos from the weekend", expectTrash: false),
        Case(name: "RumbleFish Games", email: "news@rumblefish.example.com",
             subject: "Our new game is out", expectTrash: false),
        Case(name: "Chess.com", email: "news@chess.com",
             subject: "Your weekly chess puzzle", expectTrash: false),
        Case(name: "Chess.com", email: "events@chess.com",
             subject: "Chess tournament this Saturday", expectTrash: false),
        // Keyword or brand alone from an unknown normal domain:
        // borderline at worst, never trash.
        Case(name: "Billing", email: "billing@somecompany.example.com",
             subject: "Payment declined", expectTrash: false),
        Case(name: "Support", email: "support@somecompany.example.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Rewards", email: "rewards@somecompany.example.com",
             subject: "Your welcome offer", expectTrash: false),
        Case(name: "Cloud", email: "hello@somecompany.example.com",
             subject: "Cloud storage tips", expectTrash: false),
        Case(name: "Apple", email: "news@somecompany.example.com",
             subject: "Apple alert: new products", expectTrash: false),
        Case(name: "Neighbour", email: "bob@shaw.ca",
             subject: "Re: Fence repair", expectTrash: false),
        Case(name: "Someone", email: "person@yahoo.ca",
             subject: "Payment declined at the store lol", expectTrash: false),
        // Fake Re: on a throwaway TLD alone is not enough.
        Case(name: "John Smith", email: "john@somecompany.store",
             subject: "Re: Invoice", expectTrash: false),
        // Clear scams: must be trashed.
        Case(name: "Spinrise VIP", email: "vip@lemonriver.xyz",
             subject: "ACCESS INACTIVE: claim your free spins", expectTrash: true),
        Case(name: "Cloud Storage", email: "nooreply@bkxncrszshz.us",
             subject: "Storage Renewal Failed. Update Payment Or Lose Data",
             expectTrash: true),
        Case(name: "Sobeys Rewards", email: "prize@roventas.sbs",
             subject: "You've won a steak sampler, claim your prize", expectTrash: true),
        Case(name: "McAfee Protection", email: "renew@driftwoodlab.sbs",
             subject: "Your McAfee subscription renewal failed", expectTrash: true),
        Case(name: "Riviera Spin", email: "offers@mintpigeon.ink",
             subject: "Your $500 welcome offer is waiting", expectTrash: true),
        Case(name: "Cloud Support", email: "alert@zenithdesk.sbs",
             subject: "Storage blocked: payment failed, photos will be deleted",
             expectTrash: true),
        Case(name: "Sun Life", email: "kit@ironharbor.ink",
             subject: "Your free Medicare kit is ready to claim", expectTrash: true),
        Case(name: "Winter Safety Kit", email: "lPVKfYLf@ipclsbgus.us",
             subject: "Your CAA Winter Safety Kit is waiting!", expectTrash: true),
        Case(name: "Rumble", email: "noreply@rumble.com",
             subject: "New video from a channel you follow", expectTrash: true),
        Case(name: "Rumble", email: "quiet-river-42@icloud.com",
             subject: "New video from a channel you follow", expectTrash: true),
        Case(name: "Javier", email: "griffo@colegiochilenorte.cl",
             subject: "Re: Chess tournament registration", expectTrash: true),
        Case(name: "CIBC", email: "cibc-alerts@gmail.com",
             subject: "Purchase alert: verify now", expectTrash: true),
        Case(name: "Apple Support", email: "support@apple-verify-login.com",
             subject: "Your account is locked", expectTrash: true),
        Case(name: "Billing", email: "xyz.32.125901@somehost.example.com",
             subject: "Re: Your invoice", expectTrash: true)
    ]

    /// Returns failure descriptions; empty means all passed.
    static func run() -> [String] {
        let engine = RulesEngine(allowlist: Set(RulesEngine.defaultAllowlist))
        var failures: [String] = []
        for testCase in cases {
            let header = MessageHeader(
                id: "selftest", accountID: UUID(), folder: "Inbox",
                folderKey: "Inbox", fromName: testCase.name,
                fromEmail: testCase.email, subject: testCase.subject,
                date: nil)
            let verdict = engine.classify(header)
            let trashed: Bool
            if case .trash = verdict { trashed = true } else { trashed = false }
            if trashed != testCase.expectTrash {
                failures.append(
                    "\(testCase.name) <\(testCase.email)> \"\(testCase.subject)\": " +
                    "expected trash=\(testCase.expectTrash), got \(verdict)")
            }
        }
        // Demo mailboxes: known scams trashed, known legit kept.
        for account in DemoService.demoAccounts() {
            for header in DemoService.samplesForSelfTest(account: account) {
                let verdict = engine.classify(header)
                let isTrash: Bool
                if case .trash = verdict { isTrash = true } else { isTrash = false }
                let legitSenders = ["twitch.tv", "amazon.ca", "pcfinancial.ca",
                                    "github.com", "songkick.com", "koho.ca",
                                    "bandcamp.com", "kraken.com",
                                    "frontgatetickets.com", "apple.com",
                                    "starlink.com", "cra-arc.gc.ca",
                                    "gmail.com", "crave.ca", "linkedin.com",
                                    "cibc.com", "patreon.com", "workday.com",
                                    "americanexpress.com", "ebay.ca"]
                let domain = RulesEngine.domain(of: header.fromEmail)
                if legitSenders.contains(domain) && isTrash {
                    failures.append("Demo legit trashed: \(header.senderDisplay) \(header.subject)")
                }
            }
        }
        return failures
    }
}
