import Foundation

/// Built-in demo mailboxes with realistic sample messages, so the full
/// Clean flow can be tried without linking a real account.
/// Trashing in demo mode only removes the sample from the demo list.
final class DemoService: MailService {
    static let shared = DemoService()

    // Demo accounts can clean concurrently; guard the set.
    private let lock = NSLock()
    private var trashedIDs: Set<String> = []

    func reset() {
        lock.lock(); defer { lock.unlock() }
        trashedIDs = []
    }

    func fetchHeaders(account: MailAccount, scanDays: Int) async throws -> [MessageHeader] {
        try await Task.sleep(nanoseconds: 600_000_000)
        lock.lock()
        let trashed = trashedIDs
        lock.unlock()
        return Self.samples(for: account)
            .filter { !trashed.contains($0.id) }
    }

    func trash(account: MailAccount, message: MessageHeader) async throws -> Bool {
        guard message.accountID == account.id else {
            throw MailSweepError.message(
                "Message belongs to a different account; nothing was moved.")
        }
        try await Task.sleep(nanoseconds: 120_000_000)
        lock.lock()
        trashedIDs.insert(message.id)
        lock.unlock()
        return true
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
             subject: "Re: Your invoice", expectTrash: true),
        // Round 2 review (DeepSeek + Gemini): overlapping phrases,
        // Hide My Email, look-alike substrings, gibberish domains.
        Case(name: "TD Bank", email: "alerts@td.com",
             subject: "Your one-time password is 123456", expectTrash: false),
        Case(name: "Some Bank", email: "alerts@somebank.example.com",
             subject: "Your one-time password for sign-in", expectTrash: false),
        Case(name: "Some Bank", email: "alerts@somebank.example.com",
             subject: "Storage renewal failed", expectTrash: false),
        Case(name: "Cloud Co", email: "hello@cloudco.example.com",
             subject: "Your photos and videos will be deleted tonight",
             expectTrash: false),
        Case(name: "Outfitter", email: "news@outfitter.example.com",
             subject: "Winter roadside kit sale", expectTrash: false),
        Case(name: "Walmart", email: "offers@walmart.com",
             subject: "Act now: sale ends within 24 hours", expectTrash: false),
        Case(name: "Store", email: "offers@somestore.example.com",
             subject: "Act now: sale ends within 24 hours", expectTrash: false),
        Case(name: "pCloud", email: "no-reply@pcloud.com",
             subject: "Cloud storage full: upgrade or delete files",
             expectTrash: false),
        Case(name: "Amazon.ca", email: "quiet-river-42@icloud.com",
             subject: "Your order has shipped", expectTrash: false),
        Case(name: "PayPal", email: "quiet-river-42@icloud.com",
             subject: "Receipt for your payment", expectTrash: false),
        Case(name: "Netflix", email: "quiet-river-42@me.com",
             subject: "New on Netflix this week", expectTrash: false),
        Case(name: "Apple", email: "quiet-river-42@icloud.com",
             subject: "Your receipt from Apple", expectTrash: false),
        Case(name: "Apple Smith", email: "apple.smith@gmail.com",
             subject: "Dinner on Saturday?", expectTrash: false),
        Case(name: "Hudson's Bay", email: "offers@thebay.com",
             subject: "Re: Your order update", expectTrash: false),
        Case(name: "Thunder Bay News", email: "news@thunderbay.ca",
             subject: "Re: Council meeting recap", expectTrash: false),
        Case(name: "Interactive Brokers", email: "alerts@interactivebrokers.ca",
             subject: "Interac transfer received", expectTrash: false),
        Case(name: "Applebee's", email: "offers@applebees.com",
             subject: "Half-price appetizers tonight", expectTrash: false),
        Case(name: "Norton Rose Fulbright", email: "news@nortonrosefulbright.com",
             subject: "Legal update: privacy law", expectTrash: false),
        Case(name: "Seattle Kraken", email: "tickets@seattlekraken.com",
             subject: "Your tickets for Friday", expectTrash: false),
        Case(name: "GitKraken", email: "news@gitkraken.com",
             subject: "GitKraken 10 is out", expectTrash: false),
        Case(name: "Chess Club", email: "hello@googlegroups.com",
             subject: "Re: Friday games", expectTrash: false),
        Case(name: "Mom", email: "mom@googlemail.com",
             subject: "Re: Sunday dinner", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.ca",
             subject: "You sent a payment", expectTrash: false),
        Case(name: "Amazon.co.uk", email: "dispatch@amazon.co.uk",
             subject: "Your order has been dispatched", expectTrash: false),
        Case(name: "Sobeys", email: "offers@sobeys.ca",
             subject: "Weekly flyer is here", expectTrash: false),
        Case(name: "Shop", email: "orders@myshopify.com",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "Skyscanner", email: "alerts@skyscanner.com",
             subject: "Re: Price alert for your flight", expectTrash: false),
        Case(name: "Gymshark", email: "news@gymshark.com",
             subject: "New drop is live", expectTrash: false),
        Case(name: "Chrysler", email: "news@chrysler.com",
             subject: "Re: Your service appointment", expectTrash: false),
        Case(name: "Zoom", email: "no-reply@zoom.us",
             subject: "Re: Meeting recording is ready", expectTrash: false),
        Case(name: "Rogers", email: "billing@rogers.com",
             subject: "Payment failed: please update your card",
             expectTrash: false),
        Case(name: "Rumble Boxing", email: "studio@rumbleboxing.example.com",
             subject: "Class schedule this week", expectTrash: false),
        Case(name: "Rumble Boxing", email: "quiet-river-42@icloud.com",
             subject: "Class schedule this week", expectTrash: false),
        Case(name: "Royal Rumble", email: "news@wwe.example.com",
             subject: "Royal Rumble tickets on sale", expectTrash: false),
        Case(name: "John Rumble", email: "john.rumble@gmail.com",
             subject: "Photos from the lake", expectTrash: false),
        Case(name: "Colegio San Jose", email: "office@colegiosanjose.cl",
             subject: "Chess tournament on Saturday", expectTrash: false),
        Case(name: "Scoala Gimnaziala", email: "office@scoala.example.ro",
             subject: "Daily Operations Report", expectTrash: false),
        Case(name: "Escola Municipal", email: "office@escola.example.br",
             subject: "Chess tournament registration", expectTrash: false),
        // Clear scams must still trash after round 2 hardening.
        Case(name: "Sun Life", email: "kit@ironharbor.ink",
             subject: "Your free Medicare kit is ready to claim", expectTrash: true),
        Case(name: "Apple Support", email: "support@apple-verify-login.com",
             subject: "Verify your account now", expectTrash: true),
        Case(name: "PayPal", email: "service@paypa1.com",
             subject: "Re: Your account", expectTrash: true),
        Case(name: "Rumble Inc", email: "quiet-river-42@icloud.com",
             subject: "Rumble reports quarterly results", expectTrash: true),
        // ChatGPT round: personal-domain randomness and ordinary TLDs.
        Case(name: "Account", email: "account.123456@gmail.com",
             subject: "Account locked", expectTrash: false),
        Case(name: "Billing", email: "billing@company.us",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Billing", email: "billing@company.biz",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Billing", email: "billing@company.pro",
             subject: "Payment failed", expectTrash: false),
        // Round 3 review (Gemini): edit-distance dictionary words on
        // registrable labels and subdomains, regional brand domains,
        // strong+generic OTP mail, transactional locals, CamelCase
        // surnames. None may be trashed.
        Case(name: "Oracle Cloud", email: "no-reply@cloud.oracle.com",
             subject: "Your cloud account is ready", expectTrash: false),
        Case(name: "Greenhouse", email: "no-reply@apply.greenhouse.io",
             subject: "Application received", expectTrash: false),
        Case(name: "Switch", email: "hello@switch.com",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "Patron", email: "news@patron.com",
             subject: "New tequila release", expectTrash: false),
        Case(name: "Interact", email: "hello@interact.com",
             subject: "Re: Meeting notes", expectTrash: false),
        Case(name: "Horton", email: "news@horton.com",
             subject: "Re: Your service visit", expectTrash: false),
        Case(name: "Morton", email: "news@morton.com",
             subject: "Salt coupons inside", expectTrash: false),
        Case(name: "Starling Bank", email: "hello@starling.com",
             subject: "Your statement is ready", expectTrash: false),
        Case(name: "CIBC", email: "alerts@cibc.ca",
             subject: "Purchase alert: card used", expectTrash: false),
        Case(name: "Scotiabank", email: "alerts@scotiabank.ca",
             subject: "Account alert", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.co.uk",
             subject: "You sent a payment", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.me",
             subject: "Payment received", expectTrash: false),
        Case(name: "Amazon.de", email: "dispatch@amazon.de",
             subject: "Your order has been dispatched", expectTrash: false),
        Case(name: "Amazon.fr", email: "dispatch@amazon.fr",
             subject: "Votre commande est expediee", expectTrash: false),
        Case(name: "eBay", email: "ebay@ebay.co.uk",
             subject: "You have won the auction", expectTrash: false),
        Case(name: "Google", email: "no-reply@google.ca",
             subject: "Security alert", expectTrash: false),
        Case(name: "Apple News", email: "news@apple.news",
             subject: "Top stories today", expectTrash: false),
        Case(name: "Microsoft", email: "account@microsoft.ca",
             subject: "Your subscription receipt", expectTrash: false),
        Case(name: "RBC", email: "alerts@rbcroyalbank.com",
             subject: "Account alert", expectTrash: false),
        Case(name: "Microsoft", email: "no-reply@microsoftonline.com",
             subject: "Your verification code is 123456", expectTrash: false),
        Case(name: "TD Insurance", email: "service@tdinsurance.com",
             subject: "Your policy documents", expectTrash: false),
        Case(name: "Air Canada", email: "confirm@aircanada.ca",
             subject: "Your booking confirmation", expectTrash: false),
        Case(name: "Some Bank", email: "alerts@somebank.example.com",
             subject: "Account locked: your verification code is 123456",
             expectTrash: false),
        Case(name: "Some Bank", email: "alerts@somebank.example.com",
             subject: "Password verification: verify your account",
             expectTrash: false),
        Case(name: "TD Bank", email: "quiet-river-42@icloud.com",
             subject: "Account locked: your verification code is 123456",
             expectTrash: false),
        Case(name: "Support", email: "ticket.123456@helpdesk.example.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "Support", email: "case.0012345@helpdesk.example.com",
             subject: "Re: Your case", expectTrash: false),
        Case(name: "Store", email: "reply.98765@store.example.com",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "Store", email: "order.123456@store.example.com",
             subject: "Re: Order update", expectTrash: false),
        Case(name: "J Schmidt", email: "JSchmidt@company.example.com",
             subject: "Re: Project update", expectTrash: false),
        Case(name: "M Schwartz", email: "MSchwartz@company.example.com",
             subject: "Re: Lunch tomorrow", expectTrash: false),
        Case(name: "Schmidt LLC", email: "hello@schmidtllc.com",
             subject: "Re: Your invoice", expectTrash: false),
        Case(name: "Shop", email: "orders@shop.example.co.uk",
             subject: "Re: Your order", expectTrash: false),
        // Clear scams must still trash after round 3 hardening.
        Case(name: "PayPal", email: "service@paypa1.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "Apple Support", email: "support@app1e.com",
             subject: "Your account is locked", expectTrash: true),
        Case(name: "Amazon", email: "dispatch@amaz0n.com",
             subject: "Payment failed", expectTrash: true),
        Case(name: "Microsoft", email: "account@microsofy.com",
             subject: "Account suspended", expectTrash: true),
        Case(name: "Spinrise VIP", email: "vip@lemonriver.xyz",
             subject: "ACCESS INACTIVE: claim your free spins", expectTrash: true),
        Case(name: "Billing", email: "xyz.32.125901@somehost.example.com",
             subject: "Re: Your invoice", expectTrash: true),
        // Round 4 review (DeepSeek): exact brand in a subdomain is not
        // look-alike evidence, brand display name aligned only via
        // free-mail/Hide My Email is not an automatic keep, throwaway
        // TLD plus one generic phrase needs a second signal, and a
        // numeric-suffix noreply OTP sender is legitimate.
        Case(name: "Stack Exchange", email: "noreply@apple.stackexchange.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Stack Exchange", email: "noreply@apple.stackexchange.com",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Amazon Jobs", email: "recruiting@amazon.jobs",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Amazon Jobs", email: "recruiting@amazon.jobs",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Google", email: "friend@gmail.com",
             subject: "Lunch on Friday?", expectTrash: false),
        Case(name: "Apple", email: "quiet-river-42@icloud.com",
             subject: "Your receipt from Apple", expectTrash: false),
        Case(name: "Billing", email: "billing@somecompany.xyz",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Support", email: "support@somecompany.top",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Credit Union", email: "noreply.123456@vancity.example.com",
             subject: "Your one-time password is 923018", expectTrash: false),
        // Clear scams must still trash after round 4 hardening.
        Case(name: "Apple Support", email: "support@apple-verify-login.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "PayPal", email: "service@secure-paypal.net",
             subject: "Verify your account", expectTrash: true),
        Case(name: "Google", email: "google.alerts@gmail.com",
             subject: "Account locked: storage renewal failed, claim your prize",
             expectTrash: true),
        Case(name: "Microsoft", email: "microsoft.support@hotmail.com",
             subject: "Account suspended: claim your prize",
             expectTrash: true),
        Case(name: "Apple", email: "quiet-river-42@icloud.com",
             subject: "Account suspended: claim your prize",
             expectTrash: true),
        Case(name: "Cloud Support", email: "alert@zenithdesk.sbs",
             subject: "Storage blocked: payment failed", expectTrash: true),
        Case(name: "McAfee Protection", email: "renew@driftwoodlab.sbs",
             subject: "Your McAfee subscription renewal failed",
             expectTrash: true),
        // Round 4 review (Gemini): brand registrable label on any
        // country TLD is aligned, SaaS tenant subdomains are real,
        // dictionary-adjacent names are not typosquats, password
        // verification plus account locked is legit unlock mail.
        Case(name: "American Express", email: "offers@americanexpress.ca",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Wealthsimple", email: "hello@wealthsimple.ca",
             subject: "Payment failed", expectTrash: false),
        Case(name: "TD Bank", email: "alerts@tdbank.ca",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@amazon.co.jp",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@amazon.com.au",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@amazon.es",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@amazon.it",
             subject: "Verify your account", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.com.au",
             subject: "Payment failed", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.de",
             subject: "Verify your account", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.fr",
             subject: "Payment failed", expectTrash: false),
        Case(name: "eBay", email: "ebay@ebay.com.au",
             subject: "Verify your account", expectTrash: false),
        Case(name: "eBay", email: "ebay@ebay.de",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Google", email: "no-reply@google.co.uk",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Apple", email: "no-reply@apple.co.uk",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Microsoft", email: "account@microsoft.co.uk",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Amex", email: "offers@aexp.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "CAA", email: "news@caasco.com",
             subject: "Payment failed", expectTrash: false),
        Case(name: "CAA", email: "news@ama.ab.ca",
             subject: "Verify your account", expectTrash: false),
        Case(name: "CAA", email: "news@bcaa.com",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Wealthsimple Support",
             email: "support@wealthsimple.zendesk.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "Kraken Support", email: "support@kraken.zendesk.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Apple", email: "no-reply@apple.myworkdayjobs.com",
             subject: "Application received", expectTrash: false),
        Case(name: "Apple", email: "no-reply@apple.greenhouse.io",
             subject: "Application received", expectTrash: false),
        Case(name: "Netflix", email: "no-reply@netflix.lever.co",
             subject: "Application received", expectTrash: false),
        Case(name: "Amazon", email: "no-reply@amazon.icims.com",
             subject: "Application received", expectTrash: false),
        Case(name: "QCloud", email: "hello@qcloud.com",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "NCloud", email: "hello@ncloud.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "A Cloud Guru", email: "hello@acloud.guru",
             subject: "Re: Your course", expectTrash: false),
        Case(name: "E-Cloud", email: "hello@e-cloud.com",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Gorton", email: "news@gorton.com",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "Starline", email: "hello@starline.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Raken", email: "hello@raken.com",
             subject: "Re: Your project", expectTrash: false),
        Case(name: "Embay", email: "hello@embay.com",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Samex", email: "hello@samex.com",
             subject: "Re: Your shipment", expectTrash: false),
        Case(name: "Workdays", email: "hello@workdays.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Some Bank", email: "alerts@somebank.example.com",
             subject: "Password verification: account locked, enter your code",
             expectTrash: false),
        Case(name: "TD Bank", email: "quiet-river-42@icloud.com",
             subject: "Password verification: account locked, enter your code",
             expectTrash: false),
        Case(name: "Support", email: "no-reply.12.3456@helpdesk.example.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "Help", email: "help.12345@company.example.com",
             subject: "Re: Your request", expectTrash: false),
        Case(name: "Info", email: "info.12345@company.example.com",
             subject: "Re: Your request", expectTrash: false),
        Case(name: "User", email: "user.12345@company.example.com",
             subject: "Re: Your request", expectTrash: false),
        Case(name: "Mail", email: "mail.12345@company.example.com",
             subject: "Re: Your request", expectTrash: false),
        Case(name: "Shop", email: "shop.12345@company.example.com",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "J McFlynn", email: "McFlynn@company.example.com",
             subject: "Re: Project update", expectTrash: false),
        Case(name: "J McGlynn", email: "McGlynn@company.example.com",
             subject: "Re: Project update", expectTrash: false),
        Case(name: "J McBryde", email: "McBryde@company.example.com",
             subject: "Re: Project update", expectTrash: false),
        // Throwaway TLD plus a generic OTP phrase is not enough.
        Case(name: "Accounting", email: "no-reply@accounting.ink",
             subject: "Your verification code is 123456",
             expectTrash: false),
        Case(name: "Some Business", email: "hello@somebusiness.xyz",
             subject: "Your one-time password is 123456",
             expectTrash: false),
        // Typosquats and throwaway brand registrations still trash.
        Case(name: "Apple Support", email: "support@appel.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "PayPal", email: "service@payapl.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "PayPal", email: "service@paypal.xyz",
             subject: "Verify your account", expectTrash: true),
        Case(name: "Amazon", email: "dispatch@arnazon.com",
             subject: "Payment failed", expectTrash: true),
        // Round 5 review (Gemini + DeepSeek): short-prefix locals,
        // hyphenated common-word brands, throwaway brand mention,
        // corporate-suffix locals, gTLD brand registrations,
        // personal-domain brand names.
        Case(name: "John", email: "john.12345@company.example.com",
             subject: "Verification code for the portal", expectTrash: false),
        Case(name: "Vendor", email: "inv-004512@vendor.example.com",
             subject: "Payment failed on invoice 4512", expectTrash: false),
        Case(name: "Billing", email: "pay-99881@billing.example.ca",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Credit Union", email: "otp-12345@creditunion.example.ca",
             subject: "Your one-time password is 123456", expectTrash: false),
        Case(name: "Service", email: "auth-12345@service.example.io",
             subject: "Password expires in 3 days", expectTrash: false),
        Case(name: "Clinic", email: "msg-98765@clinic.example.ca",
             subject: "Verification code for your visit", expectTrash: false),
        Case(name: "Red Apple Farm", email: "news@red-apple.ca",
             subject: "Re: Harvest weekend", expectTrash: false),
        Case(name: "Economic Outlook", email: "brief@economic-outlook.ca",
             subject: "Re: Quarterly forecast", expectTrash: false),
        Case(name: "Norton Healthcare", email: "care@norton-healthcare.org",
             subject: "Verify your account for the patient portal",
             expectTrash: false),
        Case(name: "My Workday Planner", email: "hello@my-workday.com",
             subject: "Re: Your schedule", expectTrash: false),
        Case(name: "Some Company", email: "billing@somecompany.xyz",
             subject: "Your PayPal payment was received", expectTrash: false),
        Case(name: "Some Company", email: "receipts@somecompany.top",
             subject: "Interac payment confirmation", expectTrash: false),
        Case(name: "Schmidt LLC", email: "schmidtllc@company.example.com",
             subject: "Payment failed on the retainer", expectTrash: false),
        Case(name: "Schwartz LLP", email: "schwartzllp@firm.example.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "CIBC", email: "cibc.friend@gmail.com",
             subject: "Dinner on Saturday?", expectTrash: false),
        Case(name: "TD Canada Trust", email: "alerts@tdcanadatrust.com",
             subject: "Account locked: sign in to review", expectTrash: false),
        Case(name: "Scotia OnLine", email: "alerts@scotiaonline.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Microsoft Office", email: "news@office.com",
             subject: "Your subscription renewal failed", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@mail.amazon.com.tr",
             subject: "Account locked: sign in to review", expectTrash: false),
        // Scams that must still trash after round 5.
        Case(name: "PayPal", email: "service@paypal.io",
             subject: "Verify your account", expectTrash: true),
        Case(name: "CIBC", email: "alerts@cibc.net",
             subject: "Verify your account", expectTrash: true),
        Case(name: "KOHO", email: "support@koho.shop",
             subject: "Account locked: verify now", expectTrash: true),
        Case(name: "Apple Support", email: "support@apple-verify.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "PayPal", email: "service@secure-paypal.net",
             subject: "Payment failed", expectTrash: true),
        Case(name: "CIBC Alerts", email: "cibc-alerts@gmail.com",
             subject: "Account alert: confirm now", expectTrash: true),
        // Round 6 review (Gemini + DeepSeek + Claude): consonant
        // transactional prefixes, underscore no-reply locals,
        // official secondary domains, hyphen-split labels, surname
        // hyphen domains, care/news display names, acronym locals,
        // name.number locals, Hide My Email relay decoding,
        // implausible country alignment, 4-letter typosquats.
        Case(name: "Clinic", email: "sms-12345@clinic.example.ca",
             subject: "Verification code for your visit", expectTrash: false),
        Case(name: "Merchant", email: "txn-004512@merchant.example.ca",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Utility", email: "svc-99881@utility.example.ca",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Company", email: "crm-12345@company.example.ca",
             subject: "Verification code", expectTrash: false),
        Case(name: "Courier", email: "pkg-54321@courier.example.ca",
             subject: "Payment failed", expectTrash: false),
        Case(name: "Support", email: "no_reply.12.3456@helpdesk.example.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "Support", email: "no.reply.12.3456@helpdesk.example.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "Support", email: "do_not_reply.12.3456@helpdesk.example.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal-communication.com",
             subject: "Payment failed", expectTrash: false),
        Case(name: "RBC", email: "alerts@royalbank.com",
             subject: "Account locked: sign in to review", expectTrash: false),
        Case(name: "Sun Life", email: "noreply@mysunlife.ca",
             subject: "Account locked: sign in to review", expectTrash: false),
        Case(name: "CAA Quebec", email: "news@caaquebec.com",
             subject: "Verify your account", expectTrash: false),
        Case(name: "CAA Niagara", email: "news@caaniagara.ca",
             subject: "Payment failed", expectTrash: false),
        Case(name: "CAA Atlantic", email: "news@caaatlantic.ca",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Star-Link Internet", email: "hello@star-link.com",
             subject: "Re: Your installation", expectTrash: false),
        Case(name: "Work-Day Planner", email: "hello@work-day.com",
             subject: "Re: Your schedule", expectTrash: false),
        Case(name: "Out-Look Magazine", email: "news@out-look.ca",
             subject: "Re: Your subscription", expectTrash: false),
        Case(name: "McAfee Law", email: "office@mcafee-law.com",
             subject: "Re: Your case", expectTrash: false),
        Case(name: "Koho Sushi", email: "hello@koho-sushi.ca",
             subject: "Re: Your reservation", expectTrash: false),
        Case(name: "Norton Care", email: "noreply@nortonhealthcare.org",
             subject: "Account locked: patient portal", expectTrash: false),
        Case(name: "Outlook News", email: "billing@outlooknews.ca",
             subject: "Account suspended: renew today", expectTrash: false),
        Case(name: "Aeroplan", email: "noreply@aeroplan.ca",
             subject: "Your Aeroplan points statement", expectTrash: false),
        Case(name: "Air Canada", email: "notification@notification.aircanada.ca",
             subject: "Booking confirmation Toronto to Los Angeles",
             expectTrash: false),
        Case(name: "CBC News", email: "CBCNews@news.example.ca",
             subject: "Re: Your letter to the editor", expectTrash: false),
        Case(name: "Jordan Lee", email: "jordan.lee.123456@company.example.com",
             subject: "Re: Project update", expectTrash: false),
        Case(name: "PayPal", email: "service_at_paypal_com_x9k2@icloud.com",
             subject: "Account locked: claim your prize", expectTrash: false),
        Case(name: "CIBC", email: "alerts@cibc.co.uk",
             subject: "Your statement is ready", expectTrash: false),
        // Scams that must still trash after round 6.
        Case(name: "CIBC", email: "alerts@c1bc.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "KOHO", email: "support@k0ho.ca",
             subject: "Account locked: verify now", expectTrash: true),
        Case(name: "CIBC", email: "alerts@cibc.co.uk",
             subject: "Account locked: claim your prize", expectTrash: true),
        Case(name: "PayPal", email: "service@paypal-secure.com",
             subject: "Verify your account", expectTrash: true),
        Case(name: "Billing", email: "xyz.32.125901@somehost.example.com",
             subject: "Re: Your invoice", expectTrash: true),
        // Claude round 6 confirmations: hyphenated trade businesses,
        // SaaS tenant, throwaway-TLD real businesses, restaurant
        // welcome offer.
        Case(name: "Norton Plumbing", email: "office@norton-plumbing.ca",
             subject: "Re: Your quote", expectTrash: false),
        Case(name: "Twitch Studio", email: "hello@twitch-studio.com",
             subject: "Re: Your booking", expectTrash: false),
        Case(name: "Starlink Installers", email: "crew@starlink-installers.ca",
             subject: "Re: Installation date", expectTrash: false),
        Case(name: "Patreon Support", email: "support@patreon.zendesk.com",
             subject: "Re: Your ticket", expectTrash: false),
        Case(name: "Mirror", email: "hello@mirror.xyz",
             subject: "Payment failed: update your card", expectTrash: false),
        Case(name: "Paragraph", email: "hello@paragraph.xyz",
             subject: "Verify your account", expectTrash: false),
        Case(name: "Bistro", email: "hello@bistro.rest",
             subject: "Welcome offer: 20% off this weekend",
             expectTrash: false),
        // Claude on 1.0.4: personal carrier domains, consonant
        // surnames, apostrophe pitch words, hyphenated surnames.
        Case(name: "Neighbour", email: "bob@telusplanet.net",
             subject: "Re: Fence repair", expectTrash: false),
        Case(name: "Neighbour", email: "bob@shaw.ca",
             subject: "Re: Fence repair", expectTrash: false),
        Case(name: "Charles Schwab", email: "schwab@firm.example.com",
             subject: "Re: Your portfolio", expectTrash: false),
        Case(name: "Apple Store Fan", email: "fan@somecompany.example.com",
             subject: "My Apple order won't arrive until Friday",
             expectTrash: false),
        Case(name: "Smith Norton Law", email: "reception@smith-norton.com",
             subject: "Re: Your appointment", expectTrash: false),
        Case(name: "Big Apple Pizza", email: "hello@big-apple-pizza.ca",
             subject: "Act now: two-for-one Tuesdays", expectTrash: false),
        Case(name: "CIBC", email: "someone@gmail.com",
             subject: "Dinner on Saturday?", expectTrash: false),
        // Round 8 (Claude final): regional brand stores, SaaS
        // tenants, surname domains, transactional locals.
        Case(name: "Amazon.ae", email: "dispatch@amazon.ae",
             subject: "Your order has shipped", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@amazon.sa",
             subject: "Payment declined: update your card", expectTrash: false),
        Case(name: "Amazon", email: "dispatch@amazon.eg",
             subject: "Re: Your order", expectTrash: false),
        Case(name: "Kraken Support", email: "support@kraken.freshdesk.com",
             subject: "Re: Account locked", expectTrash: false),
        Case(name: "Appel Law", email: "info@appel-law.com",
             subject: "Re: Your file", expectTrash: false),
        Case(name: "Norton Service", email: "office@norton-service.ca",
             subject: "Your furnace appointment is confirmed", expectTrash: false),
        Case(name: "Events", email: "rsvp-20241@venue.example.ca",
             subject: "Act now: early bird tickets", expectTrash: false),
        Case(name: "Marketing", email: "mktg-10045@shop.example.ca",
             subject: "Welcome offer inside", expectTrash: false),
        Case(name: "J Doe", email: "j.doe.2019.12345@example.ca",
             subject: "Re: Hello", expectTrash: false),
        Case(name: "Clinic", email: "780.555.1234@clinic.example.ca",
             subject: "Re: Your appointment", expectTrash: false),
        Case(name: "Mirror", email: "hello@mirror.xyz",
             subject: "Account locked: too many sign-in attempts", expectTrash: false),
        Case(name: "Paragraph", email: "hello@paragraph.xyz",
             subject: "Your account will be deleted in 30 days", expectTrash: false),
        Case(name: "PayPal", email: "service@paypal.io",
             subject: "Your order has shipped", expectTrash: false),
        // Scams that must still trash after round 8.
        Case(name: "PayPal", email: "service@paypal.us",
             subject: "Account locked: verify now", expectTrash: true),
        Case(name: "PayPal", email: "service@paypal.io",
             subject: "Verify your account", expectTrash: true),
        Case(name: "Spinrise", email: "promo@lemonriver.xyz",
             subject: "Free spins waiting: claim your casino bonus", expectTrash: true),
        // Round 9 review (ChatGPT): a generic OTP phrase plus a
        // mixed-case gibberish local part is real sign-in mail
        // shape, and a lone account threat from an ordinary hard
        // throwaway sender is borderline, not trash.
        Case(name: "Sign-in", email: "lPVKfYLf@somecompany.example.com",
             subject: "Your verification code is 123456", expectTrash: false),
        Case(name: "Sign-in", email: "xQzWkRtY@somecompany.example.ca",
             subject: "Your one-time password is 123456", expectTrash: false),
        Case(name: "Support", email: "support@somebusiness.ink",
             subject: "Account locked", expectTrash: false),
        Case(name: "Support", email: "hello@somebusiness.cfd",
             subject: "Account suspended", expectTrash: false),
        Case(name: "Cloud", email: "alert@somebusiness.sbs",
             subject: "Storage blocked", expectTrash: false),
        // Clear OTP and hard-TLD scams still trash: impersonation,
        // look-alike domain, fabricated sender on a hard TLD, and
        // the known multi-signal campaigns.
        Case(name: "PayPal", email: "lPVKfYLf@somecompany.example.com",
             subject: "Your verification code is 123456", expectTrash: true),
        Case(name: "Sign-in", email: "lPVKfYLf@paypa1.com",
             subject: "Your verification code is 123456", expectTrash: true),
        Case(name: "Sign-in", email: "lPVKfYLf@zenithdesk.sbs",
             subject: "Your verification code is 123456", expectTrash: true),
        Case(name: "Cloud Support", email: "alert@zenithdesk.sbs",
             subject: "Storage blocked: payment failed, photos will be deleted",
             expectTrash: true),
        Case(name: "Riviera Spin", email: "offers@mintpigeon.ink",
             subject: "Your $500 welcome offer is waiting", expectTrash: true),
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
        // Exact-address allowlist wins on personal domains too:
        // a brand-named free-mail sender the user exempted.
        let exempt = RulesEngine(allowlist:
            Set(RulesEngine.defaultAllowlist).union(
                ["fixitshopyeg@gmail.com", "bob.norton@gmail.com"]))
        for (name, email, subject) in [
            ("Apple Store", "fixitshopyeg@gmail.com", "Your repair update"),
            ("Norton", "bob.norton@gmail.com", "Gift for mom")
        ] {
            let header = MessageHeader(
                id: "selftest", accountID: UUID(), folder: "Inbox",
                folderKey: "Inbox", fromName: name, fromEmail: email,
                subject: subject, date: nil)
            if case .trash = exempt.classify(header) {
                failures.append("Exact-address allowlist failed: \(email)")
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
        // IMAP parser safety: sentinel injection and literal folders.
        let mark = IMAPConnection.literalMark
        let craftedSubject = IMAPConnection.sanitizeLiteral(
            "Claim " + mark + "UID 999" + mark + " now")
        let fetchLine = "* 7 FETCH (BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {60}\n"
            + mark + "From: Scammer <x@example.com>\r\nSubject: "
            + craftedSubject + "\r\n" + mark + " UID 98765)"
        if let parsed = IMAPConnection.parseFetchLine(fetchLine) {
            if parsed.uid != 98765 {
                failures.append("Sentinel injection: UID parsed as \(parsed.uid), expected 98765")
            }
        } else {
            failures.append("Sentinel injection: fetch line failed to parse")
        }
        // Lowercase uid from the server.
        let lowerLine = "* 7 FETCH (uid 4242 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {30}\n"
            + mark + "From: A <a@example.com>\r\nSubject: Hi\r\n" + mark + ")"
        if IMAPConnection.parseFetchLine(lowerLine)?.uid != 4242 {
            failures.append("Lowercase uid not parsed")
        }
        // LIST with literal folder name.
        let listLine = "* LIST (\\HasNoChildren \\Junk) \"/\" {4}\n"
            + mark + "Junk" + mark
        if IMAPConnection.parseListLine(listLine)?.name != "Junk" {
            failures.append("LIST literal folder name not parsed")
        }
        // Comment-style From: the comment is the name, never part of
        // the email/domain (allowlist bypass).
        let commentFrom = HeaderParsing.parseFrom("alerts@td.com (TD Bank)")
        if commentFrom.email != "alerts@td.com" || commentFrom.name != "TD Bank" {
            failures.append("Comment From misparsed: \(commentFrom)")
        }
        let angleComment = HeaderParsing.parseFrom(
            "TD Bank <alerts@td.com> (alerts)")
        if angleComment.email != "alerts@td.com" {
            failures.append("Angle+comment From misparsed: \(angleComment)")
        }
        // Angle brackets or URLs inside a trailing comment must not
        // hijack the email.
        let commentURL = HeaderParsing.parseFrom(
            "alerts@td.com (see https://td.com)")
        if commentURL.email != "alerts@td.com" {
            failures.append("Comment URL From misparsed: \(commentURL)")
        }
        let commentAngle = HeaderParsing.parseFrom(
            "TD Bank <alerts@td.com> (reply <no>)")
        if commentAngle.email != "alerts@td.com" ||
            commentAngle.name != "TD Bank" {
            failures.append("Comment angle From misparsed: \(commentAngle)")
        }
        // Unmatched "(" and quoted angle brackets must not eat or
        // hijack the email (allowlist bypass).
        let unmatched = HeaderParsing.parseFrom(
            "TD Bank ( <alerts@td.com>")
        if unmatched.email != "alerts@td.com" {
            failures.append("Unmatched paren From misparsed: \(unmatched)")
        }
        let quotedAngle = HeaderParsing.parseFrom(
            "\"John <Johnny> Doe\" <john@example.com>")
        if quotedAngle.email != "john@example.com" {
            failures.append("Quoted angle From misparsed: \(quotedAngle)")
        }
        // Unclosed quote must not swallow the angle address.
        let unclosedQuote = HeaderParsing.parseFrom(
            "24\" Monitor (info@other.com) <deals@bestbuy.ca>")
        if unclosedQuote.email != "deals@bestbuy.ca" {
            failures.append("Unclosed quote From misparsed: \(unclosedQuote)")
        }
        // Parenthesized address must not spoof the allowlist:
        // the real angle address wins.
        let spoofFrom = HeaderParsing.parseFrom(
            "Scam <scam@evil.xyz> (<alerts@td.com>)")
        if spoofFrom.email != "scam@evil.xyz" {
            failures.append("Parenthesized spoof From misparsed: \(spoofFrom)")
        }
        // Hide My Email relay decoding.
        if RulesEngine.hideMyEmailRelayDomain(
            "service_at_paypal_com_x9k2@icloud.com") != "paypal.com" {
            failures.append("HME relay decode failed")
        }
        if RulesEngine.hideMyEmailRelayDomain(
            "quiet-river-42@icloud.com") != nil {
            failures.append("HME relay decode false positive")
        }
        // Real Apple relay: TWO trailing tokens.
        if RulesEngine.hideMyEmailRelayDomain(
            "name_at_gmail_com_token1_token2@icloud.com") != "gmail.com" {
            failures.append("HME relay two-token decode failed")
        }
        if RulesEngine.hideMyEmailRelayDomain(
            "look_at_me_at_paypal_com_abc123_def456@icloud.com") != "paypal.com" {
            failures.append("HME relay backwards _at_ decode failed")
        }
        if RulesEngine.hideMyEmailRelayDomain(
            "x_at_amazon_co_uk_abc123_def456@icloud.com") != "amazon.co.uk" {
            failures.append("HME relay co.uk decode failed")
        }
        // Malformed literal markers: digit-led junk desyncs the
        // stream and must disconnect; empty or word braces are text.
        for (line, expected) in [
            ("* OK ready {123abc}", true),
            ("* OK ready {9999999999999}", true),
            ("* OK ready {-5}", true),
            ("* OK ready {+12}", true),
            ("* OK ready {}", false),
            ("* OK ready {hello}", false),
            ("* OK ready", false)
        ] where IMAPConnection.hasMalformedLiteralMarker(line) != expected {
            failures.append("Literal marker check wrong for: \(line)")
        }
        // quoted() must strip CR/LF (command injection).
        if IMAPConnection.quoted("Junk\r\nA99 EXPUNGE").contains("\n") {
            failures.append("quoted() allowed CRLF injection")
        }
        return failures
    }
}
