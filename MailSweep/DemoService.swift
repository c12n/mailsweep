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
                 "Big Valley Jamboree: The Ultimate Gift for $20", "Inbox")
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
                 "Circle Reading Log for this week", "Junk")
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
                 "Weekend sourdough pre-orders are open", "Inbox")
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
