import Foundation

/// On-device scam/spam classifier shared by every provider.
/// Only clear scam/spam/fraud is trashed. Legitimate mail from aligned real
/// domains is never touched, even in Spam/Junk. Anything unclear is left
/// alone and reported as borderline.
struct RulesEngine {
    var allowlist: Set<String>

    static let defaultAllowlist: [String] = [
        "google.com", "gmail.com", "youtube.com",
        "amazon.ca", "amazon.com",
        "apple.com", "icloud.com", "me.com",
        "microsoft.com", "outlook.com", "live.com", "hotmail.com",
        "kraken.com", "wealthsimple.com", "shakepay.com",
        "pcfinancial.ca", "koho.ca", "td.com", "tdbank.com",
        "cloudflare.com", "github.com", "twitch.tv", "starlink.com",
        "bandcamp.com", "mobilism.org", "alrashidmosque.ca",
        "songkick.com", "blink.com", "cnib.ca", "frontgatetickets.com",
        "shockbyte.com", "paypal.com", "starbucks.com", "journie.ca",
        "spaceship.com", "claude.com", "anthropic.com", "dropbox.com",
        "keyphone.tech", "primarisreit.com", "imgchest.com",
        "gleam.io", "febbox.com", "indeed.com", "uber.com",
        "aeroplan.com", "aircanada.com", "mcafee.com", "norton.com",
        "sobeys.com", "caa.ca", "sunlife.ca", "equifax.com",
        "ubisoft.com", "spotify.com", "netflix.com", "steampowered.com",
        "bestbuy.ca", "bestbuy.com", "telus.com", "bell.ca", "rogers.com"
    ]

    private static let throwawayTLDs: [String] = [
        ".us", ".sbs", ".ink", ".store", ".biz", ".web.id", ".my.id",
        ".xyz", ".top", ".click", ".pro", ".online", ".site", ".icu",
        ".buzz", ".rest", ".cfd", ".sbs"
    ]

    // Brand names that scammers impersonate, with their real domains.
    private static let brands: [(name: String, domains: [String])] = [
        ("sobeys", ["sobeys.com"]),
        ("caa", ["caa.ca"]),
        ("sun life", ["sunlife.ca", "sunlife.com"]),
        ("amazon", ["amazon.ca", "amazon.com"]),
        ("apple", ["apple.com"]),
        ("icloud", ["apple.com", "icloud.com"]),
        ("google", ["google.com"]),
        ("microsoft", ["microsoft.com", "outlook.com", "live.com"]),
        ("outlook", ["microsoft.com", "outlook.com", "live.com"]),
        ("paypal", ["paypal.com"]),
        ("netflix", ["netflix.com"]),
        ("mcafee", ["mcafee.com"]),
        ("norton", ["norton.com"]),
        ("td bank", ["td.com", "tdbank.com"]),
        ("canada post", ["canadapost.ca", "canadapost-postescanada.ca"]),
        ("cra", ["canada.ca"]),
        ("revenue agency", ["canada.ca"]),
        ("interac", ["interac.ca"]),
        ("aeroplan", ["aeroplan.com", "aircanada.com"]),
        ("air canada", ["aircanada.com"])
    ]

    func classify(_ message: MessageHeader) -> Verdict {
        let email = message.fromEmail.lowercased()
        let name = message.fromName.lowercased()
        let subject = message.subject.lowercased()
        let domain = Self.domain(of: email)
        let local = Self.localPart(of: email)
        let haystack = name + " | " + subject

        // 1. Allowlisted real domains are never touched.
        if isAllowlisted(domain) { return .keep }

        // 2. Trash-on-sight senders.
        if domain == "rumble.com" || domain.hasSuffix(".rumble.com") || name.contains("rumble") {
            return .trash(category: "Rumble", reason: "Rumble mail is trashed on sight")
        }
        if domain.hasSuffix("colegiochilenorte.cl") {
            return .trash(category: "Misdirected school mail", reason: "Known misdirected school sender")
        }
        if subject.contains("chess tournament") || subject.contains("torneo de ajedrez") {
            return .trash(category: "Misdirected school mail", reason: "Chess tournament mail for someone else")
        }

        let throwaway = Self.throwawayTLDs.contains { domain.hasSuffix($0) }
        let randomLocal = Self.looksRandom(local)
        let suspiciousSender = throwaway || randomLocal

        // 3. Category keyword rules. These phrases from a non-allowlisted
        //    sender are clear scams in practice.
        if let hit = Self.categoryHit(haystack) {
            // A couple of weak phrases only count from suspicious senders.
            if hit.strong || suspiciousSender {
                return .trash(category: hit.category, reason: hit.reason)
            }
            return .borderline(reason: "Possible \(hit.category.lowercased()) from an unknown sender")
        }

        // 4. Brand impersonation: brand in the display name or subject
        //    pitch, but the domain is not the brand's.
        for brand in Self.brands {
            let inName = name.contains(brand.name)
            let inSubjectPitch = subject.contains(brand.name) &&
                (subject.contains("kit") || subject.contains("reward") ||
                 subject.contains("prize") || subject.contains("claim") ||
                 subject.contains("won") || subject.contains("gift") ||
                 subject.contains("alert") || subject.contains("suspended") ||
                 subject.contains("verify") || subject.contains("payment"))
            if inName || inSubjectPitch {
                let aligned = brand.domains.contains { domain == $0 || domain.hasSuffix("." + $0) }
                if !aligned {
                    return .trash(category: "Impersonation",
                                  reason: "Pretends to be \(brand.name.capitalized) from \(domain)")
                }
            }
        }

        // 5. Fake "Re:" from a suspicious sender.
        let trimmedSubject = subject.trimmingCharacters(in: .whitespaces)
        if (trimmedSubject.hasPrefix("re:") || trimmedSubject.hasPrefix("re :")) && suspiciousSender {
            return .trash(category: "Fake reply", reason: "Fake Re: subject from a throwaway sender")
        }

        // 6. Misdirected school / community mailings from foreign domains.
        let schoolPhrases = [
            "daily operations report", "daily site operations", "circle reading log",
            "glass sword report", "selection report", "readers circle",
            "choir rehearsal", "poetry slam", "board game night",
            "yoga reminder", "literary circle", "reading log"
        ]
        if schoolPhrases.contains(where: { subject.contains($0) }) {
            if domain.hasSuffix(".cl") || domain.hasSuffix(".ro") ||
               domain.hasSuffix(".br") || suspiciousSender {
                return .trash(category: "Misdirected school mail",
                              reason: "School mailing addressed to someone else")
            }
            return .borderline(reason: "Looks like a school mailing for someone else")
        }

        // 7. Throwaway domain with a random local part and no other signal:
        //    still a clear bulk-scam pattern.
        if throwaway && randomLocal {
            return .trash(category: "Throwaway sender",
                          reason: "Random sender on a throwaway domain (\(domain))")
        }

        // 8. Borderline leftovers: throwaway domain alone, or a Re: from an
        //    unknown sender. Leave them and report.
        if throwaway {
            return .borderline(reason: "Unknown sender on a throwaway domain (\(domain))")
        }
        if trimmedSubject.hasPrefix("re:") {
            return .borderline(reason: "Reply-style subject from an unknown sender")
        }

        return .keep
    }

    func isAllowlisted(_ domain: String) -> Bool {
        if domain.isEmpty { return false }
        if allowlist.contains(domain) { return true }
        return allowlist.contains { domain.hasSuffix("." + $0) }
    }

    static func domain(of email: String) -> String {
        guard let at = email.lastIndex(of: "@") else { return "" }
        return String(email[email.index(after: at)...])
            .trimmingCharacters(in: CharacterSet(charactersIn: " <>\"'"))
    }

    static func localPart(of email: String) -> String {
        guard let at = email.firstIndex(of: "@") else { return email }
        return String(email[..<at])
    }

    /// Random-string local parts like "xyz.32.125901", "lPVKfYLf",
    /// "nooreply" on a gibberish domain is handled by the domain check.
    static func looksRandom(_ local: String) -> Bool {
        let value = local.lowercased()
        // digits.digits pattern, e.g. xyz.32.125901 or user.123456
        if value.range(of: #"\d+\.\d{4,}"#, options: .regularExpression) != nil { return true }
        if value.range(of: #"\.\d{5,}$"#, options: .regularExpression) != nil { return true }
        // Long consonant-only string with no vowels, e.g. bkxncrshz style
        let letters = value.filter { $0.isLetter }
        if letters.count >= 8 {
            let vowels = letters.filter { "aeiou".contains($0) }.count
            if vowels == 0 { return true }
            if Double(vowels) / Double(letters.count) < 0.12 && letters.count >= 10 { return true }
        }
        // Mixed-case gibberish in the original
        let original = local
        let hasUpper = original.contains { $0.isUppercase }
        let hasLower = original.contains { $0.isLowercase }
        if hasUpper && hasLower && letters.count >= 7 {
            let vowels = letters.filter { "aeiou".contains($0) }.count
            if vowels <= 1 { return true }
        }
        return false
    }

    private struct Hit {
        var category: String
        var reason: String
        var strong: Bool
    }

    private static func categoryHit(_ haystack: String) -> Hit? {
        let rules: [(phrases: [String], category: String, reason: String, strong: Bool)] = [
            (["spinrise", "riviera spin", "winberry", "30bet", "magicwin",
              "vegasino", "vegacino", "faircrown", "free spins", "free-spins",
              "access inactive", "casino bonus", "welcome bonus", "welcome offer",
              "$500 welcome", "500 welcome", "spins waiting", "bonus spins"],
             "Casino spam", "Casino bonus spam", true),
            (["account locked", "account blocked", "account suspended",
              "account will be closed", "account will be deleted",
              "photos and videos will be deleted", "photos will be deleted",
              "videos will be deleted", "storage is full", "storage full",
              "storage renewal failed", "cloud storage", "storage blocked",
              "payment failed", "payment declined", "final warning",
              "action required: verify", "verify your account",
              "verify your password", "password expires", "mailbox is full",
              "mailbox full", "quota exceeded", "lose your data",
              "update payment or lose", "renewal failed"],
             "Fake account threat", "Fake account or storage threat", true),
            (["medicare kit", "winter safety kit", "winter roadside kit",
              "roadside kit", "steak sampler", "gift wrap desk",
              "holiday match", "you've won", "you have won", "claim your prize",
              "claim it before", "free kit", "safety kit is waiting",
              "kit is ready to claim", "gift card waiting", "prize waiting"],
             "Fake prize or kit", "Fake prize or free-kit offer", true),
            (["mcafee", "norton"],
             "Fake antivirus notice", "Fake McAfee or Norton notice", false),
            (["one-time password", "one time password", "verification code",
              "password verification", "your otp", "otp code", "activation code"],
             "Fake verification code", "Fake OTP or password code", false),
            (["honeyboost", "viagra", "cialis", "weight loss gummies",
              "pharmacy discount", "male enhancement"],
             "Pharma spam", "Pharma spam", true),
            (["iptv"],
             "IPTV spam", "IPTV spam", false)
        ]
        for rule in rules {
            if rule.phrases.contains(where: { haystack.contains($0) }) {
                return Hit(category: rule.category, reason: rule.reason, strong: rule.strong)
            }
        }
        return nil
    }
}
