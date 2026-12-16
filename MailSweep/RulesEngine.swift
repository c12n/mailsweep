import Foundation

/// On-device scam/spam classifier shared by every provider.
/// Only clear scam/spam/fraud is trashed. Legitimate mail from aligned real
/// domains is never touched, even in Spam/Junk. Anything unclear is left
/// alone and reported as borderline.
///
/// Safety model (hardened after external review):
/// - Brand names match as whole words/phrases only, never substrings, so
///   "Craig", "Crave" and "Trumble" cannot trip "cra"/"rumble" rules.
/// - A single keyword or brand mention is never enough to trash. Trashing
///   needs a second, independent signal: a suspicious sender domain
///   (throwaway TLD, gibberish domain, random local part, look-alike
///   domain), impersonation from a free-mail address, or a second
///   distinct scam phrase (threat phrasing).
/// - A throwaway TLD alone only adds weight. It never trashes by itself
///   and never serves as the sole second signal for a fake "Re:".
struct RulesEngine {
    var allowlist: Set<String>

    static let defaultAllowlist: [String] = [
        "google.com", "youtube.com",
        "amazon.ca", "amazon.com",
        "apple.com",
        "microsoft.com",
        "kraken.com", "wealthsimple.com", "shakepay.com",
        "pcfinancial.ca", "koho.ca", "td.com", "tdbank.com",
        "cibc.com", "scotiabank.com", "rbc.com", "bmo.com",
        "cloudflare.com", "github.com", "twitch.tv", "starlink.com",
        "bandcamp.com", "mobilism.org", "alrashidmosque.ca",
        "songkick.com", "blink.com", "cnib.ca", "frontgatetickets.com",
        "shockbyte.com", "paypal.com", "starbucks.com", "journie.ca",
        "spaceship.com", "claude.com", "anthropic.com", "dropbox.com",
        "keyphone.tech", "primarisreit.com", "imgchest.com",
        "gleam.io", "febbox.com", "indeed.com", "uber.com",
        "aeroplan.com", "aircanada.com", "mcafee.com", "norton.com",
        "sobeys.com", "caa.ca", "sunlife.ca", "sunlife.com",
        "equifax.com", "cra-arc.gc.ca", "canada.ca", "canadapost.ca",
        "interac.ca", "linkedin.com", "patreon.com", "workday.com",
        "myworkday.com", "americanexpress.com", "ebay.ca", "ebay.com",
        "crave.ca", "ubisoft.com", "spotify.com", "netflix.com",
        "steampowered.com", "bestbuy.ca", "bestbuy.com",
        "telus.com", "bell.ca", "rogers.com"
    ]

    /// Personal/free-mail domains. Mail from these is protected: a keyword
    /// alone never trashes it. They are deliberately NOT on the allowlist,
    /// because brand impersonation from a free-mail address (for example a
    /// display name of "CIBC" on a gmail.com address) is a real scam
    /// pattern. They also cover Hide My Email aliases (icloud.com/me.com).
    static let personalDomains: Set<String> = [
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
        "live.com", "msn.com", "yahoo.com", "yahoo.ca", "ymail.com",
        "icloud.com", "me.com", "mac.com", "aol.com",
        "protonmail.com", "proton.me", "shaw.ca", "telus.net",
        "rogers.com", "bell.net", "sympatico.ca"
    ]

    private static let throwawayTLDs: [String] = [
        ".us", ".sbs", ".ink", ".store", ".biz", ".web.id", ".my.id",
        ".xyz", ".top", ".click", ".pro", ".online", ".site", ".icu",
        ".buzz", ".rest", ".cfd"
    ]

    // Brand names that scammers impersonate, with their real sending
    // domains. Names match as whole words/phrases only.
    private static let brands: [(name: String, domains: [String])] = [
        ("sobeys", ["sobeys.com"]),
        ("caa", ["caa.ca"]),
        ("sun life", ["sunlife.ca", "sunlife.com"]),
        ("amazon", ["amazon.ca", "amazon.com"]),
        ("apple", ["apple.com"]),
        ("icloud", ["apple.com", "icloud.com", "me.com"]),
        ("google", ["google.com", "gmail.com", "youtube.com"]),
        ("microsoft", ["microsoft.com", "outlook.com", "live.com", "hotmail.com"]),
        ("outlook", ["microsoft.com", "outlook.com", "live.com", "hotmail.com"]),
        ("paypal", ["paypal.com"]),
        ("netflix", ["netflix.com"]),
        ("mcafee", ["mcafee.com"]),
        ("norton", ["norton.com"]),
        ("td bank", ["td.com", "tdbank.com"]),
        ("cibc", ["cibc.com"]),
        ("scotiabank", ["scotiabank.com"]),
        ("rbc", ["rbc.com"]),
        ("bmo", ["bmo.com"]),
        ("canada post", ["canadapost.ca", "canadapost-postescanada.ca"]),
        ("cra", ["cra-arc.gc.ca", "canada.ca"]),
        ("canada revenue agency", ["cra-arc.gc.ca", "canada.ca"]),
        ("revenue agency", ["cra-arc.gc.ca", "canada.ca"]),
        ("interac", ["interac.ca"]),
        ("aeroplan", ["aeroplan.com", "aircanada.com"]),
        ("air canada", ["aircanada.com"]),
        ("linkedin", ["linkedin.com"]),
        ("patreon", ["patreon.com"]),
        ("workday", ["workday.com", "myworkday.com"]),
        ("american express", ["americanexpress.com"]),
        ("amex", ["americanexpress.com"]),
        ("ebay", ["ebay.ca", "ebay.com"]),
        ("koho", ["koho.ca"]),
        ("pc financial", ["pcfinancial.ca"]),
        ("kraken", ["kraken.com"]),
        ("wealthsimple", ["wealthsimple.com"]),
        ("starlink", ["starlink.com"]),
        ("twitch", ["twitch.tv"])
    ]

    func classify(_ message: MessageHeader) -> Verdict {
        let email = message.fromEmail.lowercased()
        let name = message.fromName.lowercased()
        let subject = message.subject.lowercased()
        let domain = Self.domain(of: email)
        // Local part in original case: the mixed-case gibberish check
        // needs it (lowercasing first made that check dead code).
        let local = Self.localPart(of: message.fromEmail)
        let haystack = name + " | " + subject
        let isPersonal = Self.personalDomains.contains(domain)

        // 1. Allowlisted real domains are never touched. Personal domains
        //    are excluded even if an older saved allowlist contains them,
        //    so impersonation from free mail can still be caught below.
        if !isPersonal && isAllowlisted(domain) { return .keep }

        // 2. Trash-on-sight senders, matched precisely.
        if domain == "rumble.com" || domain.hasSuffix(".rumble.com") {
            return .trash(category: "Rumble", reason: "Rumble mail is trashed on sight")
        }
        // Rumble forwarded through a Hide My Email alias: the alias domain
        // is icloud.com/me.com and the display name is exactly Rumble.
        // Whole-word match, so "Sarah Trumble" and "RumbleFish" are safe.
        if (domain == "icloud.com" || domain == "me.com") &&
            Self.containsPhrase(name, "rumble") {
            return .trash(category: "Rumble",
                          reason: "Rumble mail forwarded by Hide My Email")
        }
        if domain == "colegiochilenorte.cl" ||
            domain.hasSuffix(".colegiochilenorte.cl") {
            return .trash(category: "Misdirected school mail",
                          reason: "Known misdirected school sender")
        }
        let chessTournament = Self.containsPhrase(subject, "chess tournament") ||
            Self.containsPhrase(subject, "torneo de ajedrez")
        if domain == "chess.com" || domain.hasSuffix(".chess.com") {
            // Real chess.com mail is legitimate. A tournament pitch from
            // there is only ever borderline, never auto-trashed.
            return chessTournament
                ? .borderline(reason: "Chess tournament mail, left for you to check")
                : .keep
        }

        // Sender signals. A throwaway TLD is only one weak signal.
        let throwaway = Self.throwawayTLDs.contains { domain.hasSuffix($0) }
        let randomLocal = Self.looksRandom(local)
        let gibberishDomain = Self.looksGibberishDomain(domain)
        let lookalike = Self.isLookalikeDomain(domain)
        // Strong sender suspicion: enough, with a keyword or brand hit,
        // to trash. For a fake "Re:" the TLD does not count (see below).
        let suspiciousSender = throwaway || randomLocal || gibberishDomain || lookalike
        let strongSenderSignal = randomLocal || gibberishDomain || lookalike

        if chessTournament {
            if strongSenderSignal || throwaway ||
                domain.hasSuffix(".cl") || domain.hasSuffix(".ro") ||
                domain.hasSuffix(".br") {
                return .trash(category: "Misdirected school mail",
                              reason: "Chess tournament mail for someone else")
            }
            return .borderline(reason: "Chess tournament mail from an unknown sender")
        }

        // 3. Category keyword rules. One phrase alone is borderline.
        //    Trash needs a second signal: a suspicious sender, or a
        //    second distinct scam phrase in the same message.
        let hits = Self.categoryHits(haystack)
        if let hit = hits.first {
            if suspiciousSender {
                return .trash(category: hit.category, reason: hit.reason)
            }
            if hits.count >= 2 {
                return .trash(category: hit.category,
                              reason: hit.reason + " with threat phrasing")
            }
            return .borderline(
                reason: "Possible \(hit.category.lowercased()) from an unknown sender")
        }

        // 4. Brand impersonation: brand as a whole word in the display
        //    name, or in the subject together with a pitch word, while
        //    the domain is not the brand's. Trash only with a second
        //    signal (suspicious or look-alike domain, or free-mail
        //    sender); otherwise borderline. This keeps LinkedIn job
        //    alerts mentioning Apple, CIBC alerts, CRA notices and
        //    similar legitimate mail safe.
        for brand in Self.brands {
            let inName = Self.containsPhrase(name, brand.name)
            let pitchWords = ["kit", "reward", "rewards", "prize", "claim",
                              "won", "gift", "alert", "suspended", "verify",
                              "payment", "refund", "locked", "blocked"]
            let inSubjectPitch = Self.containsPhrase(subject, brand.name) &&
                pitchWords.contains { Self.containsPhrase(subject, $0) }
            guard inName || inSubjectPitch else { continue }
            let aligned = brand.domains.contains {
                domain == $0 || domain.hasSuffix("." + $0)
            }
            if aligned { return .keep }
            // Free-mail counts as the second signal only when the brand
            // is in the display name (impersonation). A friend mentioning
            // a brand in a subject line is not a scam.
            if suspiciousSender || (isPersonal && inName) {
                return .trash(category: "Impersonation",
                              reason: "Pretends to be \(brand.name.capitalized) from \(domain)")
            }
            return .borderline(
                reason: "Mentions \(brand.name.capitalized) but is not from its domain")
        }

        // 5. Fake "Re:"/"Fwd:". A throwaway TLD alone is not enough;
        //    the sender itself must look fabricated.
        let trimmedSubject = subject.trimmingCharacters(in: .whitespaces)
        let replyStyle = trimmedSubject.hasPrefix("re:") ||
            trimmedSubject.hasPrefix("re :") ||
            trimmedSubject.hasPrefix("fwd:") ||
            trimmedSubject.hasPrefix("fw:")
        if replyStyle && strongSenderSignal && !isPersonal {
            return .trash(category: "Fake reply",
                          reason: "Fake Re: subject from a fabricated sender")
        }

        // 6. Misdirected school / community mailings.
        let schoolPhrases = [
            "daily operations report", "daily site operations",
            "circle reading log", "glass sword report", "selection report",
            "readers circle", "choir rehearsal", "poetry slam",
            "board game night", "yoga reminder", "literary circle",
            "reading log"
        ]
        if schoolPhrases.contains(where: { Self.containsPhrase(subject, $0) }) {
            if domain.hasSuffix(".cl") || domain.hasSuffix(".ro") ||
                domain.hasSuffix(".br") || suspiciousSender {
                return .trash(category: "Misdirected school mail",
                              reason: "School mailing addressed to someone else")
            }
            return .borderline(reason: "Looks like a school mailing for someone else")
        }

        // 7. Throwaway domain with a fabricated local part or gibberish
        //    domain: two independent signals, a clear bulk-scam pattern.
        if throwaway && (randomLocal || gibberishDomain) {
            return .trash(category: "Throwaway sender",
                          reason: "Fabricated sender on a throwaway domain (\(domain))")
        }

        // 8. Borderline leftovers. Leave them and report.
        if throwaway {
            return .borderline(reason: "Unknown sender on a throwaway domain (\(domain))")
        }
        if replyStyle && !isPersonal {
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
            .lowercased()
    }

    static func localPart(of email: String) -> String {
        guard let at = email.firstIndex(of: "@") else { return email }
        return String(email[..<at])
            .trimmingCharacters(in: CharacterSet(charactersIn: " <>\"'"))
    }

    /// Whole-word/phrase match. Both sides are normalized to space-joined
    /// alphanumeric words first, so "cra" never matches "Craig" or
    /// "Crave", "rumble" never matches "Trumble", and punctuation or
    /// hyphens in the phrase ("free-spins", "you've won") still match.
    static func containsPhrase(_ text: String, _ phrase: String) -> Bool {
        let haystack = " " + normalizeWords(text) + " "
        let needle = " " + normalizeWords(phrase) + " "
        guard needle.count > 2 else { return false }
        return haystack.contains(needle)
    }

    private static func normalizeWords(_ text: String) -> String {
        let words = text.lowercased().split { !$0.isLetter && !$0.isNumber }
        return words.joined(separator: " ")
    }

    /// Random-string local parts like "xyz.32.125901" or "lPVKfYLf".
    /// Takes the local part in its original case.
    static func looksRandom(_ local: String) -> Bool {
        let value = local.lowercased()
        // digits.digits pattern, e.g. xyz.32.125901 or user.123456
        if value.range(of: #"\d+\.\d{4,}"#, options: .regularExpression) != nil { return true }
        if value.range(of: #"\.\d{5,}$"#, options: .regularExpression) != nil { return true }
        let letters = value.filter { $0.isLetter }
        if letters.count >= 8 {
            let vowels = letters.filter { "aeiou".contains($0) }.count
            if vowels == 0 { return true }
            if Double(vowels) / Double(letters.count) < 0.12 && letters.count >= 10 { return true }
        }
        // Mixed-case gibberish in the original, e.g. lPVKfYLf. Ordinary
        // CamelCase names (JohnSmith) carry vowels and pass.
        let hasUpper = local.contains { $0.isUppercase }
        let hasLower = local.contains { $0.isLowercase }
        if hasUpper && hasLower && letters.count >= 7 {
            let vowels = letters.filter { "aeiou".contains($0) }.count
            if vowels <= 1 { return true }
        }
        return false
    }

    /// Gibberish registrable label, e.g. bkxncrshz.us or ipclsbgus.us.
    /// Ordinary words (zenithdesk, mintpigeon, lemonriver) pass; those
    /// are caught by their throwaway TLD plus a keyword/brand hit.
    static func looksGibberishDomain(_ domain: String) -> Bool {
        let labels = domain.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        let label = labels[labels.count - 2]
        let letters = label.filter { $0.isLetter }
        guard letters.count >= 8 else { return false }
        let vowels = letters.filter { "aeiou".contains($0) }.count
        if vowels == 0 { return true }
        return Double(vowels) / Double(letters.count) < 0.15
    }

    /// Domain that embeds a brand name without being the brand's domain,
    /// e.g. apple-support-verify.com or paypal-secure-login.net.
    static func isLookalikeDomain(_ domain: String) -> Bool {
        let squashed = domain.filter { $0.isLetter || $0.isNumber }
        for brand in brands {
            let brandSquashed = brand.name.filter { $0.isLetter || $0.isNumber }
            guard brandSquashed.count >= 4 else { continue }
            let aligned = brand.domains.contains {
                domain == $0 || domain.hasSuffix("." + $0)
            }
            if !aligned && squashed.contains(brandSquashed) {
                return true
            }
        }
        return false
    }

    private struct Hit {
        var category: String
        var reason: String
    }

    /// Every distinct scam phrase category present. Two or more hits is
    /// the "threat phrasing" second signal; one hit alone is borderline
    /// unless the sender is suspicious.
    private static func categoryHits(_ haystack: String) -> [Hit] {
        let rules: [(phrases: [String], category: String, reason: String)] = [
            (["spinrise", "riviera spin", "winberry", "30bet", "magicwin",
              "vegasino", "vegacino", "faircrown", "free spins",
              "access inactive", "casino bonus", "welcome bonus",
              "welcome offer", "500 welcome", "spins waiting", "bonus spins"],
             "Casino spam", "Casino bonus spam"),
            (["account locked", "account blocked", "account suspended",
              "account will be closed", "account will be deleted",
              "photos and videos will be deleted", "photos will be deleted",
              "videos will be deleted", "storage is full", "storage full",
              "storage renewal failed", "cloud storage", "storage blocked",
              "payment failed", "payment declined", "final warning",
              "verify your account", "verify your password",
              "password expires", "mailbox is full", "mailbox full",
              "quota exceeded", "lose your data", "update payment or lose",
              "renewal failed", "will be deleted tonight",
              "deleted tonight", "act now", "within 24 hours"],
             "Fake account threat", "Fake account or storage threat"),
            (["medicare kit", "winter safety kit", "winter roadside kit",
              "roadside kit", "steak sampler", "gift wrap desk",
              "holiday match", "you've won", "you have won",
              "claim your prize", "claim it before", "free kit",
              "safety kit is waiting", "kit is ready to claim",
              "gift card waiting", "prize waiting", "gift is waiting"],
             "Fake prize or kit", "Fake prize or free-kit offer"),
            (["one-time password", "one time password", "verification code",
              "password verification", "your otp", "otp code",
              "activation code"],
             "Fake verification code", "Fake OTP or password code"),
            (["honeyboost", "viagra", "cialis", "weight loss gummies",
              "pharmacy discount", "male enhancement"],
             "Pharma spam", "Pharma spam"),
            (["iptv"],
             "IPTV spam", "IPTV spam")
        ]
        var hits: [Hit] = []
        for rule in rules {
            // Count each matching phrase: two phrases from the same rule
            // (for example "cloud storage" + "will be deleted tonight")
            // also count as threat phrasing.
            let matched = rule.phrases.filter { containsPhrase(haystack, $0) }
            for _ in matched {
                hits.append(Hit(category: rule.category, reason: rule.reason))
            }
        }
        return hits
    }
}
