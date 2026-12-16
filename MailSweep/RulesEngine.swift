import Foundation

/// On-device scam/spam classifier shared by every provider.
/// Only clear scam/spam/fraud is trashed. Legitimate mail from aligned real
/// domains is never touched, even in Spam/Junk. Anything unclear is left
/// alone and reported as borderline.
///
/// Safety model (hardened after two external reviews):
/// - Brand names match as whole words/phrases only, never substrings, so
///   "Craig", "Crave" and "Trumble" cannot trip "cra"/"rumble" rules.
/// - Phrases are deduplicated after normalization and overlapping phrases
///   ("one-time password" / "one time password", "winter roadside kit" /
///   "roadside kit") count once. Two generic phrases never trash on their
///   own: trashing needs a suspicious sender, or a strong scam phrase
///   plus a second, distinct signal.
/// - Generic urgency/billing words ("act now", "within 24 hours",
///   "payment failed", "cloud storage", "welcome offer") are weak
///   signals only. Retail sales and real billing failures use them too.
/// - Hide My Email forwards keep the real sender's display name on an
///   icloud.com/me.com/mac.com alias. A brand display name there is not
///   impersonation evidence.
/// - Look-alike detection works on whole domain labels/segments and
///   edit distance, never substrings: thebay.com, applebees.com,
///   interactivebrokers.ca and seattlekraken.com are real businesses.
/// - A throwaway TLD alone only adds weight. ".us" is not throwaway
///   (zoom.us). Country TLDs (.cl/.ro/.br) prove nothing by themselves.
struct RulesEngine {
    var allowlist: Set<String>

    static let defaultAllowlist: [String] = [
        "google.com", "youtube.com", "googlemail.com", "googlegroups.com",
        "googleusercontent.com",
        "amazon.ca", "amazon.com", "amazon.co.uk", "amazonaws.com",
        "apple.com", "apple.ca", "icloud.com", "me.com", "mac.com",
        "microsoft.com",
        "kraken.com", "seattlekraken.com", "gitkraken.com",
        "wealthsimple.com", "shakepay.com",
        "pcfinancial.ca", "koho.ca", "td.com", "tdbank.com",
        "cibc.com", "scotiabank.com", "rbc.com", "bmo.com",
        "interactivebrokers.ca",
        "cloudflare.com", "github.com", "twitch.tv", "starlink.com",
        "bandcamp.com", "mobilism.org", "alrashidmosque.ca",
        "songkick.com", "blink.com", "cnib.ca", "frontgatetickets.com",
        "shockbyte.com", "paypal.com", "paypal.ca", "paypalobjects.com",
        "starbucks.com", "journie.ca",
        "spaceship.com", "claude.com", "anthropic.com", "dropbox.com",
        "keyphone.tech", "primarisreit.com", "imgchest.com",
        "gleam.io", "febbox.com", "indeed.com", "uber.com",
        "aeroplan.com", "aircanada.com", "mcafee.com", "norton.com",
        "nortonrosefulbright.com",
        "sobeys.com", "sobeys.ca", "caa.ca", "sunlife.ca", "sunlife.com",
        "equifax.com", "cra-arc.gc.ca", "canada.ca", "canadapost.ca",
        "interac.ca", "linkedin.com", "patreon.com", "workday.com",
        "myworkday.com", "americanexpress.com", "ebay.ca", "ebay.com",
        "thebay.com", "thunderbay.ca", "applebees.com",
        "crave.ca", "ubisoft.com", "spotify.com", "netflix.com",
        "steampowered.com", "bestbuy.ca", "bestbuy.com",
        "telus.com", "bell.ca", "rogers.com",
        "zoom.us", "walmart.com", "walmart.ca", "pcloud.com",
        "myshopify.com", "shopify.com", "skyscanner.com",
        "gymshark.com", "chrysler.com"
    ]

    /// Personal/free-mail domains. Mail from these is protected: a keyword
    /// alone never trashes it. They are deliberately NOT treated as
    /// allowlisted even though some appear in the default allowlist for
    /// look-alike purposes, because brand impersonation from a free-mail
    /// address (display name exactly "CIBC" on a gmail.com address) is a
    /// real scam pattern. rogers.com is a carrier, not personal mail, and
    /// the allowlist wins for it.
    static let personalDomains: Set<String> = [
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
        "live.com", "msn.com", "yahoo.com", "yahoo.ca", "ymail.com",
        "aol.com", "protonmail.com", "proton.me", "shaw.ca", "telus.net",
        "bell.net", "sympatico.ca"
    ]

    /// Hide My Email alias domains. Forwards keep the original sender's
    /// display name, so a brand name here is expected, not impersonation.
    static let hideMyEmailDomains: Set<String> = [
        "icloud.com", "me.com", "mac.com"
    ]

    /// Genuinely disposable TLDs. ".us", ".store", ".pro", ".online" and
    /// ".site" host plenty of real businesses and are not included.
    private static let throwawayTLDs: [String] = [
        ".sbs", ".ink", ".web.id", ".my.id",
        ".xyz", ".top", ".click", ".icu", ".buzz", ".rest", ".cfd"
    ]

    // Brand names that scammers impersonate, with their real sending
    // domains (including secondary/regional domains). Names match as
    // whole words/phrases only.
    private static let brands: [(name: String, domains: [String])] = [
        ("sobeys", ["sobeys.com", "sobeys.ca"]),
        ("caa", ["caa.ca"]),
        ("sun life", ["sunlife.ca", "sunlife.com"]),
        ("amazon", ["amazon.ca", "amazon.com", "amazon.co.uk", "amazonaws.com"]),
        ("apple", ["apple.com", "apple.ca", "icloud.com", "me.com", "mac.com"]),
        ("icloud", ["apple.com", "icloud.com", "me.com", "mac.com"]),
        ("google", ["google.com", "gmail.com", "googlemail.com",
                    "googlegroups.com", "googleusercontent.com", "youtube.com"]),
        ("microsoft", ["microsoft.com", "outlook.com", "live.com", "hotmail.com"]),
        ("outlook", ["microsoft.com", "outlook.com", "live.com", "hotmail.com"]),
        ("paypal", ["paypal.com", "paypal.ca", "paypalobjects.com"]),
        ("netflix", ["netflix.com"]),
        ("mcafee", ["mcafee.com"]),
        ("norton", ["norton.com", "nortonrosefulbright.com"]),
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
        ("ebay", ["ebay.ca", "ebay.com", "thebay.com", "thunderbay.ca"]),
        ("koho", ["koho.ca"]),
        ("pc financial", ["pcfinancial.ca"]),
        ("kraken", ["kraken.com", "seattlekraken.com", "gitkraken.com"]),
        ("wealthsimple", ["wealthsimple.com"]),
        ("starlink", ["starlink.com"]),
        ("twitch", ["twitch.tv"])
    ]

    /// Domains that contain a brand string but are real businesses.
    /// Checked before look-alike detection.
    private static let knownLegitBrandDomains: Set<String> = [
        "thebay.com", "thunderbay.ca", "interactivebrokers.ca",
        "applebees.com", "apple.ca", "nortonrosefulbright.com",
        "seattlekraken.com", "gitkraken.com", "googlegroups.com",
        "googlemail.com", "paypal.ca", "amazon.co.uk", "sobeys.ca",
        "googleusercontent.com", "amazonaws.com", "paypalobjects.com",
        "myshopify.com", "skyscanner.com", "gymshark.com",
        "chrysler.com", "zoom.us"
    ]

    func classify(_ message: MessageHeader) -> Verdict {
        let email = message.fromEmail.lowercased()
        let name = message.fromName.lowercased()
        let subject = message.subject.lowercased()
        let domain = Self.domain(of: email)
        // Local part in original case: the mixed-case gibberish check
        // needs it (lowercasing first made that check dead code).
        let local = Self.localPart(of: message.fromEmail)
        let isPersonal = Self.personalDomains.contains(domain)
        let isHideMyEmail = Self.hideMyEmailDomains.contains(domain)

        // 1. Rumble, matched precisely. The rumble.com domain is trashed
        //    on sight (standing rule). Through Hide My Email the display
        //    name must be exactly Rumble / Rumble Inc, so Rumble Boxing,
        //    Royal Rumble and people surnamed Rumble are kept. This runs
        //    before the allowlist because icloud.com is allowlisted.
        if domain == "rumble.com" || domain.hasSuffix(".rumble.com") {
            return .trash(category: "Rumble", reason: "Rumble mail is trashed on sight")
        }
        let normalizedName = Self.normalizeWords(name)
        if isHideMyEmail && ["rumble", "rumble inc"].contains(normalizedName) {
            return .trash(category: "Rumble",
                          reason: "Rumble mail forwarded by Hide My Email")
        }
        if domain == "colegiochilenorte.cl" ||
            domain.hasSuffix(".colegiochilenorte.cl") {
            return .trash(category: "Misdirected school mail",
                          reason: "Known misdirected school sender")
        }

        // 2. Allowlisted real domains are never touched. Personal and
        //    Hide My Email domains are excluded from this blanket keep:
        //    personal mail can impersonate a brand, and Hide My Email
        //    forwards whatever the original sender sent, so both still
        //    go through the rules below (with the protections noted).
        if !isPersonal && !isHideMyEmail && isAllowlisted(domain) {
            return .keep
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

        // Sender signals. A throwaway TLD is only one weak signal, and
        // a gibberish-looking domain alone is never a strong signal.
        let throwaway = Self.throwawayTLDs.contains { domain.hasSuffix($0) }
        let randomLocal = Self.looksRandom(local)
        let gibberishDomain = Self.looksGibberishDomain(domain)
        let lookalike = Self.isLookalikeDomain(domain)
        // Personal/Hide My Email domains never supply the auto-trash
        // signal through local-part randomness alone: plenty of real
        // people have addresses like account.123456@gmail.com.
        let randomSignal = randomLocal && !isPersonal && !isHideMyEmail
        let suspiciousSender = throwaway || randomSignal || gibberishDomain || lookalike
        // Strong fabricated-sender signal: random local part or a
        // look-alike domain. Used for fake "Re:" and chess/school mail,
        // where a TLD (throwaway or country) alone proves nothing.
        let strongSenderSignal = randomSignal || lookalike

        if chessTournament {
            if strongSenderSignal {
                return .trash(category: "Misdirected school mail",
                              reason: "Chess tournament mail for someone else")
            }
            return .borderline(reason: "Chess tournament mail from an unknown sender")
        }

        // Brand impersonation signal, computed before category rules so
        // a strong scam phrase plus impersonation can trash even from a
        // normal-looking domain. The display name must be essentially
        // the brand (exactly, or brand + corporate suffix like Support /
        // Alerts / Rewards): "Apple Smith" is a person, not Apple.
        // Hide My Email forwards are exempt: the brand name is expected.
        var impersonation: (brand: String, aligned: Bool)?
        var brandMention: String?
        for brand in Self.brands {
            let aligned = brand.domains.contains {
                domain == $0 || domain.hasSuffix("." + $0)
            }
            if Self.nameIsEssentiallyBrand(normalizedName, brand: brand.name) {
                if aligned { return .keep }
                if !isHideMyEmail {
                    impersonation = (brand.name, aligned)
                }
                break
            }
            let pitchWords = ["kit", "reward", "rewards", "prize", "claim",
                              "won", "gift", "alert", "suspended", "verify",
                              "payment", "refund", "locked", "blocked"]
            if brandMention == nil && !aligned &&
                Self.containsPhrase(subject, brand.name) &&
                pitchWords.contains(where: { Self.containsPhrase(subject, $0) }) {
                brandMention = brand.name
            }
        }

        // 3. Category keyword rules. Name and subject are checked
        //    separately (a phrase must not span the field boundary),
        //    phrases are deduplicated and overlaps count once.
        //    Trash needs: a suspicious sender with any hit, OR a strong
        //    scam phrase plus a second distinct signal (a hit in a
        //    different category, or brand impersonation). Two generic
        //    phrases, or one generic phrase, never trash alone.
        let hits = Self.categoryHits(name: name, subject: subject)
        if let first = hits.first {
            if suspiciousSender {
                return .trash(category: first.category, reason: first.reason)
            }
            let strongHits = hits.filter { $0.strong }
            if let strong = strongHits.first {
                let otherCategory = hits.contains { $0.category != strong.category }
                if otherCategory || impersonation != nil {
                    return .trash(category: strong.category,
                                  reason: strong.reason + " with impersonation or threat phrasing")
                }
            }
            return .borderline(
                reason: "Possible \(first.category.lowercased()) from an unknown sender")
        }

        // 4. Brand impersonation without a category hit. Trash only
        //    with a second signal: suspicious domain, or free-mail
        //    sender using the brand as its display name. A subject-line
        //    brand mention with a pitch word is borderline at most
        //    unless the sender is suspicious. This keeps LinkedIn job
        //    alerts mentioning Apple, CIBC alerts, CRA notices and
        //    Hide My Email forwards safe.
        if let impersonation = impersonation {
            if suspiciousSender || isPersonal {
                return .trash(category: "Impersonation",
                              reason: "Pretends to be \(impersonation.brand.capitalized) from \(domain)")
            }
            return .borderline(
                reason: "Display name is \(impersonation.brand.capitalized) but domain is \(domain)")
        }
        if let brandMention = brandMention {
            if suspiciousSender {
                return .trash(category: "Impersonation",
                              reason: "Pretends to be \(brandMention.capitalized) from \(domain)")
            }
            return .borderline(
                reason: "Mentions \(brandMention.capitalized) but is not from its domain")
        }

        // 5. Fake "Re:"/"Fwd:". The sender itself must look fabricated
        //    (random local part or look-alike domain). A throwaway or
        //    gibberish domain alone is not enough.
        let trimmedSubject = subject.trimmingCharacters(in: .whitespaces)
        let replyStyle = trimmedSubject.hasPrefix("re:") ||
            trimmedSubject.hasPrefix("re :") ||
            trimmedSubject.hasPrefix("fwd:") ||
            trimmedSubject.hasPrefix("fw:")
        if replyStyle && strongSenderSignal && !isPersonal && !isHideMyEmail {
            return .trash(category: "Fake reply",
                          reason: "Fake Re: subject from a fabricated sender")
        }

        // 6. Misdirected school / community mailings. A country TLD
        //    alone (.cl/.ro/.br) is not evidence; the sender must look
        //    fabricated or otherwise suspicious.
        let schoolPhrases = [
            "daily operations report", "daily site operations",
            "circle reading log", "glass sword report", "selection report",
            "readers circle", "choir rehearsal", "poetry slam",
            "board game night", "yoga reminder", "literary circle",
            "reading log"
        ]
        if schoolPhrases.contains(where: { Self.containsPhrase(subject, $0) }) {
            if strongSenderSignal {
                return .trash(category: "Misdirected school mail",
                              reason: "School mailing addressed to someone else")
            }
            return .borderline(reason: "Looks like a school mailing for someone else")
        }

        // 7. Throwaway domain with a fabricated local part or gibberish
        //    domain: two independent signals, a clear bulk-scam pattern.
        if throwaway && (randomSignal || gibberishDomain) {
            return .trash(category: "Throwaway sender",
                          reason: "Fabricated sender on a throwaway domain (\(domain))")
        }

        // 8. Borderline leftovers. Leave them and report.
        if throwaway {
            return .borderline(reason: "Unknown sender on a throwaway domain (\(domain))")
        }
        if replyStyle && !isPersonal && !isHideMyEmail {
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

    static func normalizeWords(_ text: String) -> String {
        let words = text.lowercased().split { !$0.isLetter && !$0.isNumber }
        return words.joined(separator: " ")
    }

    /// True when the display name is essentially just the brand:
    /// exactly the brand, or the brand plus corporate suffix words
    /// ("CIBC Alerts", "Sobeys Rewards", "McAfee Protection").
    /// "Apple Smith" and "Amazon Fan Club" do not qualify.
    static func nameIsEssentiallyBrand(_ normalizedName: String, brand: String) -> Bool {
        let brandWords = normalizeWords(brand)
        if normalizedName == brandWords { return true }
        let suffixes: Set<String> = [
            "support", "alerts", "alert", "security", "rewards", "reward",
            "team", "inc", "canada", "protection", "services", "service",
            "official", "account", "accounts", "billing", "care",
            "notifications", "notification", "news", "store"
        ]
        let nameWords = normalizedName.split(separator: " ").map(String.init)
        let brandWordList = brandWords.split(separator: " ").map(String.init)
        guard nameWords.count > brandWordList.count,
              Array(nameWords.prefix(brandWordList.count)) == brandWordList
        else { return false }
        let rest = nameWords.dropFirst(brandWordList.count)
        return rest.count <= 2 && rest.allSatisfy { suffixes.contains($0) }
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
            let vowels = letters.filter { "aeiouy".contains($0) }.count
            if vowels == 0 { return true }
            if Double(vowels) / Double(letters.count) < 0.12 && letters.count >= 10 { return true }
        }
        // Mixed-case gibberish in the original, e.g. lPVKfYLf. Ordinary
        // CamelCase names (JohnSmith) carry vowels and pass.
        let hasUpper = local.contains { $0.isUppercase }
        let hasLower = local.contains { $0.isLowercase }
        if hasUpper && hasLower && letters.count >= 7 {
            let vowels = letters.filter { "aeiouy".contains($0) }.count
            if vowels <= 1 { return true }
        }
        return false
    }

    /// Gibberish registrable label, e.g. bkxncrshz.us. "y" counts as a
    /// vowel: myshopify, skyscanner, gymshark and chrysler are real
    /// words. Ordinary words (zenithdesk, mintpigeon, lemonriver) pass;
    /// those are caught by their throwaway TLD plus a keyword/brand hit.
    static func looksGibberishDomain(_ domain: String) -> Bool {
        if knownLegitBrandDomains.contains(domain) { return false }
        let labels = domain.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        let label = labels[labels.count - 2]
        let letters = label.filter { $0.isLetter }
        guard letters.count >= 8 else { return false }
        let vowels = letters.filter { "aeiouy".contains($0) }.count
        if vowels == 0 { return true }
        return Double(vowels) / Double(letters.count) < 0.12
    }

    /// Look-alike domain: a whole label or hyphen segment equals the
    /// brand ("apple-verify-login.com", "paypal.secure-login.net"), or
    /// a label is edit-distance 1 from the brand ("paypa1.com" style
    /// typosquats with a swapped letter). Substring containment never
    /// counts, so thebay.com (ebay), applebees.com (apple),
    /// interactivebrokers.ca (interac), nortonrosefulbright.com
    /// (norton), seattlekraken.com (kraken) and googlegroups.com
    /// (google) are all safe.
    static func isLookalikeDomain(_ domain: String) -> Bool {
        if knownLegitBrandDomains.contains(domain) { return false }
        let labels = domain.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        // Registrable label plus any subdomain labels, split on hyphens.
        var segments: [String] = []
        for label in labels.dropLast() {
            segments.append(label)
            segments.append(contentsOf: label.split(separator: "-").map(String.init))
        }
        for brand in brands {
            let brandSquashed = brand.name.filter { $0.isLetter || $0.isNumber }
            guard brandSquashed.count >= 4 else { continue }
            let aligned = brand.domains.contains {
                domain == $0 || domain.hasSuffix("." + $0)
            }
            if aligned { continue }
            for segment in segments {
                let clean = segment.filter { $0.isLetter || $0.isNumber }
                if clean == brandSquashed { return true }
                if clean.count >= 5,
                   abs(clean.count - brandSquashed.count) <= 1,
                   editDistance(clean, brandSquashed) == 1 {
                    return true
                }
            }
        }
        return false
    }

    private static func editDistance(_ a: String, _ b: String) -> Int {
        let aChars = Array(a), bChars = Array(b)
        if aChars.isEmpty { return bChars.count }
        if bChars.isEmpty { return aChars.count }
        var previous = Array(0...bChars.count)
        for i in 1...aChars.count {
            var current = [i] + Array(repeating: 0, count: bChars.count)
            for j in 1...bChars.count {
                current[j] = min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (aChars[i - 1] == bChars[j - 1] ? 0 : 1))
            }
            previous = current
        }
        return previous[bChars.count]
    }

    private struct Hit {
        var category: String
        var reason: String
        var strong: Bool
    }

    /// Distinct scam-phrase hits. Phrases are deduplicated after
    /// normalization ("one-time password" and "one time password" are
    /// the same phrase), overlapping phrases from the same rule count
    /// once (the longest match wins), and name/subject are checked
    /// separately so a phrase cannot span the field boundary.
    ///
    /// Strong phrases are scam-specific (casino brands, kit scams,
    /// account-locked threats). Generic phrases (urgency, billing,
    /// verification) are weak: they only trash with a suspicious sender.
    private static func categoryHits(name: String, subject: String) -> [Hit] {
        let rules: [(strong: [String], generic: [String],
                     category: String, reason: String)] = [
            (["spinrise", "riviera spin", "winberry", "30bet", "magicwin",
              "vegasino", "vegacino", "faircrown", "free spins",
              "access inactive", "casino bonus", "bonus spins",
              "spins waiting"],
             ["welcome bonus", "welcome offer", "500 welcome"],
             "Casino spam", "Casino bonus spam"),
            (["account locked", "account blocked", "account suspended",
              "account will be closed", "account will be deleted",
              "photos and videos will be deleted",
              "storage renewal failed", "storage blocked",
              "update payment or lose", "lose your data",
              "mailbox is full"],
             ["photos will be deleted", "videos will be deleted",
              "will be deleted tonight", "deleted tonight",
              "storage is full", "storage full", "cloud storage",
              "payment failed", "payment declined", "renewal failed",
              "final warning", "verify your account",
              "verify your password", "password expires",
              "mailbox full", "quota exceeded",
              "act now", "within 24 hours"],
             "Fake account threat", "Fake account or storage threat"),
            (["medicare kit", "winter safety kit", "winter roadside kit",
              "steak sampler", "gift wrap desk",
              "claim your prize", "claim it before", "free kit",
              "safety kit is waiting", "kit is ready to claim",
              "gift card waiting", "prize waiting", "gift is waiting"],
             ["roadside kit", "holiday match", "you've won",
              "you have won"],
             "Fake prize or kit", "Fake prize or free-kit offer"),
            (["password verification"],
             ["one-time password", "verification code",
              "your otp", "otp code", "activation code"],
             "Fake verification code", "Fake OTP or password code"),
            (["honeyboost", "viagra", "cialis", "weight loss gummies",
              "pharmacy discount", "male enhancement"],
             [],
             "Pharma spam", "Pharma spam"),
            ([],
             ["iptv"],
             "IPTV spam", "IPTV spam")
        ]
        var hits: [Hit] = []
        for rule in rules {
            // Dedupe by normalized phrase; a phrase listed as both
            // strong and generic (after normalization) counts as strong.
            var seen: Set<String> = []
            var matched: [(phrase: String, strong: Bool)] = []
            for (phrases, strong) in [(rule.strong, true), (rule.generic, false)] {
                for phrase in phrases {
                    let normalized = normalizeWords(phrase)
                    guard !seen.contains(normalized) else { continue }
                    seen.insert(normalized)
                    if containsPhrase(name, phrase) || containsPhrase(subject, phrase) {
                        matched.append((normalized, strong))
                    }
                }
            }
            // Overlapping phrases count once: drop any matched phrase
            // that is a word-sequence subsequence of a longer matched
            // phrase in the same rule.
            let kept = matched.filter { candidate in
                !matched.contains { other in
                    other.phrase != candidate.phrase &&
                    (" " + other.phrase + " ").contains(" " + candidate.phrase + " ")
                }
            }
            for match in kept {
                hits.append(Hit(category: rule.category, reason: rule.reason,
                                strong: match.strong))
            }
        }
        // Strong hits first so the reported category is the serious one.
        return hits.sorted { $0.strong && !$1.strong }
    }
}
