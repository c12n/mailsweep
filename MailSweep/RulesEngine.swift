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
/// - Look-alike detection works on the registrable label and its
///   hyphen segments only, never subdomains (apple.stackexchange.com
///   is Stack Exchange, not Apple) and never substrings: thebay.com,
///   applebees.com, interactivebrokers.ca and seattlekraken.com are
///   real businesses.
/// - A throwaway TLD alone only adds weight: with a generic phrase it
///   needs a second signal (a strong phrase or brand impersonation)
///   before trashing. ".us" is not throwaway (zoom.us). Country TLDs
///   (.cl/.ro/.br) prove nothing by themselves.
/// - A brand display name aligned only through a free-mail or Hide My
///   Email domain (Google on gmail.com, Apple via icloud.com) is not
///   an automatic keep: the category rules still run.
struct RulesEngine: Sendable {
    var allowlist: Set<String>

    static let defaultAllowlist: [String] = [
        "google.com", "youtube.com", "googlemail.com", "googlegroups.com",
        "googleusercontent.com",
        "amazon.ca", "amazon.com", "amazon.co.uk", "amazonaws.com",
        "apple.com", "apple.ca", "icloud.com", "me.com", "mac.com",
        "microsoft.com",
        "kraken.com", "kraken.io", "seattlekraken.com", "gitkraken.com",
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
        "gymshark.com", "chrysler.com",
        "cibc.ca", "scotiabank.ca", "paypal.co.uk", "paypal.me",
        "amazon.de", "amazon.fr", "ebay.co.uk", "google.ca",
        "apple.news", "microsoft.ca", "rbcroyalbank.com",
        "microsoftonline.com", "tdinsurance.com", "aircanada.ca",
        "amazon.jobs", "aexp.com", "caasco.com", "ama.ab.ca",
        "bcaa.com",
        // SaaS tenant hosts: brand tenants send from subdomains of
        // these (wealthsimple.zendesk.com, apple.myworkdayjobs.com).
        "zendesk.com", "myworkdayjobs.com", "greenhouse.io",
        "lever.co", "icims.com", "freshdesk.com",
        "tdcanadatrust.com", "scotiaonline.com",
        "bmoinvestorline.com", "office.com",
        "paypal-communication.com", "royalbank.com", "mysunlife.ca",
        "caaquebec.com", "caaniagara.ca", "caaatlantic.ca",
        "aeroplan.ca", "amazon.ae", "amazon.sa", "amazon.eg",
        "freshdesk.com"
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
        "telusplanet.net",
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
        ("caa", ["caa.ca", "caasco.com", "ama.ab.ca", "bcaa.com",
                 "caaquebec.com", "caaniagara.ca", "caaatlantic.ca"]),
        ("sun life", ["sunlife.ca", "sunlife.com", "mysunlife.ca"]),
        ("amazon", ["amazon.ca", "amazon.com", "amazon.co.uk", "amazonaws.com",
                    "amazon.de", "amazon.fr", "amazon.jobs", "amazon.ae",
                    "amazon.sa", "amazon.eg"]),
        ("apple", ["apple.com", "apple.ca", "icloud.com", "me.com", "mac.com",
                   "apple.news"]),
        ("icloud", ["apple.com", "icloud.com", "me.com", "mac.com"]),
        ("google", ["google.com", "gmail.com", "googlemail.com", "google.ca",
                    "googlegroups.com", "googleusercontent.com", "youtube.com"]),
        ("microsoft", ["microsoft.com", "microsoft.ca", "microsoftonline.com",
                       "office.com", "outlook.com", "live.com", "hotmail.com"]),
        ("outlook", ["microsoft.com", "microsoft.ca", "microsoftonline.com",
                     "outlook.com", "live.com", "hotmail.com"]),
        ("paypal", ["paypal.com", "paypal.ca", "paypalobjects.com",
                    "paypal.co.uk", "paypal.me", "paypal-communication.com"]),
        ("netflix", ["netflix.com"]),
        ("mcafee", ["mcafee.com"]),
        ("norton", ["norton.com", "nortonrosefulbright.com"]),
        ("td bank", ["td.com", "tdbank.com", "tdinsurance.com", "tdcanadatrust.com"]),
        ("cibc", ["cibc.com", "cibc.ca"]),
        ("scotiabank", ["scotiabank.com", "scotiabank.ca", "scotiaonline.com"]),
        ("rbc", ["rbc.com", "rbcroyalbank.com", "royalbank.com"]),
        ("bmo", ["bmo.com", "bmoinvestorline.com"]),
        ("canada post", ["canadapost.ca", "canadapost-postescanada.ca"]),
        ("cra", ["cra-arc.gc.ca", "canada.ca"]),
        ("canada revenue agency", ["cra-arc.gc.ca", "canada.ca"]),
        ("revenue agency", ["cra-arc.gc.ca", "canada.ca"]),
        ("interac", ["interac.ca"]),
        ("aeroplan", ["aeroplan.com", "aeroplan.ca", "aircanada.com", "aircanada.ca"]),
        ("air canada", ["aircanada.com", "aircanada.ca", "aeroplan.ca"]),
        ("linkedin", ["linkedin.com"]),
        ("patreon", ["patreon.com"]),
        ("workday", ["workday.com", "myworkday.com"]),
        ("american express", ["americanexpress.com", "aexp.com"]),
        ("amex", ["americanexpress.com", "aexp.com"]),
        ("ebay", ["ebay.ca", "ebay.com", "ebay.co.uk", "thebay.com", "thunderbay.ca"]),
        ("koho", ["koho.ca"]),
        ("pc financial", ["pcfinancial.ca"]),
        ("kraken", ["kraken.com", "kraken.io", "seattlekraken.com", "gitkraken.com"]),
        ("wealthsimple", ["wealthsimple.com"]),
        ("starlink", ["starlink.com"]),
        ("twitch", ["twitch.tv"])
    ]

    /// Domains that contain a brand string but are real businesses.
    /// Checked before look-alike detection.
    private static let knownLegitBrandDomains: Set<String> = [
        "thebay.com", "thunderbay.ca", "interactivebrokers.ca",
        "applebees.com", "apple.ca", "nortonrosefulbright.com",
        "seattlekraken.com", "gitkraken.com", "kraken.io",
        "googlegroups.com",
        "googlemail.com", "paypal.ca", "amazon.co.uk", "sobeys.ca",
        "googleusercontent.com", "amazonaws.com", "paypalobjects.com",
        "myshopify.com", "skyscanner.com", "gymshark.com",
        "chrysler.com", "zoom.us", "cibc.ca", "scotiabank.ca",
        "paypal.co.uk", "paypal.me", "amazon.de", "amazon.fr",
        "ebay.co.uk", "google.ca", "apple.news", "microsoft.ca",
        "rbcroyalbank.com", "microsoftonline.com", "tdinsurance.com",
        "aircanada.ca", "amazon.jobs"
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

        // 0. Exact-address allowlist wins over every rule, for
        //    every domain including personal and Hide My Email:
        //    the user explicitly exempted this sender (Settings,
        //    or "Never trash this sender" in the results list).
        if allowlist.contains(email) { return .keep }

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
        // Hide My Email relay addresses encode the original sender:
        // service_at_paypal_com_<hash>@icloud.com. Decoding restores
        // allowlist protection for forwarded mail (the Rumble rule
        // above already ran, so it still wins).
        if isHideMyEmail, let relay = Self.hideMyEmailRelayDomain(email),
           isAllowlisted(relay) {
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
        // Fabricated-sender signals other than the TLD. A throwaway TLD
        // on its own is the weakest signal: real businesses use .xyz
        // and .top, so throwaway plus one generic phrase ("payment
        // failed") is borderline, not trash. It needs a second
        // independent signal: a strong scam phrase, brand
        // impersonation, or one of these fabricated-sender signals.
        let fabricatedSender = randomSignal || gibberishDomain || lookalike
        // Strong fabricated-sender signal: a highly random local part
        // (xyz.32.125901, mixed-case gibberish) or a look-alike domain.
        // Ordinary random-looking locals (ticket.123456, JSchmidt) are
        // transactional/name-like and never enough on their own. Used
        // for fake "Re:" and chess/school mail, where a TLD alone
        // proves nothing.
        let strongSenderSignal = lookalike ||
            (Self.looksHighlyRandom(local) && !isPersonal && !isHideMyEmail)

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
            // Aligned: a known brand domain, or the registrable label
            // is exactly the brand on any country/second-level TLD
            // (americanexpress.ca, wealthsimple.ca, amazon.co.jp,
            // paypal.com.au). A throwaway TLD is the exception:
            // paypal.xyz is a scam registration, not PayPal.
            let brandSquashed = brand.name.filter { $0.isLetter || $0.isNumber }
            let aligned = brand.domains.contains {
                domain == $0 || domain.hasSuffix("." + $0)
            } || (!throwaway && Self.isPlausibleCountryDomain(domain, brand: brand.name) &&
                  Self.registrableLabel(domain) == brandSquashed)
            if Self.nameIsEssentiallyBrand(normalizedName, brand: brand.name) {
                // Aligned through a real brand domain: never touched.
                // Aligned only through free-mail or Hide My Email
                // (Google on gmail.com, Microsoft on hotmail.com, Apple
                // via icloud.com) is not proof of anything: skip the
                // impersonation charge, but let the category rules
                // below judge the subject like any other mail.
                if aligned && !isPersonal && !isHideMyEmail { return .keep }
                if !aligned && !isHideMyEmail {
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
        //    Trash needs: a fabricated sender with any hit, a throwaway
        //    TLD with a strong phrase or impersonation, OR a strong
        //    scam phrase plus a second distinct signal (a strong hit
        //    in a different category, or brand impersonation). Two
        //    generic phrases, or one generic phrase, never trash alone,
        //    and a throwaway TLD plus one generic phrase is borderline:
        //    a real .xyz business saying "payment failed" is kept.
        let hits = Self.categoryHits(name: name, subject: subject)
        if let first = hits.first {
            let hardThrowaway = [".sbs", ".ink", ".web.id", ".my.id", ".cfd"]
                .contains { domain.hasSuffix($0) }
            // A generic OTP phrase on its own is what real sign-in
            // mail looks like. A mixed-case or otherwise random
            // looking local part (automated senders use those too)
            // is not enough to trash it: that needs independent
            // evidence, meaning brand impersonation, a look-alike
            // domain, or a fabricated sender on a hard throwaway
            // domain. Anything less is borderline.
            let otpOnlyGeneric = hits.allSatisfy {
                !$0.strong && $0.category == "Fake verification code"
            }
            if otpOnlyGeneric && impersonation == nil && !lookalike &&
                brandMention == nil &&
                !(hardThrowaway && randomSignal) {
                return .borderline(
                    reason: "Possible fake verification code from an unknown sender")
            }
            if fabricatedSender {
                return .trash(category: first.category, reason: first.reason)
            }
            // Throwaway plus a strong phrase trashes only with
            // impersonation, or when the strong phrase is
            // scam-specific (casino, kit, pharma). A lone account
            // threat ("Account locked") from a real business is
            // borderline on soft AND hard throwaway TLDs alike
            // (mirror.xyz, an ordinary .ink or .cfd sender): real
            // services send those. The known hard-TLD campaigns
            // carry a second signal (storage blocked plus payment
            // failed plus photos deleted, a casino brand plus a
            // welcome offer, impersonation), so they still trash.
            let loneAccountThreat = hits.count == 1 && hits[0].strong &&
                hits[0].category == "Fake account threat"
            if throwaway && (impersonation != nil ||
                             (hardThrowaway && !loneAccountThreat &&
                              hits.contains(where: { $0.strong })) ||
                             hits.contains(where: {
                                 $0.strong &&
                                 $0.category != "Fake account threat"
                             })) {
                return .trash(category: first.category, reason: first.reason)
            }
            // Brand-exact generic domain (paypal.io, cibc.net)
            // plus impersonation plus any scam phrase trashes;
            // the same domain with benign mail is borderline.
            if let impersonation = impersonation,
               Self.registrableLabel(domain) ==
                   impersonation.brand.filter({ $0.isLetter || $0.isNumber }) {
                return .trash(category: first.category, reason: first.reason)
            }
            let strongHits = hits.filter { $0.strong }
            if let strong = strongHits.first {
                // Two distinct STRONG categories, or strong plus brand
                // impersonation. Strong plus a generic phrase is not
                // enough: real unlock/OTP mail reads "Account locked:
                // your verification code" and "Password verification:
                // verify your account", including via Hide My Email.
                let otherStrongCategory = strongHits.contains {
                    $0.category != strong.category
                }
                if otherStrongCategory || impersonation != nil {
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
            // Personal-domain brand display name alone is not enough:
            // a benign subject ("Dinner Saturday?") from someone
            // named CIBC on gmail is borderline at most. It needs a
            // pitch/threat word in the subject (category hits were
            // already handled above).
            let pitchWords = ["verify", "alert", "suspended", "locked",
                              "blocked", "payment", "refund", "claim",
                              "prize", "reward", "gift", "kit", "account",
                              "security", "update", "confirm", "won"]
            let personalPitch = isPersonal && pitchWords.contains {
                Self.containsPhrase(subject, $0)
            }
            if suspiciousSender || personalPitch {
                return .trash(category: "Impersonation",
                              reason: "Pretends to be \(impersonation.brand.capitalized) from \(domain)")
            }
            return .borderline(
                reason: "Display name is \(impersonation.brand.capitalized) but domain is \(domain)")
        }
        if let brandMention = brandMention {
            // Bare throwaway TLD is not enough here either: a real
            // .xyz business confirming "Your PayPal payment was
            // received" is kept. Fabricated sender required.
            if fabricatedSender {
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
        // Apostrophes join, never split: "won't" is one word and
        // must not match the pitch word "won" (My Apple order
        // won't arrive). Both sides normalize the same way, so
        // "you've won" still matches itself.
        let joined = text.lowercased()
            .replacingOccurrences(of: "'", with: "")
            .replacingOccurrences(of: "\u{2019}", with: "")
        let words = joined.split { !$0.isLetter && !$0.isNumber }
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
            "official", "account", "accounts", "billing",
            "notifications", "notification", "store"
        ]
        let nameWords = normalizedName.split(separator: " ").map(String.init)
        let brandWordList = brandWords.split(separator: " ").map(String.init)
        guard nameWords.count > brandWordList.count,
              Array(nameWords.prefix(brandWordList.count)) == brandWordList
        else { return false }
        let rest = nameWords.dropFirst(brandWordList.count)
        return rest.count <= 2 && rest.allSatisfy { suffixes.contains($0) }
    }

    /// Transactional local-part prefixes. ticket.123456, case.0012345,
    /// reply.98765 and order.123456 are helpdesk/order systems, not
    /// fabricated senders.
    private static let transactionalPrefixes: Set<String> = [
        "ticket", "case", "reply", "order", "invoice", "receipt",
        "shipment", "tracking", "support", "billing", "account",
        "customer", "service", "notification", "notifications",
        "alert", "alerts", "noreply", "no-reply", "donotreply",
        "booking", "reservation", "confirmation", "reference", "ref",
        "help", "info", "user", "mail", "shop",
        "inv", "pay", "otp", "auth", "msg",
        "sms", "txn", "svc", "crm", "pkg", "rsvp", "mktg"
    ]

    /// Random-string local parts like "xyz.32.125901" or "lPVKfYLf".
    /// Takes the local part in its original case. Transactional
    /// prefixes with a number and name-like CamelCase (JSchmidt,
    /// MSchwartz: initials plus a capitalized surname) are not random.
    static func looksRandom(_ local: String) -> Bool {
        if looksHighlyRandom(local) { return true }
        let value = local.lowercased()
        // word.123456: only random when the word part is short or
        // vowel-poor gibberish (xyz.125901), never for real words
        // (ticket.123456, billing.123456).
        if let match = value.range(of: #"^([a-z]+)[._-]\d{5,}$"#,
                                   options: .regularExpression) {
            let word = String(value[match].prefix { $0.isLetter })
            if transactionalPrefixes.contains(word) { return false }
            // Only vowel-poor gibberish prefixes count. Real words
            // and abbreviations (john.12345, inv-004512, pay-99881,
            // otp-12345, auth-12345, msg-98765) are ordinary
            // corporate/transactional senders.
            let vowels = word.filter { "aeiouy".contains($0) }.count
            if vowels == 0 && word.count >= 3 { return true }
            return false
        }
        // Corporate suffixes make a consonant-heavy local part a
        // business name (schmidtllc, schwartzllp), not gibberish.
        var letters = value.filter { $0.isLetter }
        for suffix in ["llc", "llp", "inc", "corp", "ltd"] {
            if letters.hasSuffix(suffix) {
                letters = String(letters.dropLast(suffix.count))
                break
            }
        }
        if letters.count >= 8 {
            let vowels = letters.filter { "aeiouy".contains($0) }.count
            if vowels == 0 { return true }
            // Same bar as the domain rule: low ratio only at 12+.
            if Double(vowels) / Double(letters.count) < 0.12 && letters.count >= 12 { return true }
        }
        return false
    }

    /// Highly fabricated local parts: digit-group patterns
    /// (xyz.32.125901) or mixed-case gibberish with many case
    /// transitions (lPVKfYLf). Name-like CamelCase has at most two
    /// transitions (JSchmidt, MSchwartz, JohnSmith) and never counts.
    static func looksHighlyRandom(_ local: String) -> Bool {
        let value = local.lowercased()
        if value.range(of: #"\d+\.\d{4,}"#, options: .regularExpression) != nil {
            // case.0012345 style single transactional group is handled
            // in looksRandom; two numeric groups is the scam pattern,
            // unless a transactional word leads (ticket.12.3456).
            // Lead words across separators: no_reply.12.3456,
            // no.reply.12.3456 and do_not_reply.12.3456 are
            // transactional, xyz.32.125901 is not.
            let lead = value.prefix { !$0.isNumber }
                .filter { $0.isLetter }
            let transactional = transactionalPrefixes.contains {
                $0.filter { $0.isLetter } == lead
            }
            if transactional { return false }
            // Name-like leads (j.doe.2019.12345) and purely
            // numeric locals (780.555.1234, a phone number) are
            // real address shapes. The scam pattern leads with
            // vowel-less gibberish (xyz.32.125901).
            if lead.isEmpty { return false }
            if lead.contains(where: { "aeiou".contains($0) }) {
                return false
            }
            return true
        }
        // Mc/Mac surnames (McFlynn, McGlynn, McBryde) are names.
        if local.hasPrefix("Mc") || local.hasPrefix("Mac") { return false }
        // Acronym plus word (CBCNews, BBCNewsAlerts) is a newsroom
        // mailbox, not mixed-case gibberish.
        if local.range(of: #"^[A-Z]{2,}[A-Z][a-z]+([A-Z][a-z]+)*$"#,
                       options: .regularExpression) != nil {
            return false
        }
        let letters = value.filter { $0.isLetter }
        let hasUpper = local.contains { $0.isUppercase }
        let hasLower = local.contains { $0.isLowercase }
        if hasUpper && hasLower && letters.count >= 7 {
            var transitions = 0
            var previousUpper: Bool?
            for char in local where char.isLetter {
                let upper = char.isUppercase
                if let previous = previousUpper, previous != upper {
                    transitions += 1
                }
                previousUpper = upper
            }
            let vowels = letters.filter { "aeiouy".contains($0) }.count
            if transitions >= 3 && vowels <= 1 { return true }
        }
        return false
    }

    /// Multi-part public suffixes, so the registrable label of
    /// mail.example.co.uk is "example", not "co".
    private static let publicSuffixes: Set<String> = [
        "co.uk", "org.uk", "me.uk", "com.au", "net.au", "org.au",
        "co.nz", "com.br", "co.jp", "gc.ca", "com.mx", "co.in",
        "com.sg", "com.hk", "co.za", "com.ar", "com.co",
        "com.tr", "com.cn", "com.tw", "co.kr", "co.il", "co.th",
        "ab.ca", "on.ca", "bc.ca", "web.id", "my.id"
    ]

    /// The registrable label of a domain: "example" in
    /// mail.example.co.uk, "oracle" in cloud.oracle.com.
    static func registrableLabel(_ domain: String) -> String? {
        let labels = domain.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return nil }
        if labels.count >= 3,
           publicSuffixes.contains(labels.suffix(2).joined(separator: ".")) {
            return labels[labels.count - 3]
        }
        return labels[labels.count - 2]
    }

    /// True when the domain ends in a country-code TLD or a known
    /// multi-part public suffix, so a registrable label exactly
    /// matching a brand is that brand's country domain
    /// (wealthsimple.ca, amazon.co.jp, amazon.com.tr). A generic
    /// TLD (paypal.io, cibc.net, koho.shop) proves nothing: anyone
    /// can register those, so alignment there needs the brand's
    /// explicit domain list.
    static func hasCountrySuffix(_ domain: String) -> Bool {
        let labels = domain.split(separator: ".").map(String.init)
        guard let tld = labels.last else { return false }
        if publicSuffixes.contains(labels.suffix(2).joined(separator: ".")) {
            return true
        }
        // Real country TLDs only. Two-letter TLDs marketed as
        // generic (.io, .co, .me, .tv, .ai) are registrable by
        // anyone and prove nothing.
        // ".us" is deliberately absent: zoom.us is real and
        // allowlisted, but paypal.us is not PayPal (its domain is
        // paypal.com), so a brand label on .us proves nothing.
        let countryTLDs: Set<String> = [
            "ca", "uk", "au", "nz", "jp", "de", "fr", "es", "it",
            "br", "mx", "in", "sg", "hk", "za", "ar", "tr", "cn",
            "tw", "kr", "il", "th", "ie", "ch", "at", "be", "nl",
            "se", "no", "dk", "fi", "pl", "pt", "gr", "cz", "hu",
            "ro", "cl", "pe", "ve", "uy", "py", "ec", "gt", "do",
            "pa", "cr", "sv", "hn", "ni", "bo",
            "ae", "sa", "eg", "qa", "kw", "om", "bh", "jo", "lb",
            "iq", "ir", "pk", "bd", "lk", "np", "mm", "kh", "vn",
            "ph", "id", "my", "ng", "ke", "gh", "ma", "tn", "dz",
            "ly", "et", "tz", "ug", "ao", "zm", "zw", "sn", "ci",
            "cm", "ua", "ru", "by", "kz", "uz", "ge", "am", "az",
            "md", "al", "rs", "hr", "ba", "me", "mk", "bg", "sk",
            "si", "lt", "lv", "ee", "is", "lu", "mt", "cy"
        ]
        return countryTLDs.contains(tld)
    }

    /// Country code of a domain suffix: "uk" for amazon.co.uk,
    /// "tr" for amazon.com.tr, "ca" for wealthsimple.ca.
    static func countrySuffixCode(_ domain: String) -> String? {
        guard hasCountrySuffix(domain) else { return nil }
        return domain.split(separator: ".").last.map(String.init)
    }

    /// Brand label on a country TLD only aligns when that country
    /// is plausible for the brand: Canadian banks align on .ca, not
    /// .co.uk (cibc.co.uk is not CIBC). Global brands align on the
    /// major country suffixes (amazon.com.tr, paypal.de).
    static func isPlausibleCountryDomain(_ domain: String, brand: String) -> Bool {
        guard let code = countrySuffixCode(domain) else { return false }
        let canadian: Set<String> = [
            "sobeys", "caa", "sun life", "td bank", "cibc",
            "scotiabank", "rbc", "bmo", "canada post", "cra",
            "canada revenue agency", "revenue agency", "interac",
            "aeroplan", "air canada", "koho", "pc financial",
            "wealthsimple"
        ]
        if canadian.contains(brand) {
            return code == "ca"
        }
        let global: Set<String> = [
            "ca", "uk", "au", "nz", "jp", "de", "fr", "es",
            "it", "br", "mx", "in", "sg", "hk", "za", "ar", "tr",
            "cn", "tw", "kr", "il", "th", "ie", "ch", "at", "be",
            "nl", "se", "no", "dk", "fi", "pl", "pt",
            "ae", "sa", "eg", "qa", "kw", "om", "bh", "jo", "lb",
            "pk", "bd", "lk", "vn", "ph", "id", "my", "ng", "ke",
            "gh", "ma", "tn", "dz", "ua", "kz", "rs", "hr", "bg",
            "sk", "si", "lt", "lv", "ee", "is", "lu", "mt", "cy"
        ]
        return global.contains(code)
    }

    /// Decodes a Hide My Email relay local part. Real Apple relay
    /// addresses carry TWO trailing tokens:
    /// name_at_gmail_com_token1_token2@icloud.com -> gmail.com.
    /// The sender local part may itself contain "_at_", so split
    /// on the LAST occurrence. A one-token variant is also
    /// accepted when stripping two would leave no domain.
    /// Returns nil when the address is not relay-shaped.
    static func hideMyEmailRelayDomain(_ email: String) -> String? {
        let local = localPart(of: email).lowercased()
        guard let range = local.range(of: "_at_", options: .backwards)
        else { return nil }
        let rest = String(local[range.upperBound...])
        let parts = rest.split(separator: "_").map(String.init)
        func plausible(_ domainParts: [String]) -> Bool {
            domainParts.count >= 2 && domainParts.allSatisfy({ part in
                !part.isEmpty && part.allSatisfy {
                    $0.isLetter || $0.isNumber || $0 == "-"
                }
            }) && (domainParts.last?.allSatisfy { $0.isLetter } ?? false)
        }
        // Prefer stripping both relay tokens; fall back to one.
        if parts.count >= 4 {
            let two = Array(parts.dropLast(2))
            if plausible(two) { return two.joined(separator: ".") }
        }
        guard parts.count >= 3 else { return nil }
        let one = Array(parts.dropLast())
        guard plausible(one) else { return nil }
        return one.joined(separator: ".")
    }

    /// Gibberish registrable label, e.g. bkxncrshz.us. "y" counts as a
    /// vowel. A 9-11 letter label with one vowel (schmidtllc.com, a
    /// surname plus LLC) is a real business pattern, not gibberish:
    /// the low-vowel-ratio test only applies at 12+ letters, while a
    /// zero-vowel label of 8+ letters still counts.
    static func looksGibberishDomain(_ domain: String) -> Bool {
        if isKnownLegitBrandDomain(domain) { return false }
        guard let label = registrableLabel(domain) else { return false }
        let letters = label.filter { $0.isLetter }
        guard letters.count >= 8 else { return false }
        let vowels = letters.filter { "aeiouy".contains($0) }.count
        if vowels == 0 { return true }
        return letters.count >= 12 &&
            Double(vowels) / Double(letters.count) < 0.12
    }

    /// Suffix-aware known-legit check: mail.cibc.ca is as legitimate
    /// as cibc.ca.
    static func isKnownLegitBrandDomain(_ domain: String) -> Bool {
        knownLegitBrandDomains.contains {
            domain == $0 || domain.hasSuffix("." + $0)
        }
    }

    /// Ordinary English words and surnames that sit at edit distance 1
    /// from a brand (cloud/icloud, apply/apple, switch/twitch,
    /// patron/patreon, interact/interac, horton|morton/norton,
    /// starling/starlink). Edit-distance matching never flags these.
    private static let dictionaryWords: Set<String> = [
        "cloud", "apply", "switch", "patron", "interact", "horton",
        "morton", "starling", "apples", "ample", "maple", "googley",
        "goggle", "netflicks", "mcafee", "nortons", "kraken",
        "wealthy", "twitchy", "stitch", "ditch", "pitch", "witch",
        "patrons", "matron", "amazonian", "ebony", "koho",
        "scotia", "royal", "canada", "sobey", "aeroplane"
    ]

    /// Look-alike domain. Both tests run ONLY on the registrable
    /// label and its hyphen segments, never on subdomains: whoever
    /// owns stackexchange.com can create apple.stackexchange.com, and
    /// that is Stack Exchange mail, not Apple impersonation. Real
    /// brand subdomains of other owners (cloud.oracle.com,
    /// apply.greenhouse.io) are likewise safe.
    /// - Exact brand as the registrable label or a hyphen segment of
    ///   it ("apple-verify-login.com", "secure-paypal.net").
    /// - Edit distance 1 on the registrable label, never for
    ///   dictionary words, and only for typosquat style edits:
    ///   digit/homoglyph substitution (paypa1, amaz0n), adjacent
    ///   transposition (appel, payapl), or a substitution / insertion
    ///   / deletion producing a non-word.
    /// Substring containment never counts: thebay.com, applebees.com,
    /// interactivebrokers.ca and seattlekraken.com are safe.
    static func isLookalikeDomain(_ domain: String) -> Bool {
        if isKnownLegitBrandDomain(domain) { return false }
        let labels = domain.split(separator: ".").map(String.init)
        guard labels.count >= 2 else { return false }
        let registrable = registrableLabel(domain) ?? ""
        let registrableSegments = [registrable] +
            registrable.split(separator: "-").map(String.init)
        for brand in brands {
            let brandSquashed = brand.name.filter { $0.isLetter || $0.isNumber }
            guard brandSquashed.count >= 4 else { continue }
            let aligned = brand.domains.contains {
                domain == $0 || domain.hasSuffix("." + $0)
            }
            if aligned { continue }
            // Registrable label exactly the brand on a plausible
            // country TLD is the brand's own country domain
            // (wealthsimple.ca, amazon.co.jp), never look-alike. On
            // a throwaway or generic TLD (paypal.xyz, paypal.io) it
            // is a scam registration. On an implausible country TLD
            // (cibc.co.uk) it is neither aligned nor look-alike:
            // impersonation/category rules judge it, so benign mail
            // is borderline at most.
            let throwaway = throwawayTLDs.contains { domain.hasSuffix($0) }
            if registrable == brandSquashed && !throwaway {
                if isPlausibleCountryDomain(domain, brand: brand.name) {
                    continue
                }
                if hasCountrySuffix(domain) { continue }
            }
            // Hyphenated brand segment (red-apple.ca,
            // economic-outlook.ca, norton-healthcare.org,
            // my-workday.com, mcafee-law.com, koho-sushi.ca) and
            // hyphen-split labels (star-link.com, work-day.com,
            // out-look.ca) are real business names unless a
            // scam-intent companion segment is present
            // (apple-verify-login, secure-paypal).
            let scamCompanions: Set<String> = [
                "verify", "login", "secure", "support", "account",
                "billing", "alert", "alerts", "update",
                "help", "pay", "auth", "recover", "protection",
                "renewal", "refund", "claim", "prize", "rewards",
                "gift"
            ]
            let companions = registrableSegments.dropFirst().filter {
                $0.filter { $0.isLetter || $0.isNumber } != brandSquashed
            }
            let hasScamCompanion = companions.contains {
                scamCompanions.contains($0)
            }
            for segment in registrableSegments {
                let clean = segment.filter { $0.isLetter || $0.isNumber }
                guard clean == brandSquashed else { continue }
                if segment == registrable && !registrable.contains("-") {
                    // Whole registrable label is the brand on a
                    // generic TLD (paypal.io, cibc.net, koho.shop,
                    // paypal.us). That alone is not a fabricated
                    // sender: benign mail is borderline at most,
                    // and impersonation plus a scam phrase still
                    // trashes in the category rules. Throwaway
                    // TLDs (paypal.xyz) stay look-alike.
                    if throwaway { return true }
                    continue
                }
                if hasScamCompanion { return true }
                continue
            }
            for segment in registrableSegments {
                // A typosquat as one hyphen segment of a longer
                // name (appel-law.com, a surname firm) needs a
                // scam companion; the whole label (appel.com)
                // impersonating Apple does not.
                if segment != registrable && !hasScamCompanion {
                    continue
                }
                let clean = segment.filter { $0.isLetter || $0.isNumber }
                // 4-letter brands get digit-substitution typosquats
                // too (c1bc, k0ho); other edits still need 5+.
                let digitTyposquat = clean.count == 4 &&
                    clean.contains(where: { $0.isNumber })
                guard clean.count >= 5 || digitTyposquat,
                      !dictionaryWords.contains(clean)
                else { continue }
                if isTyposquatEdit(clean, brandSquashed) { return true }
            }
        }
        return false
    }

    /// True only for typosquat-style edits that no real business
    /// name makes: a digit standing in for a letter (paypa1, app1e,
    /// amaz0n, g00gle), an adjacent transposition (appel, payapl;
    /// Levenshtein distance 2, so it is checked directly, not via an
    /// edit-distance gate), or a homoglyph swap (arnazon for amazon,
    /// vv for w, cl for d). Plain letter substitution, insertion or
    /// deletion is NOT enough: qcloud, gorton, starline, raken,
    /// embay, samex and workdays are plausible real names.
    private static func isTyposquatEdit(_ candidate: String,
                                       _ brand: String) -> Bool {
        // Exact match is not a typosquat (a homoglyph replacement
        // that changes nothing would otherwise "reconstruct" it).
        guard candidate != brand else { return false }
        // Digit-for-letter substitution must reconstruct the brand.
        if candidate.contains(where: { $0.isNumber }) {
            let digitLetters: [Character: Character] = [
                "0": "o", "1": "l", "3": "e", "4": "a",
                "5": "s", "7": "t", "8": "b"
            ]
            let reconstructed = String(candidate.map {
                digitLetters[$0] ?? $0
            })
            if reconstructed == brand { return true }
            // 1 also stands in for i.
            if String(candidate.map { $0 == "1" ? "i" : (digitLetters[$0] ?? $0) }) == brand {
                return true
            }
            return false
        }
        // Homoglyph swaps.
        for (fake, real) in [("rn", "m"), ("vv", "w"), ("cl", "d")] {
            if candidate.replacingOccurrences(of: fake, with: real) == brand {
                return true
            }
        }
        // Adjacent transposition.
        let a = Array(candidate), b = Array(brand)
        guard a.count == b.count else { return false }
        let diffs = (0..<a.count).filter { a[$0] != b[$0] }
        guard diffs.count == 2 else { return false }
        let i = diffs[0], j = diffs[1]
        return j == i + 1 && a[i] == b[j] && a[j] == b[i]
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
            ([],
             ["password verification", "one-time password",
              "verification code", "your otp", "otp code",
              "activation code"],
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
