<p align="center">
  <img src="MailSweep/AppIcon1024.png" width="120" alt="MailSweep app icon">
</p>

<h1 align="center">MailSweep</h1>

<p align="center">Link <b>Gmail</b>, <b>Outlook</b> and <b>iCloud Mail</b> in one app, press one button, and scam, junk and spam mail goes to Trash across every account | real mail is never touched.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-iOS%2017%2B-0A5E75" alt="Platform: iOS 17+">
  <a href="https://github.com/c12n/mailsweep/releases/latest"><img src="https://img.shields.io/github/v/release/c12n/mailsweep?label=Latest%20release&color=0AA2C0" alt="Latest release"></a>
  <a href="https://github.com/c12n/mailsweep/releases"><img src="https://img.shields.io/github/downloads/c12n/mailsweep/total?label=Downloads&color=0AA2C0" alt="Downloads"></a>
  <img src="https://img.shields.io/github/license/c12n/mailsweep?color=0AA2C0" alt="License: MIT">
</p>

<p align="center">
  📥 <a href="https://github.com/c12n/mailsweep/releases/latest"><b>Download v1.0.6</b></a> · 🐛 <a href="https://github.com/c12n/mailsweep/issues"><b>Report an issue</b></a>
</p>

`v1.0.6` · Sixth round of safety hardening after multi-model code review: IMAP cancellation no longer stalls or leaks into the next account, consonant transactional senders (sms-12345@) and hyphenated real businesses (star-link.com, mcafee-law.com) are kept, official secondary domains (paypal-communication.com, royalbank.com, mysunlife.ca, aeroplan.ca) align, Hide My Email relay addresses decode to the original sender for allowlist protection, dead sign-in placeholders are removed instead of reported forever, multiple pending sign-ins no longer delete each other, Gmail and Outlook network errors retry transient failures and never escape raw, and already-moved mail is reported separately instead of counted as trashed. The 260-case false-positive test suite passes in the simulator on iOS 27.

---

## 🌟 Features

| **One button, every inbox**<br>Link as many Gmail, Outlook and iCloud accounts as you like, then press Clean. Every account is scanned and cleaned in one run. | **Sign in like normal**<br>Gmail and Outlook open Google's and Microsoft's own sign-in pages: email, password and authenticator code, exactly like signing in anywhere else. MailSweep never sees your password. |
| :--- | :--- |
| **App password option**<br>Gmail and iCloud can also connect with an app password over IMAP, no browser sign-in needed. Outlook is sign-in only, because Microsoft turned off password sign-in for mail apps. | **Rules that know the scams**<br>Fake storage and account-locked threats, casino bonus spam, fake prize and free-kit offers, fake McAfee and Norton notices, fake verification codes, pharma and IPTV spam, brand impersonation from throwaway domains, and misdirected mail addressed to someone else. |
| **Real mail is never touched**<br>An editable allowlist of real domains (banks, Apple, Amazon, GitHub and more) is always left alone, even in Spam or Junk. Anything borderline is left in place and reported, not trashed. | **Trash, never delete**<br>Cleaned mail goes to Trash or Deleted Items where it can be recovered. MailSweep never permanently deletes anything and never empties your trash. |
| **Results you can check**<br>Every run shows per-account counts, a category breakdown, each trashed message, anything borderline left alone, and any account error. Past runs live in the Activity tab. | **Private by design**<br>Cleaning runs entirely on your iPhone. Tokens and app passwords stay in Keychain. No servers, no tracking, no analytics. |
| **Demo Mode**<br>Built-in sample Gmail, Outlook and iCloud mailboxes with realistic scam and legitimate mail, so the full Clean flow can be tried before linking a real account. | **Liquid Glass**<br>SwiftUI with Liquid Glass styling on current iOS, graceful material fallback on iOS 17 and up. |

---

## 🚀 Installation

### iOS

**Sideload**

1. Download `MailSweep-1.0.5.ipa` from the [latest release](https://github.com/c12n/mailsweep/releases/latest).
2. Install it with Feather, AltStore, SideStore, Sideloadly, or your preferred sideloading tool.
3. Updates are new IPAs from the same releases page; installing one over the old keeps your accounts and settings.

> [!TIP]
> The IPA is unsigned, so your sideloading tool signs it with your own certificate as part of the install.

---

## 📖 How to Use

1. **Add accounts:** tap + and pick Gmail, Outlook or iCloud Mail. Gmail and Outlook sign in on Google's and Microsoft's own pages. iCloud uses an app-specific password from account.apple.com under Sign-In and Security, then App-Specific Passwords. Gmail can use an app password too, from your Google Account under Security, then App passwords.
2. **Press Clean All Inboxes.** MailSweep scans Inbox plus Spam or Junk for the window you picked in Settings (1, 7, 30 or 90 days, default 30).
3. **Check the results:** counts per account, what was trashed and why, and anything borderline left alone. Trashed mail can be recovered from Trash or Deleted Items.

> [!NOTE]
> **One-time advanced setup for sign-in.** Google and Microsoft require every app to have its own free registration before their sign-in pages will open. Settings, then Advanced setup, has the step-by-step guide for creating your Google OAuth iOS client and Microsoft app registration once and pasting the IDs. After that, sign-in is just email and password. The app-password route for Gmail and iCloud needs no registration at all.

---

## 🔒 Privacy

- Cleaning runs on-device. Message headers are fetched from your provider, classified locally, and only clear scams are moved to Trash.
- Google and Microsoft passwords are entered on their own sign-in pages and are never seen or stored by MailSweep. OAuth tokens and app passwords are stored only in the iOS Keychain.
- No analytics, no tracking, no third-party servers.

---

## 🛠️ Building

Open `MailSweep.xcodeproj` in Xcode, pick your team for signing, and build. Bundle ID is `com.c12n.mailsweep`, deployment target iOS 17.

---

## 📄 License

MIT. Copyright (c) 2026 c12n Apps. See [LICENSE](LICENSE).
