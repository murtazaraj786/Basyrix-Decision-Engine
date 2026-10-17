# Basyrix Shield on Google Play: submission pack

Everything Play Console asks for, written to match what the app actually does. Copy-paste ready.

## Account

- **Developer account type:** Organisation (Basyrix). One-time US$25 fee. Needs a D-U-N-S number
  (free). Organisation accounts skip the "12 testers for 14 days" closed-test rule that new
  personal accounts must pass before production.
- **Upload:** `Basyrix Shield-<version>.aab` from the GitHub release created by
  `.github/workflows/release-android.yml` (or the build attached in chat for 1.0.1).
- **App signing:** choose *Play App Signing*. Our release key
  (cert SHA-256 `1d06a935…5d55`) becomes the **upload key**; Google holds the distribution key.
  Keep the keystore backed up offline. Losing it means asking Google to reset the upload key.

## Store listing

- **App name (≤30):** Basyrix Shield: Spyware Check
- **Short description (≤80):** Check your phone for Pegasus, stalkerware, spyware and known malware.
- **Full description:**

  > Is someone watching your phone?
  >
  > Basyrix Shield checks your Android phone for known indicators and suspicious behaviour linked to
  > government-grade spyware like Pegasus and Predator, and to stalkerware, using forensic evidence
  > published by Amnesty International, Citizen Lab, Kaspersky, Google and other investigators.
  >
  > • Checks installed apps, their signing certificates and fingerprints against more than
  >   11,500 published spyware indicators from 20 investigations
  > • Flags suspicious behaviour even when no indicator matches: apps that hide their icon, read
  >   your screen, resist removal and read your messages
  > • Warns if your phone is missing security updates that spyware is known to exploit
  > • Checks suspicious links against known spyware and malware lists before you tap them
  > • Pro anti-malware: apps, links and network contacts checked against known-malware databases
  >   (MalwareBazaar, ThreatFox, URLhaus) updated daily
  > • Keeps watching: when researchers publish new indicators, past scans are re-checked and
  >   you're alerted
  >
  > No scan can prove a phone is clean. A clean result means nothing Basyrix Shield knows about was
  > found in what the scan could see.
  >
  > Free: the Pegasus check, security-update warnings and link checking. Pro adds anti-malware,
  > extends the checks to every spyware family we track, and shows detailed evidence and removal
  > steps.
  >
  > Your privacy: Basyrix Shield never reads your messages, photos, contacts, calls or location.
  >
  > If Basyrix Shield finds something, it tells you what to do next, including free, confidential help
  > from Access Now's Digital Security Helpline.
- **Category:** Tools. **Tags:** Security, Antivirus.
- **Contact email:** spyshield@basyrix.com. **Website:** https://spyshield.basyrix.com
- **Privacy policy URL:** https://spyshield.basyrix.com/spyshield-privacy
- **Graphics:** icon 512×512 (Basyrix emblem: `app/spyshield-web/icon-512.png`),
  feature graphic 1024×500, at least 2 phone screenshots (sign-in, scan, result).

## App content

- **App access:** All features are available after creating a free account in the app (sign-up
  is instant, no verification step). Reviewers can create their own account.
- **Ads:** No ads.
- **Content rating:** Utility/productivity; no violence, sexual content, gambling or user-generated
  content. Expected: PEGI 3 / Everyone.
- **Target audience:** 18+ (also suitable 13+). Not designed for children.
- **News app:** No. **Government app:** No. **Financial features:** None.
- **Health:** No.

## Data safety form

| Question | Answer |
|---|---|
| Does the app collect or share user data? | **Collects** yes; **shares** no |
| Encrypted in transit? | Yes (HTTPS only; cleartext disabled) |
| Can users request deletion? | Yes, in the app ("Delete my account and data") and at https://spyshield.basyrix.com/spyshield-delete-account |

Data types collected (none shared, none used for ads or marketing):

| Data type | Collected | Purpose | Optional? |
|---|---|---|---|
| Personal info → Email address | Yes | Account management | Required |
| App activity → **Installed apps** | Yes | App functionality (spyware detection) | Required to scan |
| App info and performance → Diagnostics | No | n/a | n/a |
| Device or other IDs | No (no advertising ID or Android ID) | n/a | n/a |
| Location (approximate) | No. Country is derived server-side from the network only for anonymous aggregate stats, not collected from the device | n/a | n/a |
| Messages, photos, files, contacts, calendar, audio, health, financial | No | n/a | n/a |

Processed ephemerally: no (scan details are stored for 180 days for re-checking, then dropped).

## Permissions declaration: `QUERY_ALL_PACKAGES`

- **Core functionality:** *Antivirus / anti-malware / device security.*
- **Declaration text:**

  > Basyrix Shield is a spyware and stalkerware scanner. Its core purpose is to inspect every app
  > installed on the device and compare each app's package name, installer and signing
  > certificate against published indicators of compromise for mercenary spyware (Pegasus,
  > Predator, etc.) and stalkerware, and to flag unknown apps that combine surveillance
  > capabilities. Spyware deliberately hides from launchers and uses innocuous package names, so
  > targeted package visibility (<queries>) cannot work: we cannot know in advance which packages
  > to look for. The inventory is used only for detection, is disclosed in-app before collection
  > with explicit consent, and is never shared or used for advertising.
- **Prominent disclosure:** the app shows a full-screen disclosure ("Before your first scan")
  listing exactly what is read and what isn't, with *Agree and continue* / *Not now*, before
  any inventory is collected (`MainActivity.showDisclosure`).
- **Video for the declaration:** record: open app → sign in → disclosure screen → Agree → scan →
  result. Upload to YouTube as unlisted and paste the link.

## Other policy checks (already handled in code)

- Account deletion in-app and on the web: `POST /auth/account/delete` and
  `POST /spyshield/account/delete`, linked from the app and the site.
- Target SDK 37 / Android 17 (Play has required at least 36 since 31 Aug 2026).
- No accessibility service, no device-admin, no SMS/call-log permissions requested by
  Basyrix Shield itself; only `INTERNET` and `QUERY_ALL_PACKAGES`.
- Backups exclude credentials; network security config trusts system CAs only.
