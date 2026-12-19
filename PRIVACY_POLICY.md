# CloakVault — Privacy Policy

**Last Updated:** December 19, 2026  
**Official Website:** https://cloakvault-60c3f.web.app/privacy  
**Official Repository:** https://github.com/LosPhilly/CloakVault

CloakVault Safe Chat and CloakVault Pro Universal Document Shield are built on a strict **100% on-device, zero-cloud privacy architecture**.

## 1. Zero Data Collection (Chats & Documents)
CloakVault **does not collect, upload, transmit, store, log, rent, or sell** any personal information, prompts, chat histories, PDFs, Office files, medical or legal records, credentials, browsing activity, analytics, or telemetry on external servers.

## 2. 100% Local Browser & Desktop Execution
- All detection across 28+ entity categories, format-preserving placeholder substitution, green-highlighted response restoration, and Pro document scrubbing run **exclusively inside your own browser and computer memory**.
- Stand-in mappings and custom watchlist words are stored solely on your local machine (`chrome.storage.local` or your local PBKDF2-HMAC-SHA256 encrypted SQLite vault on `127.0.0.1`).
- You can erase all locally stored browser stand-ins at any time in one click inside the extension popup.

## 3. Offline Cryptographic Pro License Verification
CloakVault Pro verifies `CVPRO-...` license keys locally using offline `secp256k1` ECDSA public-key signatures. Activating or using Pro makes zero network phone-home requests. Subscription checkout is processed directly by Stripe under Stripe's PCI-DSS Level 1 privacy policy.

## 4. Contact & Security Disclosures
For questions or security disclosures, open an issue at https://github.com/LosPhilly/CloakVault/issues.
