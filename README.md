# CloakVault — 100% On-Device AI Chat & Universal Document Privacy Shield

**Use ChatGPT, Claude, Gemini, Copilot, Perplexity, DeepSeek, Grok, and Mistral on real contracts, medical charts, spreadsheets, and code—without leaking real names, addresses, IDs, or API keys.**

[![Website](https://img.shields.io/badge/Website-cloakvaultshield.com-059669)](https://cloakvaultshield.com/)
[![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-CloakVault_Safe_Chat-059669)](https://chromewebstore.google.com/detail/cloakvault-safe-chat/dnebepbfmpccnpooephniljchjmgpcjc)
[![Microsoft Edge Add-ons](https://img.shields.io/badge/Microsoft_Edge-CloakVault_Safe_Chat-2563eb)](https://microsoftedge.microsoft.com/addons/detail/ohhppkngmiaakjcnddcfacpdcgaickco)
[![Windows Release](https://img.shields.io/badge/Windows_10%2F11-CloakVault.exe_v1.3.5-0f172a)](https://github.com/LosPhilly/CloakVault/releases/latest/download/CloakVault.exe)
[![License: MIT](https://img.shields.io/badge/Open_Core-MIT-10b981)](LICENSE)

![CloakVault Safe Chat Preview](store_assets/store_screenshot_1280x800.png)

CloakVault runs **100% locally on your own computer** with zero cloud proxy servers, zero user accounts, and zero telemetry. Before a chat prompt or document reaches an AI service, CloakVault swaps sensitive identifiers for format-preserving stand-ins (`Person_Cloak_0001`, `100 Cloak_Addr_0001`, `CASE-CLOAK-0001`, `900-00-0001`, `user_0001@cloak.local`, `sk-cloak-mock-0001`)—and automatically restores your real values locally in soft emerald green (or back into AI-edited files in one click).

## 1-Click Download & Install

- **Official Website & Interactive Playground:** [**cloakvaultshield.com**](https://cloakvaultshield.com/)
- **Chrome & Brave Extension (Free Forever — 8 AI Platforms):** [**Install from Chrome Web Store**](https://chromewebstore.google.com/detail/cloakvault-safe-chat/dnebepbfmpccnpooephniljchjmgpcjc)
- **Microsoft Edge Extension (Free Forever — Native Edge Add-on):** [**Install from Microsoft Edge Add-ons**](https://microsoftedge.microsoft.com/addons/detail/ohhppkngmiaakjcnddcfacpdcgaickco)
- **Windows Standalone Desktop App (`.exe`, Zero Python Needed):** [**Download `CloakVault.exe` v1.3.5**](https://github.com/LosPhilly/CloakVault/releases/latest/download/CloakVault.exe)

## Supported Live AI Chat Platforms

Works out of the box with minimal `storage`-only browser permissions across:
- **OpenAI ChatGPT** (`chatgpt.com`)
- **Anthropic Claude** (`claude.ai`)
- **Google Gemini** (`gemini.google.com`)
- **Microsoft Copilot** (`copilot.microsoft.com`)
- **Perplexity** (`www.perplexity.ai`)
- **DeepSeek** (`chat.deepseek.com`)
- **xAI Grok** (`grok.com`)
- **Mistral Le Chat** (`chat.mistral.ai`)

## Universal Entity Protection (28+ Categories)

- **People & Organizations:** Labeled records (`Name:`, `Patient:`, `Client:`, `Signer:`), honorifics & credentials (`Dr.`, `Esq.`, `MD`, `CPA`), salutations & `/s/` e-signatures, ALL-CAPS court captions & clerk stamps, inverted `Last, First M.` names, unlabeled prose & resume names, `LLC`/`LLP`/`Inc.`/`P.C.` firms, and persistent custom watchlists
- **Locations & Communications:** Single- and multi-line 50-state US street addresses, `P.O. Box` addresses, suffix-free `City, ST ZIP` addresses, emails, LinkedIn/GitHub profile URLs, US & international phone/fax numbers, IPv4, and MAC addresses
- **Legal, Healthcare (HIPAA), Tax & Government IDs:** Court docket numbers (`D-101-CV-...`, `1:24-cv-...`), SSN/ITIN, EIN/FEIN, Date of Birth, MRN/Chart/Rx #, Medicare MBI, NPI & DEA #, Passports, Driver's Licenses, Student/Badge IDs, 17-char Vehicle VINs, and License Plates
- **Financial, Cloud & Crypto Credentials:** Luhn & grouped payment cards, ABA routing numbers (checksum-verified), bank accounts, ISO-7064 Mod-97 IBANs, OpenAI, Anthropic, Stripe (`sk_live_`, `pk_live_`, `rk_live_`, `whsec_`), Google/Firebase (`AIza`), AWS (`AKIA`), GitHub/GitLab, Slack, SendGrid, DB connection URLs, JWTs, PEM private keys, EVM keys, and Bitcoin `bc1` addresses

## CloakVault Pro — Universal Local Document Scrubber (20+ Formats)

Unlock full local file scrubbing and one-click reversible restoration inside `CloakVault.exe` using an offline `secp256k1` ECDSA `CVPRO-...` license key (zero cloud sign-in or phone-home calls):

- **PDFs & Fillable Forms (`.pdf`):** Visual page streams, interactive AcroForm `/V` fields, broken subset-font CMap recovery, kerning repair, and digital signature PKCS#7 filtering
- **Microsoft Office & OpenDocument (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`):** In-place XML scrubbing preserving Word styles, **Excel formulas (`=SUM(...)`) and charts**, PowerPoint speaker notes, and hidden `docProps` author/company metadata
- **Emails, Web, Data & Logs (`.eml`, `.vcf`, `.ics`, `.html`, `.xml`, `.csv`, `.tsv`, `.json`, `.yaml`, `.env`, `.ini`, `.log`, `.md`, `.txt`)** — plus automatic attachment filename scrubbing

## Developer CLI & MCP Agent Firewall

Wrap local **Model Context Protocol (MCP)** tool servers to prevent `MCPoison` schema drift, covert email BCC exfiltration, and unauthorized `.ssh` / credential reads:

```bash
python cloakvault_core.py --self-test
python cloakvault_core.py mcp-wrap --server-id local-files --allow-domain localhost -- npx -y @modelcontextprotocol/server-filesystem ./workspace
```

## Privacy Policy & License

Zero cloud accounts. Zero telemetry. Zero external servers. Read our [Privacy Policy](PRIVACY_POLICY.md) or [cloakvaultshield.com/privacy](https://cloakvaultshield.com/privacy). Open-core components released under the [MIT License](LICENSE).
