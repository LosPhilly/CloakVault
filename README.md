# CloakVault Safe Chat

**Chat safely with ChatGPT, Claude, and Google Gemini—without giving away your real names, numbers, cards, or API keys.**

![CloakVault Safe Chat Preview](store_assets/store_screenshot_1280x800.png)

CloakVault is a **100% on-device privacy shield**. Before any message leaves your computer, CloakVault swaps sensitive personal, medical, legal, financial, and developer details in sub-millisecond time for realistic fake stand-ins (`Person_Cloak_0001`, `900-00-0001`, `user_0001@cloak.local`, `sk-cloak-mock-0001`). When the AI replies, CloakVault restores your real details locally on your screen—highlighted in soft emerald green.

## 1-Click Download & Install (No Python Required)

- **Windows Standalone App (1-Click `.exe`):** [**Download `CloakVault.exe`**](https://github.com/LosPhilly/CloakVault/releases/latest/download/CloakVault.exe) *(or view all assets on the [Releases page](https://github.com/LosPhilly/CloakVault/releases/latest))*
- **Chrome, Edge & Brave Extension:** Available via the Chrome Web Store / Edge Add-ons or as `CloakVault_Browser_Store_Upload_v0.3.2.zip` under [Releases](https://github.com/LosPhilly/CloakVault/releases/latest).

## What CloakVault Protects Automatically

- **Personal & Client Records:** Labeled patient, client, customer, beneficiary, and account-holder names (plus any custom names or words you pin in one click)
- **Financial & Identity Numbers:** Social Security numbers (SSNs) and Luhn-verified credit/debit cards
- **Contact Info:** Email addresses and phone numbers
- **Developer & Web3 Credentials:** OpenAI, Anthropic, Stripe, GitHub, Slack, AWS keys, JWT tokens, and EVM private keys/addresses

## Developer & IT Agent Firewall (MCP Stdio Proxy)

CloakVault also wraps local **Model Context Protocol (MCP)** tool servers to block tool-poisoning (`MCPoison`), covert email BCC exfiltration, and unauthorized `.ssh` / keyfile access:

```bash
python cloakvault_core.py --self-test
python cloakvault_core.py mcp-wrap --server-id local-files --allow-domain localhost -- npx -y @modelcontextprotocol/server-filesystem ./workspace
```

## Privacy Policy & License

Zero cloud accounts. Zero telemetry. Zero external servers. Read our [Privacy Policy](https://github.com/LosPhilly/CloakVault/blob/main/PRIVACY_POLICY.md). Released under the [MIT License](LICENSE).
