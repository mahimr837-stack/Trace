# Traceboard OSINT Canvas

A local-first, graph-based OSINT intelligence platform. Wire data from images, text, and domains into automated nodes to map infrastructure, trace digital footprints, and generate PDF dossiers.

---

## Core Nodes

Traceboard connects specialized intelligence, forensics, and synthesis nodes on an interactive React Flow canvas. Output handles auto-pipe extracted indicators into downstream nodes, the **Entity Mapper**, and the **Report Dossier** exporter.

### Infrastructure
- **Domain**: DNS record enumeration (`A`, `AAAA`, `MX`, `TXT`, `NS`), subdomain discovery, WHOIS/RDAP registration analysis, and Subdomain Takeover checks.
- **IP Intel**: Geolocation, ISP/organization attribution, hosting/proxy/mobile flags, and RDAP network allocation.
- **ASN**: Autonomous System ownership, BGP routing context, and network block correlation.
- **TLS Cert**: Certificate transparency and TLS metadata inspection for host and domain pivoting.
- **Favicon Hash**: Downloads site favicons, computes MurmurHash3 (`mmh3`) and MD5 hashes, and generates direct pivot links to Shodan and Censys.
- **Port Scanner**: Exposed service and port reconnaissance across target infrastructure (paired with Web Stack & CVE/NVD lookup).
- **S3 Scanner**: AWS S3 bucket permutation scanner detecting publicly listable (`200 OK`) and private (`403 Forbidden`) cloud storage buckets.

### Identity & Social
- **Identity (Username)**: Cross-platform username enumeration and footprint correlation.
- **Email**: Email validation, DNS/MX/SPF/DMARC intelligence, and raw SMTP header tracing.
- **Phone**: International phone parsing (`libphonenumber-js`), carrier/region lookup, and messaging deep-links.
- **Discord**: Public Discord identifier and profile pivoting.
- **Telegram Global**: MTProto user-client (`GramJS`) global search across public Telegram channels for phone numbers, NIDs, emails, and leak dumps without joining channels.
- **Bluesky**: Public AT Protocol profile and recent post/reply/repost harvesting with AI behavioral profiling.
- **Twitter (X)**: Public Syndication API timeline extraction and behavioral/OPSEC analysis.

### Data & Leaks
- **Breach**: Public breach exposure checks and compromised data-class analysis.
- **IntelX (Dark Web)**: Intelligence X lookup integration for leaked records and dark web references.
- **Pastebin**: Public paste archive search (`psbdmp.ws`) retrieving raw paste dumps and credential-leak context.
- **Doc Metadata (OCR)**: Downloads remote PDFs, extracts `/Info` and Adobe XMP blocks via `exifreader`, and automatically falls back to `pdfjs-dist` page rendering + `tesseract.js` OCR for scanned documents (such as scanned NIDs or licenses).

### Localized (Bangladesh)
- **Bikroy**: Scrapes public Bikroy.com classifieds listings by phone number or name to extract ad titles, prices, locations, and seller patterns.
- **BDJobs**: Queries public BDJobs listings by name, email, or company to map employment history, corporate affiliations, and hiring focus.

### Threat Intel
- **Shodan**: Host, port, banner, and service intelligence powered by the Shodan API.
- **VirusTotal**: Domain and IP reputation scoring, multi-engine detection stats, and passive DNS resolution history.
- **AlienVault OTX**: Open Threat Exchange pulse lookups, malware family attribution, and indicator tags.
- **URLhaus**: Real-time abuse.ch malware distribution checks for suspicious URLs and hosts.

### Utility & Forensics
- **Text Extractor**: Bulk entity extraction (emails, domains, IPs, URLs, phones, crypto wallets) with selective handle piping.
- **URL Tracer**: Manual hop-by-hop HTTP redirect chain tracer with SSRF protection and tracking parameter extraction (`utm_*`, `fbclid`, `gclid`).
- **Geo (Nominatim)**: Reverse geocoding and geospatial terrain context from coordinates.
- **Entity Mapper (Mermaid)**: Automatically traverses upstream nodes and generates a dark-mode Mermaid.js `graph TD` relationship map with SVG export.
- **Report Export (PDF / JSON / MD)**: Compiles connected investigation vectors and optional **Case Metadata** attribution into an AI-synthesized Executive Summary dossier exportable as printable light-mode **PDF**, **Markdown (`.md`)**, or **JSON**.
- **Visual & Media Forensics**: Deep image metadata sweep (EXIF, XMP, IPTC, ICC, Thumbnail), PimEyes facial search deep-link, Error Level Analysis (ELA), face detection, video frame extraction, acoustic Doppler analysis, and full canvas **Project Save / Load** (`.json`).

---

## Installation Guide

### Prerequisites
- **Node.js** v20+ (LTS recommended)
- **Git**

### Step-by-Step Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/mahimr837-stack/Trace.git traceboard
   cd traceboard
   ```

2. **Install `pnpm` (if not already installed):**
   ```bash
   npm install -g pnpm
   ```

3. **Install dependencies:**
   ```bash
   pnpm install
   ```

4. **Approve native build scripts (CRITICAL):**
   If prompted about build scripts (or if you see `ERR_PNPM_IGNORED_BUILDS`), run:
   ```bash
   pnpm approve-builds
   ```
   Select all listed packages using the **Spacebar** (or press `a` to select all), then press **Enter** to confirm.

5. **Start the development server:**
   ```bash
   pnpm dev
   ```

6. **Open Traceboard in your browser:**
   Navigate to [http://localhost:3000](http://localhost:3000).

### Production Build & Tests

```bash
# Run the full unit test suite
pnpm exec tsx --test src/utils/*.test.ts

# Build desktop UI, mobile companion app, and bundled Node server
pnpm build

# Start production server
pnpm start
```

---

## Troubleshooting

### `ERR_PNPM_IGNORED_BUILDS` (Windows & Termux / Linux)
By default, `pnpm` v10+ blocks lifecycle/build scripts for dependencies with native or compiled bindings (such as **TensorFlow**, **Tesseract**, **Canvas**, and **Protobuf**) as a supply-chain security precaution.

**Fix:**
1. Run `pnpm approve-builds` in the project root.
2. Select all blocked packages with the **Spacebar** and press **Enter**.
3. Re-run `pnpm install` if any native binaries were skipped during the initial install.

### API Keys & Credentials
Traceboard is **local-first / Bring Your Own Key (BYOK)** — you do not need to manually edit `.env` files to get started.

1. Open Traceboard at `http://localhost:3000`.
2. Click **Global Settings** (the gear icon in the top toolbar).
3. Under **Providers**, add your LLM provider (e.g., **Google Gemini**, **OpenAI**, **Anthropic**, **OpenRouter**, or any OpenAI-compatible endpoint) and select a model.
4. Under **API Keys**, enter your OSINT service keys:
   - **Shodan API Key**
   - **VirusTotal API Key**
   - **IntelX API Key**
   - **GitHub Token**
   - **Telegram API ID**, **Telegram API Hash**, and **Telegram StringSession** (required for **Telegram Global Search**)
5. Click **Save Settings**. Keys are stored locally in your browser's `localStorage` and forwarded securely in per-request headers to the local Node backend (server-side `.env` variables remain supported as an optional fallback).

### Reddit WAF Blocks
Reddit frequently blocks or rate-limits unauthenticated JSON/API requests with HTTP `403` / `429` WAF challenges, especially from shared IPs, VPNs, or headless server environments. Because of these aggressive upstream blocks, Traceboard includes **Bluesky** (open AT Protocol API) and **Twitter / X** (public Syndication API) nodes as reliable social-intelligence alternatives when Reddit endpoints refuse unauthenticated traffic.

---

## License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)**. You are free to use, modify, and redistribute this software under the terms of the GPL-3.0 license; any distributed modifications must also be licensed under GPL-3.0 with source code made available. See the [LICENSE](./LICENSE) file for the complete license text.
