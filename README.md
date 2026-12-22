# 🛡️ Incident Response & SOC Triage Dashboard

A production-ready, **100% static** Security Operations Center (SOC) dashboard for triaging SIEM alerts — built with plain HTML, Tailwind CSS and Chart.js. No backend, no build step: push it to GitHub and it runs on **GitHub Pages** or **Cloudflare Pages** right away.

แดชบอร์ดคัดกรองเหตุการณ์ด้านความมั่นคงปลอดภัยไซเบอร์ (SOC) แบบ static ทั้งหมด รองรับภาษาไทย/อังกฤษ และ deploy ได้ทันทีโดยไม่ต้องมี backend

![Stack](https://img.shields.io/badge/stack-HTML%20%7C%20Tailwind%20%7C%20Chart.js-0f172a?style=flat-square)
![Backend](https://img.shields.io/badge/backend-none-10b981?style=flat-square)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-ef4444?style=flat-square)
![i18n](https://img.shields.io/badge/i18n-EN%20%7C%20TH-f59e0b?style=flat-square)

---

## ✨ Features

| Area | What you get |
|---|---|
| **KPI cards** | Total incidents (24h) + affected assets, Critical/High counts + unresolved, active investigations, **MTTR** and resolved count. Everything recalculates as soon as you change a status. |
| **Charts** (Chart.js) | Severity doughnut with a total in the centre, plus a stacked hourly bar chart of alert volume over the last 24h. Both follow the active filters. |
| **Triage table** | Incident ID, timestamp, alert title, MITRE ATT&CK technique, source IP, affected asset, severity badge, and a status dropdown you can change inline (`Open` → `Investigating` → `Contained` → `Resolved`). Columns are sortable and rows work with the keyboard (↑ ↓ Enter). |
| **Search & filters** | Multi-term search over IP, asset, title, MITRE ID, and rule ID. Severity and status dropdowns. |
| **Investigation drawer** | Slide-over panel with incident metadata, a link to MITRE ATT&CK, the full raw Wazuh JSON log (syntax-highlighted, with a copy button), an **IR playbook** checklist (Containment / Eradication / Recovery) with a progress bar, and **Analyst Notes** that auto-save. |
| **Persistence** | Statuses, resolution times, playbook progress, notes and language are stored in `localStorage` and stay in sync across open tabs. **Reset Demo Data** clears all of it. |
| **Export** | Exports the *filtered* view to `.json` (report metadata, summaries, raw logs) or `.csv` (UTF-8 BOM so Thai text opens correctly in Excel). |
| **Bilingual UI** | One-click EN / ไทย toggle. Technical terms (severity, status, MITRE) stay in English, as is standard in SOC work. |
| **Offline-friendly loading** | Uses `fetch()` when served over HTTP(S). On `file://`, or if the fetch fails, it falls back to a copy of the data embedded in the page. |
| **🤖 SOC AI Agent** | Chat panel (bottom-left button) that runs locally in the browser with no API key. It gives a situation summary, a risk-ranked priority queue (score 0–100), per-incident analysis with next playbook steps, per-host attack-chain reconstruction, and can *act* (`contain INC-1003`, `filter critical open`). Understands English and Thai. See [`docs/SOC-AI-Agent-Summary-A4.pdf`](docs/SOC-AI-Agent-Summary-A4.pdf). |

### Security-minded implementation
- **XSS-safe rendering**: every dynamic value is HTML-escaped before it reaches the DOM. The mock logs deliberately contain attacker payloads (SQLi, path traversal, encoded PowerShell).
- **CSV formula-injection protection**: cells that start with `=`, `+`, `-`, `@`, tab or CR get a `'` prefix (per OWASP guidance).
- **Safe embedded JSON**: `<` is written as `\u003c` inside the inline data block, so a payload can never close the `<script>` tag.
- **Tamper-tolerant state**: values loaded from `localStorage` are validated, and unknown statuses are thrown away.
- External links use `rel="noopener noreferrer"`, and the page sends `referrer: no-referrer`.
- All "attacker" IPs come from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

---

## 🧱 Tech Stack

- **HTML5 + Vanilla JavaScript (ES2017+)**, no framework and no build step
- **Tailwind CSS** (Play CDN): slate-950 dark theme with a bento-grid layout
- **Chart.js 4** (jsDelivr CDN)
- **Google Fonts**: Inter, Noto Sans Thai, JetBrains Mono
- **localStorage** for client-side state

## 📁 Project Structure

```
incident-response-dashboard/
├── index.html                 # Dashboard UI + embedded fallback dataset
├── assets/
│   ├── js/
│   │   └── app.js             # State, filtering, charts, drawer, export, i18n
│   └── data/
│       └── incidents.json     # Wazuh/SIEM-style mock alerts (source of truth)
├── README.md
└── .gitignore
```

## 🗂️ Data Model

Each record in `assets/data/incidents.json` looks like this:

```jsonc
{
  "id": "INC-1001",
  "timestamp": "2026-12-01T00:42:17.512Z",
  "title": "SSH brute force attack against bastion host",
  "severity": "High",                // Critical | High | Medium | Low
  "status": "Resolved",              // Open | Investigating | Contained | Resolved
  "resolved_at": "2026-12-01T02:10:44.000Z",   // optional, used for MTTR
  "category": "brute_force",         // selects the IR playbook
  "mitre": { "tactic": "Credential Access", "id": "T1110.001", "name": "Brute Force: Password Guessing" },
  "rule_id": "5712",
  "src_ip": "203.0.113.45",
  "dst_ip": "10.10.0.5",
  "asset": { "hostname": "bastion-01", "ip": "10.10.0.5", "os": "Ubuntu 22.04 LTS" },
  "raw_log": { /* full Wazuh alert JSON: rule, agent, decoder, data, full_log ... */ }
}
```

Available playbook categories: `brute_force`, `credential_access`, `web_attack`, `malware`, `recon`, `ransomware`, `phishing`, `c2`, `lateral_movement`, `privilege_escalation`, `exfiltration`, `cloud_account`. Any unknown category gets a generic playbook.

> **Demo time-shifting:** when the data loads, all timestamps are shifted so the newest alert appears a few minutes before *now*. The 24h KPIs and the volume chart therefore always look current, whenever you open the dashboard. Remove `rebaseTimestamps()` in `app.js` if you load real data.

### Keeping the embedded fallback in sync
`index.html` has a copy of `incidents.json` inside `<script id="embedded-incidents" type="application/json">` so the page also works from `file://`. After you edit the JSON, replace the contents of that block with the new data. Any `<` must be written as `\u003c`. One way to do it with Node.js:

```bash
node -e "const fs=require('fs');const j=fs.readFileSync('assets/data/incidents.json','utf8').trim().replace(/</g,'\\\\u003c');const h=fs.readFileSync('index.html','utf8');fs.writeFileSync('index.html',h.replace(/(<script id=\"embedded-incidents\" type=\"application\/json\">)[\s\S]*?(<\/script>)/,(m,a,b)=>a+'\n'+j+'\n  '+b));"
```

---

## 🚀 Running Locally

**Option A: just open it.** Double-click `index.html`. It runs from `file://` using the embedded data, and an amber badge says *Embedded fallback data*.

**Option B: local HTTP server** (uses `fetch()`, green *Live data* badge):

```bash
# Python 3
python -m http.server 8080
# or Node.js
npx serve .
```

Then open <http://localhost:8080>.

## 🌐 Deployment

### GitHub Pages
1. Push the repository to GitHub (commands below).
2. Go to **Settings → Pages**.
3. Under **Build and deployment**, choose **Source: Deploy from a branch**, **Branch: `main`**, folder **`/ (root)`**, then **Save**.
4. After about a minute the site is live at `https://<your-username>.github.io/incident-response-dashboard/`.

All asset paths are relative, so the project sub-path works without any changes.

### Cloudflare Pages
1. In the Cloudflare dashboard, go to **Workers & Pages → Create → Pages → Connect to Git** and select the repository.
2. **Framework preset:** `None`, **Build command:** *(leave empty)*, **Build output directory:** `/`
3. Click **Save and Deploy**.

Or deploy directly with Wrangler:

```bash
npx wrangler pages deploy . --project-name=incident-response-dashboard
```

---

## 📤 Publishing to GitHub

```bash
git init
git add .
git commit -m "feat: initial release of SOC Incident Response & Triage Dashboard"
git branch -M main
git remote add origin https://github.com/<your-username>/incident-response-dashboard.git
git push -u origin main
```

## 🔌 Using Real Data (Wazuh / SIEM)

To use real data, have any pipeline write `assets/data/incidents.json` in the format above. For example, a scheduled GitHub Action or cron job that queries the Wazuh Indexer (OpenSearch) `wazuh-alerts-*` index, maps `rule.level` to a severity (e.g. ≥13 Critical, 10–12 High, 6–9 Medium, ≤5 Low), and commits the result.

> ⚠️ **Never publish real production alerts on a public GitHub Pages site.** Use a private deployment behind authentication instead (e.g. Cloudflare Access).

---

## Week 6 individual assignment: Wazuh SOC Dashboard

The dashboard includes a dedicated **practice/placeholder** record, **`INC-W6-001`** ("pending Wazuh evidence"), for the Week 6 assignment. Open that incident in the triage table to see the **Week 6 Incident Card** section.

The card shows the required fields:
- Incident ID + status (`id`, `status`)
- Severity + host/agent (`severity`, `asset.hostname` / `raw_log.agent.name`)
- Event time, Wazuh Rule ID, alert details (`timestamp`, `rule_id`, `case_brief.alert_details`, `raw_log.rule.description`)
- Affected file/path and observed change (`case_brief.affected_path`, `case_brief.change`, `raw_log.location`)
- Evidence (at least 2 items) (`case_brief.evidence`)
- Analyst conclusion (`case_brief.assessment`)
- Containment / Recovery / Verification plan (`case_brief.containment` / `case_brief.recovery` / `case_brief.verification`)

**Important:** this is NOT real Wazuh evidence. No Ubuntu Wazuh Agent is connected and no real alert was captured. Do not submit placeholder values as real evidence.

### What to replace when you have a real Wazuh alert
Update `INC-W6-001` in **both** `assets/data/incidents.json` and the embedded fallback block in `index.html` (keep them identical; see sync note below). Replace:
- `timestamp` / `raw_log.timestamp`: actual alert/event time.
- `asset.hostname`, `asset.ip`, `asset.os`, `raw_log.agent.*`: real Ubuntu host/agent details.
- `rule_id`, `raw_log.rule.id`, `raw_log.rule.description`, `raw_log.rule.level`, `raw_log.full_log`: real Wazuh rule/alert details.
- `case_brief.alert_details`: plain-language summary of the real alert.
- `case_brief.affected_path` / `raw_log.location`: real affected test-file path (must stay in the lab folder).
- `case_brief.change`: what actually changed (created/modified/deleted test file).
- `case_brief.evidence`: at least 2 real evidence items (e.g., Wazuh alert/log fields, FIM before/after, command output you are authorized to collect). Include references to your screenshots.
- `case_brief.assessment`: your conclusion (authorised change / requires response / insufficient information) with reason.
- `case_brief.containment`, `case_brief.recovery`, `case_brief.verification`: actions appropriate to the real case.
- `case_brief.source` / `title`: remove "pending/practice" wording once real evidence is attached.

Also capture and submit: (1) screenshot of the Wazuh alert, (2) screenshot of the opened Incident Card.

Safe lab scope (required): use only `/home/<user>/wazuh-lab/weekly6-test.txt` (or the assigned lab test file). Do not alter system files, real work files, accounts, or network connectivity. Do not use malware. Keep a backup of the test file before the exercise.
## ⌨️ Keyboard Shortcuts

| Key | Action |
|---|---|
| `↑` / `↓` | Move between table rows |
| `Enter` / `Space` | Open the investigation drawer |
| `Esc` | Close the drawer |
| `Tab` | Moves focus within the drawer (focus is trapped while it is open) |

## 📄 License

MIT. Free to use for portfolios, SOC training, and tabletop exercises.
