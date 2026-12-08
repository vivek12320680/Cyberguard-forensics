# CyberGuard Forensics

**AI-assisted email threat detection, geolocation, and forensic intelligence**  
Smart India Hackathon capstone project

CyberGuard Forensics is a university capstone prototype for email threat triage, evidence preservation, and analyst workflows. It is not a certified forensic product or a substitute for human investigation.

## Problem and project overview

Email investigations involve extracting message evidence, assessing suspicious links and attachments, reviewing authentication and routing headers, and preserving the submitted bytes for later verification. CyberGuard combines those steps in a local web application:

- Parses RFC 5322 messages and MIME parts; supports `.eml` upload, raw email, and body-only input.
- Assigns an explainable deterministic risk score (`0–100`) across five severity tiers (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) from recorded evidence. The advisory ML/NLP output contributes zero score points.
- Presents header, URL, attachment (including magic-byte mismatch & nested archive inspection), and received-hop details; checks published SPF/DMARC DNS records where reachable, with optional external reputation and public-IP geolocation.
- Stores submitted email bytes and SHA-256 digests; supports analysis history, cases, audit records, correlation, 10-section PDF forensic reports, and a Gemini-backed AI Copilot with deterministic local fallback.
- Includes a Chrome Manifest V3 extension (`v1.1`) for scanning Gmail messages with persistent session refresh.

## Architecture and technology

```mermaid
graph TD
    UI[React + Vite frontend :3000] -->|REST and JWT| API[Express + TypeScript :5000]
    API -->|Mongoose| DB[(MongoDB :27017)]
    API -->|HTTP| PY[FastAPI analysis service :8000]
    EXT[Chrome Manifest V3 extension] -->|Authenticated API| API
```

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS, React Router, TanStack Query, Recharts, Lucide.
- **Backend:** Node.js, Express, TypeScript, Mongoose, JWT, bcryptjs, PDFKit.
- **Analysis engine:** Python 3.11+, FastAPI, Uvicorn, BeautifulSoup, scikit-learn.
- **Database:** MongoDB; database defaults to `email_forensics_db`.
- **Main backend collections:** `users`, `refreshtokens`, `analyses`, `cases`, and `auditlogs`.
- **Roles:** regular user, analyst/investigator, and administrator. Backend authorization and ownership checks are authoritative.

## Local setup (Windows PowerShell)

Before using Compose to start MongoDB, prepare its root environment file:

```powershell
Copy-Item .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Replace the placeholder `JWT_SECRET` in `.env` with the generated value. Keep `.env` local and do not commit it.

### Prerequisites

- Node.js 22+
- Python 3.11+
- MongoDB 8.x, local or via Docker

### 1. Start MongoDB and the Python engine

From the project root:

```powershell
docker compose up -d mongodb
Set-Location analysis-service
python -m pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Keep that terminal open.

### 2. Configure and start the backend

In another terminal:

```powershell
Set-Location backend
Copy-Item .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Put the generated value in `backend/.env` as `JWT_SECRET`. Keep `.env` local and do not commit it. The API refuses missing, short, or placeholder-like signing secrets.

To enable password-reset email through Gmail, copy the SMTP settings from `backend/.env.example` into `backend/.env`, set `SMTP_ENABLED=true`, use a Google App Password for `SMTP_PASS` (paste its 16 characters without display spaces), and set `SMTP_USER`/`SMTP_FROM` to the sender account. Google requires 2-Step Verification for App Passwords. Do not use the normal Gmail sign-in password. Verify the connection without sending a message:

```powershell
npm run smtp:verify
```

This command checks the SMTP connection/authentication, sends no email, and never prints credentials. Run it only after entering the App Password locally. Restart the backend after changing `.env`.

Install, compile, and start:

```powershell
npm ci
npm run build
npm start
```

Create or rotate an administrator using a unique initial password. This command hashes the credential and requires a password change after the next login:

```powershell
$env:BOOTSTRAP_ADMIN_EMAIL = Read-Host "Administrator email"
$securePassword = Read-Host "Unique initial password (16+ characters)" -AsSecureString
$passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
try {
  $env:BOOTSTRAP_ADMIN_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
  npm run bootstrap-admin
} finally {
  Remove-Item Env:BOOTSTRAP_ADMIN_PASSWORD -ErrorAction SilentlyContinue
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
}
```

### 3. Start the frontend

In a third terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open `http://localhost:3000`. The Vite development server proxies `/api` requests to `http://127.0.0.1:5000`.

## Docker Compose

Compose builds and starts all four services: MongoDB (`:27017`), the Python analyzer (`:8000`), the Express backend (`:5000`), and the Nginx-served React frontend (`:3000`, proxying `/api` and `/health` to the backend). Before running Compose, create a root `.env` from `.env.example` and set a strong `JWT_SECRET` (plus `GEMINI_API_KEY` if you want Gemini AI Copilot enabled), then run:

```powershell
docker compose up --build -d
docker compose ps
```

Open `http://localhost:3000`. All published container ports bind to loopback (`127.0.0.1`). `docker compose down` stops the containers while preserving database files in the `mongo_data` volume. Compose runs the backend in production mode (`NODE_ENV=production`), so demo seeding is disabled.

## Environment configuration

`backend/.env.example` lists supported variables with placeholders only.

| Variable | Required | Purpose |
|---|---:|---|
| `JWT_SECRET` | Yes | Unique, high-entropy signing secret of at least 32 characters. |
| `MONGO_URI` | No | MongoDB connection string; defaults to local `email_forensics_db`. |
| `PORT` | No | Backend port; defaults to `5000`. |
| `PYTHON_SERVICE_URL` | No | FastAPI URL; defaults to `http://127.0.0.1:8000`. |
| `FRONTEND_URL` | No | Trusted frontend origin used to construct password reset links; defaults to `http://localhost:3000`. |
| `CORS_ORIGINS` | No | Comma-separated allowed CORS origins (or `*` for local development). |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | No | Optional server-side Google Gemini API key and model name (defaults to `gemini-3.5-flash-lite`) for the AI Investigator Copilot. Falls back to the local deterministic assistant when omitted or unavailable. |
| `ENABLE_TLS_INSPECTION` | No | Optional `true` flag to inspect live TLS certificates of extracted HTTPS URLs. |
| `SMTP_ENABLED` | No | Set `true` only after configuring SMTP to enable self-service reset emails. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | When email reset is enabled | SMTP transport configuration. For Gmail use `smtp.gmail.com:587`, `SMTP_SECURE=false`, a Google App Password, and a formatted sender such as `CyberGuard Forensics <your-gmail-address@gmail.com>`. |
| `BREVO_API_KEY` | Optional (HTTPS email reset) | Optional Brevo transactional email API key (`https://api.brevo.com/v3/smtp/email` over HTTPS port `443`). Recommended on hosts like Render Free Tier where outbound SMTP ports (`25`/`465`/`587`) are blocked; uses `SMTP_FROM` (or `SMTP_USER`) as sender. |
| `ENABLE_DEMO_SEEDING` | No | Explicit `true` only for `development` or `demo` mode. |
| `DEMO_ADMIN_EMAIL`, `DEMO_ADMIN_PASSWORD` | For demo seeding | Unique local demo administrator account credentials. |
| `DEMO_USER_EMAIL`, `DEMO_USER_PASSWORD` | Optional | Set both to create a local demo user. |
| `VIRUSTOTAL_API_KEY`, `URLHAUS_API_KEY`, `ABUSEIPDB_API_KEY` | No | Optional server-side reputation integrations. Leave unset for offline operation. |

Never put production credentials, API keys, or private data in source control or frontend code. To create demo accounts and fixture analyses, explicitly enable demo seeding and provide the demo credentials in the backend process environment. Demo seeding is rejected outside development/demo mode; the production bootstrap command is separate.

Signed-in users and administrators can change their password in **Settings**. Forgot-password requests use one-time, 30-minute links and require `SMTP_ENABLED=true` plus valid SMTP settings. If email delivery is not configured, administrators can generate a one-time reset link from **Admin → User Management** and share it through an approved private channel. Reset links are stored as hashes, rate-limited, and invalidate existing sessions when used.

## API overview

All API routes are under `/api`. Protected routes require `Authorization: Bearer <token>`; PDF downloads also use this header and do not accept query-string tokens.

| Endpoint group | Purpose | Access |
|---|---|---|
| `/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/me`, `/auth/change-password` | Account creation, login, refresh-token rotation, logout, profile, password change | Public for register/login/refresh/logout; authenticated otherwise |
| `/auth/forgot-password`, `/auth/reset-password` | Request or complete a password reset | Public; reset requests require configured SMTP |
| `/analyses/raw`, `/analyses/upload`, `/analyses`, `/analyses/:id` | Submit raw email or `.eml`, list and view analyses | Authenticated; ownership enforced |
| `/analyses/:id/verify-hash` | Recompute digest from preserved source bytes | Authenticated; ownership enforced |
| `/cases`, `/cases/:id`, `/cases/:id/notes` | Case, evidence, and timeline workflows | Analyst/admin |
| `/intel/ip`, `/intel/correlation-graph` | IP and correlation intelligence | Analyst/admin |
| `/reports/:id/pdf` | Download a PDF report | Authenticated; ownership enforced for regular users |
| `/dashboard/stats`, `/ai/ask` | Dashboard and grounded analysis questions | Authenticated; ownership enforced |
| `/admin/users`, `/admin/users/:id/password-reset`, `/admin/audit-logs`, `/admin/system-health` | User management, admin-assisted reset links, audit, and health | Admin; audit also available to analysts |

The interactive API schema is available at `http://127.0.0.1:8000/docs` while the Python service is running.

## Chrome extension

1. In Chrome, open `chrome://extensions/` and enable **Developer mode**.
2. Select **Load unpacked** and choose `extension/`.
3. Sign in with an account created for the local portal, open a Gmail message, and invoke the extension action.

The extension (`v1.1`) maintains persistent login via refresh tokens and reads only the currently opened Gmail message (it does not crawl the mailbox). It attempts a same-origin "Show Original" (`.eml`) fetch first and falls back to visible page DOM extraction when unavailable, which may omit `Received` hops and mail-server authentication headers. Use **Paste Raw / .EML** (from Gmail's `⋮ → Show original`) for guaranteed full header inspection.

## Tests and validation commands

```powershell
# Frontend lint and production build
Set-Location frontend
npm run lint
npm run build

# Backend TypeScript compile
Set-Location ..\backend
npm run build

# Python parser, scoring, and IP-intelligence unit tests
Set-Location ..\analysis-service
python -m unittest discover -p "test_*.py" -v
```

The API integration suite is `backend/test_suite.js` (`npm run test:e2e`). It requires a running Python analyzer, a backend pointed at a **separate disposable test database**, and a freshly bootstrapped test administrator. Set `MONGO_URI`, `TEST_ADMIN_EMAIL`, `TEST_ADMIN_PASSWORD`, and `TEST_ADMIN_NEW_PASSWORD` for the test process. The suite validates its checks and exits nonzero on failures; do not point it at a database containing real or demonstration data.

The extension has no bundled build step; its JavaScript syntax and Manifest V3 JSON can be checked with `node --check` and a JSON parser. Gmail interaction still requires manual browser testing.

## Safe test fixtures

The `sample-fixtures/` directory contains synthetic samples for phishing, BEC, an executable-style attachment, and benign newsletter cases. These are test content only; reputation API results are optional and must not be presented as independently verified when unavailable.

## Known limitations and evidence handling

- Authentication results (`SPF`, `DKIM`, `DMARC`) come from supplied email headers plus live DNS TXT inspection of published SPF/DMARC policy records when DNS is reachable and a sender IP is present; cryptographic DKIM signature verification still depends on the receiving mail server's `Authentication-Results` header. Missing or unverified headers are reported as `NOT EVALUATED`, never `PASS`.
- Public-IP geolocation is approximate provider telemetry, not attribution of a person's physical location. External provider access was not necessary for local scoring.
- External reputation services are optional, subject to quotas and outages, and not required for deterministic scoring.
- Audit events are database records and are not tamper-evident or hash-chained. This project is not certified to ISO/IEC 27037 or NIST SP 800-86.
- HTML previews are sanitized and use a restrictive iframe CSP. Original submitted email bytes are stored separately for integrity verification.
- Hash verification requires preserved original bytes; legacy records without them are reported as unavailable.
- The project is a capstone prototype. Security review and automated tests do not establish production readiness; deployment requires operational review, secret rotation, TLS, backups, access monitoring, and browser testing.
