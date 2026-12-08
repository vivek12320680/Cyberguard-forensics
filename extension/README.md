# CyberGuard Forensics — Chrome Extension (Manifest V3)

## Overview
The CyberGuard Chrome Extension provides on-demand email threat triage directly within Gmail. It uses the same deterministic Python analyzer as the web portal and saves scans under the signed-in account. Its score reflects detected evidence; it is not an accuracy percentage.

## Installation Instructions
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** using the toggle switch in the upper-right corner.
3. Click **Load unpacked**.
4. Select the folder: `CAP/extension/`.
5. The **CyberGuard Forensics** extension icon will appear in your browser extensions bar.

## Security & Privacy Architecture
- **Manifest V3 Compliant**: Built strictly on Manifest V3 using `session.js` in the popup/service worker (`background.js`) for reliable session persistence without service-worker wake errors.
- **Least Privilege Permissions**:
  - `storage`: Stores the signed-in user's access/refresh tokens, profile, and remembered account emails locally.
  - `activeTab` & `scripting`: Accesses only the active Gmail tab when the user clicks scan (attempting a same-origin "Show Original" `.eml` fetch first, with visible DOM fallback).
  - No indiscriminate background inbox scraping or mailbox crawling.
- **Account Access**: Users sign in with their own portal account and stay signed in via rotating 30-day refresh tokens; the extension never auto-logs in with hardcoded credentials.
- **Consistent Scoring**: The extension calls the same backend analysis endpoint as the portal. If the Python analyzer is unavailable, the scan fails explicitly instead of returning a different fallback score.
- **No Third-Party Secrets**: API keys (e.g. VirusTotal) are never embedded in extension code; all external intelligence queries remain securely server-side.
- **Safe DOM Operations**: Uses safe text assignment (`textContent`) and isolated styling to prevent DOM injection vulnerabilities.

## Gmail Extraction & Header Limitations
- When scanning in Gmail, the extension first attempts to read Gmail's same-origin "Show Original" (`.eml`) source for full RFC 5322 headers (`Received`, `Authentication-Results`, `Message-ID`), and automatically falls back to isolated visible message DOM extraction when unavailable.
- *Limitations*: When falling back to Gmail DOM extraction, original server-side `SPF`, `DKIM`, `DMARC`, and `Received` hop headers are not exposed in the page DOM and are marked `NOT EVALUATED`. If no open message body is visible, scanning stops rather than reading background inbox rows. For guaranteed complete headers, paste or upload the `.eml` from Gmail's `⋮ → Show original`.
