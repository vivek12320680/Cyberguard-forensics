# Privacy Policy — CyberGuard Forensics Browser Extension

_Last updated: December 9, 2026_

CyberGuard Forensics is an on-demand email phishing triage and RFC 5322 forensic inspection extension for Gmail (`mail.google.com`) and user-submitted `.eml` messages.

## 1. Data Accessed and Collected
- **Explicitly scanned email content only:** The extension reads the currently opened Gmail message (or raw email text pasted by the user) **only when the user explicitly clicks** `Scan Open Gmail Message`, `Analyze Pasted Email`, or the in-page `CyberGuard` toolbar button.
- **No background inbox crawling:** The extension does not automatically read, scrape, or monitor emails in the background.
- **Authentication state:** When the user signs in, access/refresh tokens, account email, and the latest scan summary are stored locally in `chrome.storage.local` so the user stays signed in across browser restarts.

## 2. How Data Is Used
- Submitted email headers and content are transmitted over HTTPS exclusively to the CyberGuard Forensics backend (`https://cyberguard-backend-ctrz.onrender.com`) under the signed-in user's account to perform deterministic threat scoring, header/URL inspection, and optional evidence retrieval.
- Data is used solely to generate the user's forensic analysis report and scan history inside their CyberGuard account.

## 3. Data Sharing and Third Parties
- Email content and user data are **never sold, rented, or used for advertising**.
- Analyses are accessible only to the authenticated owner (and authorized administrators/analysts in the CyberGuard workspace when configured).

## 4. Permissions Explanation
- `storage`: Stores the signed-in session tokens, remembered account emails, and latest scan card locally.
- `activeTab` and `scripting`: Reads only the currently open Gmail message tab upon user-triggered scan action.
- Host permissions (`https://mail.google.com/*` and `https://cyberguard-backend-ctrz.onrender.com/*`): Extracts the active Gmail message for scanning and submits it to the CyberGuard Forensics API.

## 5. Data Deletion and Contact
Users can log out at any time from the extension popup (which clears local extension session tokens) and delete stored analyses from the CyberGuard Forensics portal (`https://cyberguard-forensics.onrender.com`).

For privacy questions or removal requests, contact: `cyberguard.forensics.team@gmail.com`
