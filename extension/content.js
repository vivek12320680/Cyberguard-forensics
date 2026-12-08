// CyberGuard Forensics — Gmail Content Script (Manifest V3)

if (typeof window.__cyberguardInlineScanInProgress === 'undefined') {
  window.__cyberguardInlineScanInProgress = false;
}

function extractOpenGmailEmail() {
  try {
    const visibleRoots = Array.from(
      document.querySelectorAll('.adn, .gs, div[role="listitem"]')
    ).filter((el) => el.offsetParent !== null && el.querySelector('.a3s, .ii.gt'));
    const activeMessageRoot = visibleRoots[visibleRoots.length - 1] || document;

    // 1. Extract Subject
    const subjectEl = document.querySelector('h2[data-thread-perm-id], .hP, h2.hP, div[role="main"] h2');
    const subject = subjectEl ? subjectEl.textContent.trim() : '';

    // 2. Extract Sender strictly from the visible active message container
    const senderEl =
      activeMessageRoot.querySelector('span.gD[email], h3.iw span[email], .gE span[email], span.gD') ||
      Array.from(document.querySelectorAll('span.gD[email]')).filter((el) => el.offsetParent !== null).pop();
    let sender = '';
    if (senderEl) {
      const emailAttr = senderEl.getAttribute('email') || senderEl.getAttribute('data-hovercard-id');
      const textName = (senderEl.textContent || '').trim().replace(/"/g, '');
      if (emailAttr && emailAttr.includes('@')) {
        sender = textName ? `"${textName}" <${emailAttr}>` : emailAttr;
      } else if (textName.includes('@')) {
        sender = textName;
      }
    }

    const recipientEmails = new Set();
    activeMessageRoot.querySelectorAll('span.g2[email], .iw span[email], .hb span[email]').forEach((el) => {
      const addr = (el.getAttribute('email') || '').trim();
      if (addr && addr.includes('@')) recipientEmails.add(addr);
    });
    if (recipientEmails.size === 0) {
      const toText = (activeMessageRoot.querySelector('.hb, .iw, span.g2')?.textContent || '').toLowerCase();
      if (toText.includes('me')) {
        const accountLabel = document
          .querySelector('a[aria-label*="Google Account:"], a[aria-label*="@"]')
          ?.getAttribute('aria-label') || '';
        const accountMatch = accountLabel.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
        if (accountMatch) recipientEmails.add(accountMatch[0]);
      }
    }
    const recipientEmail = Array.from(recipientEmails).join(', ');

    const dateEl = activeMessageRoot.querySelector('span.g3') || document.querySelector('span.g3[title], span.g3');
    const rawDateText = (
      dateEl?.getAttribute('title') ||
      dateEl?.getAttribute('aria-label') ||
      dateEl?.textContent ||
      ''
    ).trim();
    let dateHeader = '';
    if (rawDateText) {
      const cleanedDate = rawDateText.replace(/\s*\([^)]*\)\s*$/, '').replace(/\sat\s/i, ' ');
      const parsedDate = new Date(cleanedDate);
      dateHeader = Number.isNaN(parsedDate.getTime()) ? rawDateText : parsedDate.toUTCString();
    }

    let ccHeader = '';
    let replyToHeader = '';
    let mailedByHeader = '';
    let signedByHeader = '';
    activeMessageRoot.querySelectorAll('.ajv tr').forEach((row) => {
      const cells = row.querySelectorAll('td');
      if (cells.length < 2) return;
      const key = (cells[0].textContent || '').trim().toLowerCase();
      const val = (cells[1].textContent || '').trim();
      if (!val) return;
      if (key.startsWith('cc:')) ccHeader = val;
      else if (key.startsWith('reply-to:')) replyToHeader = val;
      else if (key.startsWith('mailed-by:')) mailedByHeader = val;
      else if (key.startsWith('signed-by:')) signedByHeader = val;
      else if (key.startsWith('to:') && !recipientEmail) {
        const m = val.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
        if (m) recipientEmails.add(m[0]);
      }
    });
    const finalRecipient = Array.from(recipientEmails).join(', ') || recipientEmail;

    // 4. Extract Message Body & HTML Content from visible active message
    const bodyEls = Array.from(
      (activeMessageRoot !== document ? activeMessageRoot : document).querySelectorAll('.a3s, .ii.gt, div[aria-label*="Message Body"]')
    ).filter((el) => el.offsetParent !== null);
    let bodyText = '';
    let bodyHtml = '';

    if (bodyEls && bodyEls.length > 0) {
      for (let i = bodyEls.length - 1; i >= 0; i--) {
        const candidate = bodyEls[i];
        const text = candidate.innerText || candidate.textContent || '';
        if (text.trim().length > 0) {
          bodyText = text.trim();
          bodyHtml = candidate.innerHTML || '';
          break;
        }
      }
    }

    if (!bodyText) return null;

    const hasHtml = Boolean(bodyHtml && bodyHtml.includes('<'));
    const contentType = hasHtml ? 'text/html; charset="UTF-8"' : 'text/plain; charset="UTF-8"';
    const payload = hasHtml ? bodyHtml : bodyText;

    const headers = ['X-CyberGuard-Source: gmail_dom_scan'];
    if (sender) headers.push(`From: ${sender}`);
    if (finalRecipient) headers.push(`To: ${finalRecipient}`);
    if (ccHeader) headers.push(`Cc: ${ccHeader}`);
    if (replyToHeader) headers.push(`Reply-To: ${replyToHeader}`);
    if (subject) headers.push(`Subject: ${subject}`);
    if (dateHeader) headers.push(`Date: ${dateHeader}`);
    if (mailedByHeader) headers.push(`X-Gmail-Mailed-By: ${mailedByHeader}`);
    if (signedByHeader) headers.push(`X-Gmail-Signed-By: ${signedByHeader}`);
    headers.push(`Content-Type: ${contentType}`);

    return {
      rawEmail: [...headers, '', payload].join('\r\n'),
      meta: {
        subject: subject || '(No subject)',
        sender: sender || 'Unknown sender'
      }
    };
  } catch (err) {
    console.error('CyberGuard extraction error:', err);
    return null;
  }
}

async function fetchGmailOriginalSource(activeMessageRoot) {
  try {
    const msgIdHolder =
      (activeMessageRoot !== document && activeMessageRoot.hasAttribute('data-legacy-message-id') ? activeMessageRoot : null) ||
      (activeMessageRoot !== document ? activeMessageRoot.closest('[data-legacy-message-id]') : null) ||
      activeMessageRoot.querySelector('[data-legacy-message-id]') ||
      Array.from(document.querySelectorAll('[data-legacy-message-id]')).find((el) => el.offsetParent !== null && el.querySelector('.a3s')) ||
      Array.from(document.querySelectorAll('[data-legacy-message-id]')).filter((el) => el.offsetParent !== null).pop();
    const legacyMsgId = msgIdHolder?.getAttribute('data-legacy-message-id') || '';
    if (!legacyMsgId) return null;

    let ik = '';
    const ikLink = document.querySelector('a[href*="ik="]');
    ik = ikLink?.getAttribute('href')?.match(/[?&]ik=([a-f0-9]{6,24})/i)?.[1] || '';
    if (!ik) {
      for (const scriptEl of document.querySelectorAll('script')) {
        const text = scriptEl.textContent || '';
        const m =
          text.match(/var\s+GLOBALS\s*=[\s\S]{0,600}?,\s*["']([a-f0-9]{8,20})["']/i) ||
          text.match(/["']ik["']\s*[:=]\s*["']([a-f0-9]{8,20})["']/i);
        if (m) {
          ik = m[1];
          break;
        }
      }
    }
    if (!ik) return null;

    const accountIndex = (window.location.pathname.match(/\/mail\/u\/(\d+)/) || [])[1] || '0';
    const omUrl = `https://mail.google.com/mail/u/${accountIndex}/?ui=2&ik=${encodeURIComponent(ik)}&view=om&th=${encodeURIComponent(legacyMsgId)}`;
    const omResp = await fetch(omUrl, { credentials: 'include' });
    if (!omResp.ok) return null;

    let rawText = await omResp.text();
    if (/^\s*<!doctype|^\s*<html/i.test(rawText)) {
      const doc = new DOMParser().parseFromString(rawText, 'text/html');
      const downloadAnchor = doc.querySelector('a[download][href*="view=om"], a[href*="attid=0"][href*="view=om"], a[href*="view=om"][href*="zw"]');
      if (downloadAnchor) {
        const dlHref = downloadAnchor.getAttribute('href');
        if (dlHref) {
          const dlUrl = new URL(dlHref, window.location.origin).toString();
          const dlResp = await fetch(dlUrl, { credentials: 'include' });
          if (dlResp.ok) {
            const dlText = await dlResp.text();
            if (!/^\s*<!doctype|^\s*<html/i.test(dlText) && /(?:^|\n)(?:From|Received|Return-Path|Delivered-To):/i.test(dlText)) {
              rawText = dlText;
            }
          }
        }
      }
      if (/^\s*<!doctype|^\s*<html/i.test(rawText)) {
        const pre = doc.querySelector('pre#raw_message_text, pre.raw_message_text, textarea#raw_message_text, pre');
        if (pre && pre.textContent && /(?:^|\n)(?:From|Received|Return-Path|Delivered-To):/i.test(pre.textContent)) {
          rawText = pre.textContent;
        }
      }
    }

    if (
      rawText &&
      !/^\s*<!doctype|^\s*<html/i.test(rawText) &&
      /(?:^|\n)(?:From|Received|Return-Path|Delivered-To|DKIM-Signature|Authentication-Results):/i.test(rawText)
    ) {
      return rawText;
    }
    return null;
  } catch {
    return null;
  }
}

async function extractOpenGmailEmailWithOriginal() {
  const visibleRoots = Array.from(
    document.querySelectorAll('.adn, .gs, div[role="listitem"]')
  ).filter((el) => el.offsetParent !== null && el.querySelector('.a3s, .ii.gt'));
  const activeMessageRoot = visibleRoots[visibleRoots.length - 1] || document;

  const originalRaw = await fetchGmailOriginalSource(activeMessageRoot);
  if (originalRaw) {
    return {
      rawEmail: originalRaw,
      isFullOriginal: true,
      meta: { subject: 'Gmail Original Message', sender: 'RFC 5322 Original' }
    };
  }

  const domExtracted = extractOpenGmailEmail();
  if (!domExtracted) return null;
  return { ...domExtracted, isFullOriginal: false };
}

if (!window.__cyberguardListenerAttached) {
  window.__cyberguardListenerAttached = true;
  chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
    if (request.action === 'EXTRACT_GMAIL_CONTENT') {
      extractOpenGmailEmailWithOriginal()
        .then((extracted) => {
          if (extracted && extracted.rawEmail) {
            sendResponse({
              success: true,
              emailText: extracted.rawEmail,
              isFullOriginal: Boolean(extracted.isFullOriginal),
              meta: extracted.meta
            });
          } else {
            sendResponse({
              success: false,
              error: 'No active email message detected in Gmail. Open a message thread first.'
            });
          }
        })
        .catch((err) => {
          sendResponse({
            success: false,
            error: err?.message || 'Unable to extract Gmail content.'
          });
        });
      return true;
    }
    return false;
  });
}

function showInlineNotice(message, isError = true) {
  const existing = document.getElementById('cyberguard-threat-banner');
  if (existing) existing.remove();

  const banner = document.createElement('section');
  banner.id = 'cyberguard-threat-banner';
  banner.setAttribute('role', 'alert');
  banner.style.cssText = `
    position: fixed;
    top: 70px;
    right: 24px;
    z-index: 999999;
    width: 320px;
    background: #ffffff;
    border: 1px solid ${isError ? '#fca5a5' : '#93c5fd'};
    border-left: 5px solid ${isError ? '#dc2626' : '#2563eb'};
    box-shadow: 0 10px 25px rgba(0,0,0,0.15);
    border-radius: 6px;
    padding: 12px 14px;
    font-family: -apple-system, BlinkMacSystemFont, sans-serif;
    font-size: 12px;
    color: #0f172a;
  `;

  const row = document.createElement('div');
  row.style.cssText = 'display:flex; justify-content:space-between; align-items:flex-start; gap:8px;';
  const msg = document.createElement('p');
  msg.style.cssText = 'margin:0; line-height:1.4;';
  msg.textContent = message;
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.textContent = '×';
  closeBtn.style.cssText = 'background:none; border:none; cursor:pointer; font-size:15px; color:#64748b;';
  closeBtn.addEventListener('click', () => banner.remove());
  row.append(msg, closeBtn);
  banner.appendChild(row);
  document.body.appendChild(banner);
  setTimeout(() => { if (banner.parentNode) banner.remove(); }, 8000);
}

// Non-intrusive in-page scan button injection
function injectScanButtonIfNeeded() {
  const toolbar = document.querySelector('.G-tF, .G-Ni.J-J5-Ji');
  if (!toolbar || document.getElementById('cyberguard-gmail-btn')) return;

  const btn = document.createElement('div');
  btn.id = 'cyberguard-gmail-btn';
  btn.className = 'T-I J-J5-Ji ash T-I-ax7 L3';
  btn.setAttribute('role', 'button');
  btn.setAttribute('data-tooltip', 'Scan email with CyberGuard Forensics');
  btn.innerHTML = '<span style="font-weight:700; color:#2563eb; font-size:12px; display:flex; align-items:center; gap:4px;">🛡️ CyberGuard</span>';

  btn.addEventListener('click', async () => {
    if (window.__cyberguardInlineScanInProgress) return;
    window.__cyberguardInlineScanInProgress = true;
    btn.innerHTML = '<span style="color:#d97706; font-size:12px;">Scanning...</span>';

    try {
      const extracted = await extractOpenGmailEmailWithOriginal();
      if (!extracted) {
        showInlineNotice('CyberGuard: Open an email message first before scanning.');
        btn.innerHTML = '<span style="font-weight:700; color:#2563eb; font-size:12px;">🛡️ CyberGuard</span>';
        return;
      }

      const response = await chrome.runtime.sendMessage({
        action: 'SCAN_EMAIL',
        raw_email: extracted.rawEmail,
        filename: extracted.isFullOriginal ? 'gmail_original_message.eml' : 'gmail_inline_scan.eml'
      });

      if (!response || !response.ok) {
        if (response?.invalidated) {
          showInlineNotice('CyberGuard: Your session expired. Open the CyberGuard extension popup to sign in once.');
        } else {
          showInlineNotice(`CyberGuard scan failed: ${response?.error || 'Unknown error'}`);
        }
        btn.innerHTML = '<span style="font-weight:700; color:#2563eb; font-size:12px;">🛡️ CyberGuard</span>';
        return;
      }

      const threat = response.analysis.threat_analysis;
      btn.textContent = `Score: ${threat.threat_score}/100 [${threat.severity}]`;
      btn.style.color = threat.threat_score >= 40 ? '#dc2626' : threat.threat_score >= 20 ? '#d97706' : '#16a34a';
      btn.style.fontSize = '11px';

      showThreatBanner(response.analysis);
    } catch (e) {
      btn.textContent = 'Scan Error';
      btn.style.color = '#dc2626';
      btn.style.fontSize = '12px';
      const msg = String(e?.message || '');
      if (/Extension context invalidated/i.test(msg)) {
        showInlineNotice('CyberGuard was updated/reloaded. Please refresh this Gmail tab once, then click CyberGuard again.');
      } else {
        showInlineNotice(`CyberGuard scan failed: ${msg || 'Unknown error'}`);
      }
      setTimeout(() => {
        btn.innerHTML = '<span style="font-weight:700; color:#2563eb; font-size:12px;">🛡️ CyberGuard</span>';
      }, 3000);
    } finally {
      window.__cyberguardInlineScanInProgress = false;
    }
  });

  toolbar.appendChild(btn);
}

function showThreatBanner(analysis) {
  const existing = document.getElementById('cyberguard-threat-banner');
  if (existing) existing.remove();

  const threat = analysis.threat_analysis || {};
  const isHighRisk = threat.threat_score >= 40;

  const banner = document.createElement('section');
  banner.id = 'cyberguard-threat-banner';
  banner.setAttribute('role', 'alert');
  banner.style.cssText = `
    position: fixed;
    top: 70px;
    right: 24px;
    z-index: 999999;
    width: 320px;
    background: #ffffff;
    border: 1px solid ${isHighRisk ? '#fca5a5' : '#86efac'};
    border-left: 5px solid ${isHighRisk ? '#dc2626' : '#16a34a'};
    box-shadow: 0 10px 25px rgba(0,0,0,0.15);
    border-radius: 6px;
    padding: 12px 14px;
    font-family: -apple-system, sans-serif;
    font-size: 12px;
  `;

  const header = document.createElement('div');
  header.style.cssText = 'display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;';
  const title = document.createElement('strong');
  title.style.cssText = `color:${isHighRisk ? '#b91c1c' : '#15803d'}; font-size:13px;`;
  title.textContent = isHighRisk ? 'High Threat Detected' : 'Threat Assessment';
  const closeButton = document.createElement('button');
  closeButton.type = 'button';
  closeButton.setAttribute('aria-label', 'Close threat assessment');
  closeButton.style.cssText = 'background:none; border:none; cursor:pointer; font-size:14px; color:#64748b;';
  closeButton.textContent = '×';
  header.append(title, closeButton);

  const summary = document.createElement('div');
  summary.style.cssText = 'font-size:11px; color:#334155; margin-bottom:8px;';
  summary.textContent = `Threat Score: ${threat.threat_score ?? 'Unavailable'}/100 (${threat.severity || 'Unknown'})`;
  const verdict = document.createElement('p');
  verdict.style.cssText = 'margin:4px 0 0;';
  verdict.textContent = threat.verdict || 'No verdict was returned.';
  summary.appendChild(verdict);

  const disclaimer = document.createElement('div');
  disclaimer.style.cssText = 'font-size:10px; color:#64748b; margin-bottom:8px;';
  disclaimer.textContent = 'Deterministic evidence score, not an accuracy percentage. Gmail page scans may not include full mail authentication headers.';

  const dossierLink = document.createElement('a');
  dossierLink.href = `https://cyberguard-forensics.onrender.com/analysis/${encodeURIComponent(analysis._id)}`;
  dossierLink.target = '_blank';
  dossierLink.rel = 'noopener noreferrer';
  dossierLink.style.cssText = 'color:#2563eb; font-weight:600; text-decoration:none; font-size:11px;';
  dossierLink.textContent = 'Open Full Forensic Dossier ->';

  banner.append(header, summary, disclaimer, dossierLink);

  document.body.appendChild(banner);
  closeButton.addEventListener('click', () => banner.remove());
  setTimeout(() => { if (banner.parentNode) banner.remove(); }, 12000);
}

// Observe Gmail DOM changes (guarded so re-injection does not redeclare globals)
if (!window.__cyberguardObserverAttached) {
  window.__cyberguardObserverAttached = true;
  injectScanButtonIfNeeded();
  const observer = new MutationObserver(() => {
    injectScanButtonIfNeeded();
  });
  observer.observe(document.body, { childList: true, subtree: true });
} else {
  injectScanButtonIfNeeded();
}
