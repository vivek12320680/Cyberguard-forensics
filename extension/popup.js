const WEB_BASE = 'https://cyberguard-forensics.onrender.com';

document.addEventListener('DOMContentLoaded', async () => {
  const statusEl = document.getElementById('connectionStatus');
  const errorBanner = document.getElementById('errorBanner');
  const infoBanner = document.getElementById('infoBanner');
  const authSection = document.getElementById('authSection');
  const mainSection = document.getElementById('mainSection');
  const userEmailLabel = document.getElementById('userEmailLabel');
  const logoutBtn = document.getElementById('logoutBtn');

  const loginForm = document.getElementById('loginForm');
  const loginEmailInput = document.getElementById('loginEmailInput');
  const loginPasswordInput = document.getElementById('loginPasswordInput');
  const loginBtn = document.getElementById('loginBtn');
  const emailSuggestions = document.getElementById('emailSuggestions');

  const statTotal = document.getElementById('statTotal');
  const statSafe = document.getElementById('statSafe');
  const statHigh = document.getElementById('statHigh');
  const statCritical = document.getElementById('statCritical');

  const scanGmailBtn = document.getElementById('scanGmailBtn');
  const scanProgress = document.getElementById('scanProgress');
  const toggleRawBtn = document.getElementById('toggleRawBtn');
  const rawPasteBox = document.getElementById('rawPasteBox');
  const rawEmailInput = document.getElementById('rawEmailInput');
  const scanRawBtn = document.getElementById('scanRawBtn');
  const openWebPortalBtn = document.getElementById('openWebPortalBtn');

  const resultCard = document.getElementById('resultCard');
  const scoreVal = document.getElementById('scoreVal');
  const sevTag = document.getElementById('sevTag');
  const verdictText = document.getElementById('verdictText');
  const authPills = document.getElementById('authPills');
  const findingsList = document.getElementById('findingsList');
  const fullReportLink = document.getElementById('fullReportLink');
  const downloadPdfBtn = document.getElementById('downloadPdfBtn');

  const recentCard = document.getElementById('recentCard');
  const recentList = document.getElementById('recentList');

  let currentUser = null;
  let currentAnalysisId = null;
  let isScanning = false;
  let rememberedEmails = [];
  let activeSuggestionIndex = -1;
  let filteredSuggestions = [];

  function showError(message) {
    if (!message) {
      errorBanner.style.display = 'none';
      errorBanner.textContent = '';
      return;
    }
    errorBanner.textContent = message;
    errorBanner.style.display = 'block';
  }

  function showInfo(message) {
    if (!message) {
      infoBanner.style.display = 'none';
      infoBanner.textContent = '';
      return;
    }
    infoBanner.textContent = message;
    infoBanner.style.display = 'block';
  }

  function setStatus(text, type) {
    statusEl.textContent = text;
    statusEl.className = `status-badge status-${type}`;
  }

  function showAuthenticatedView(user) {
    currentUser = user;
    userEmailLabel.textContent = `${user?.email || 'User'} (${user?.role || 'user'})`;
    authSection.style.display = 'none';
    mainSection.style.display = 'block';
  }

  function showAuthView(message) {
    currentUser = null;
    authSection.style.display = 'block';
    mainSection.style.display = 'none';
    resultCard.style.display = 'none';
    recentCard.style.display = 'none';
    if (message) showError(message);
  }

  // --- Autocomplete / Recommendation Selection ---
  async function loadRememberedEmails() {
    const stored = await chrome.storage.local.get(['cyberguard_recent_emails']);
    rememberedEmails = Array.isArray(stored.cyberguard_recent_emails)
      ? stored.cyberguard_recent_emails
      : [];
  }

  function closeSuggestions() {
    emailSuggestions.style.display = 'none';
    loginEmailInput.setAttribute('aria-expanded', 'false');
    loginEmailInput.removeAttribute('aria-activedescendant');
    activeSuggestionIndex = -1;
  }

  function renderSuggestions() {
    const query = loginEmailInput.value.trim().toLowerCase();
    filteredSuggestions = rememberedEmails.filter((item) =>
      !query || item.toLowerCase().includes(query)
    );

    while (emailSuggestions.firstChild) {
      emailSuggestions.removeChild(emailSuggestions.firstChild);
    }

    if (filteredSuggestions.length === 0) {
      closeSuggestions();
      return;
    }

    filteredSuggestions.forEach((email, idx) => {
      const li = document.createElement('li');
      li.id = `email-suggestion-${idx}`;
      li.className = `suggestion-item${idx === activeSuggestionIndex ? ' active' : ''}`;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', idx === activeSuggestionIndex ? 'true' : 'false');
      li.textContent = email;

      // Use mousedown + preventDefault so blur never swallows the click
      li.addEventListener('mousedown', (e) => {
        e.preventDefault();
        selectSuggestion(email);
      });

      emailSuggestions.appendChild(li);
    });

    emailSuggestions.style.display = 'block';
    loginEmailInput.setAttribute('aria-expanded', 'true');
    if (activeSuggestionIndex >= 0 && activeSuggestionIndex < filteredSuggestions.length) {
      loginEmailInput.setAttribute('aria-activedescendant', `email-suggestion-${activeSuggestionIndex}`);
    } else {
      loginEmailInput.removeAttribute('aria-activedescendant');
    }
  }

  function selectSuggestion(value) {
    loginEmailInput.value = value;
    loginEmailInput.dispatchEvent(new Event('input', { bubbles: true }));
    closeSuggestions();
    loginEmailInput.focus();
  }

  loginEmailInput.addEventListener('focus', () => {
    if (rememberedEmails.length > 0) {
      activeSuggestionIndex = -1;
      renderSuggestions();
    }
  });

  loginEmailInput.addEventListener('input', () => {
    activeSuggestionIndex = -1;
    renderSuggestions();
  });

  loginEmailInput.addEventListener('blur', () => {
    setTimeout(() => closeSuggestions(), 120);
  });

  loginEmailInput.addEventListener('keydown', (e) => {
    const isOpen = emailSuggestions.style.display === 'block' && filteredSuggestions.length > 0;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!isOpen) {
        activeSuggestionIndex = 0;
      } else {
        activeSuggestionIndex = (activeSuggestionIndex + 1) % filteredSuggestions.length;
      }
      renderSuggestions();
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!isOpen) {
        activeSuggestionIndex = filteredSuggestions.length - 1;
      } else {
        activeSuggestionIndex = (activeSuggestionIndex - 1 + filteredSuggestions.length) % filteredSuggestions.length;
      }
      renderSuggestions();
      return;
    }
    if (e.key === 'Enter' && isOpen) {
      e.preventDefault();
      const targetIndex = activeSuggestionIndex >= 0 ? activeSuggestionIndex : 0;
      if (filteredSuggestions[targetIndex]) {
        selectSuggestion(filteredSuggestions[targetIndex]);
      } else {
        closeSuggestions();
      }
      return;
    }
    if (e.key === 'Escape' && isOpen) {
      e.preventDefault();
      closeSuggestions();
    }
  });

  // --- Dashboard & Result Rendering ---
  function renderDashboardData(data) {
    if (!data) return;
    const metrics = data.stats?.metrics;
    if (metrics) {
      statTotal.textContent = String(metrics.totalAnalyzed ?? 0);
      statSafe.textContent = String(metrics.safeCount ?? 0);
      statHigh.textContent = String(metrics.highRiskCount ?? 0);
      statCritical.textContent = String(metrics.criticalCount ?? 0);
    }

    const analyses = data.analyses || [];
    while (recentList.firstChild) {
      recentList.removeChild(recentList.firstChild);
    }
    if (analyses.length > 0) {
      recentCard.style.display = 'block';
      analyses.forEach((item) => {
        const li = document.createElement('li');
        li.className = 'recent-item';
        const left = document.createElement('div');
        left.style.cssText = 'min-width:0; flex:1;';
        const subj = document.createElement('div');
        subj.style.cssText = 'font-weight:600; font-size:11px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;';
        subj.textContent = item.metadata?.subject || 'No subject';
        const sub = document.createElement('div');
        sub.style.cssText = 'font-size:10px; color:#64748b; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;';
        sub.textContent = item.metadata?.sender_email || item.metadata?.sender || 'Unknown sender';
        left.append(subj, sub);

        const badge = document.createElement('span');
        const sev = item.threat_analysis?.severity || 'SAFE';
        badge.className = `sev-tag sev-${sev}`;
        badge.textContent = `${item.threat_analysis?.threat_score ?? 0}`;

        li.append(left, badge);
        li.addEventListener('click', () => displayResult(item));
        recentList.appendChild(li);
      });
    } else {
      recentCard.style.display = 'none';
    }
  }

  function displayResult(analysis) {
    if (!analysis) return;
    currentAnalysisId = analysis._id;
    resultCard.style.display = 'block';

    const threat = analysis.threat_analysis || {};
    const score = threat.threat_score ?? 0;
    const severity = threat.severity || 'SAFE';

    scoreVal.textContent = `${score}/100`;
    sevTag.textContent = severity;
    sevTag.className = `sev-tag sev-${severity}`;
    verdictText.textContent = threat.verdict || '';

    while (authPills.firstChild) {
      authPills.removeChild(authPills.firstChild);
    }
    const reportedAuth = analysis.auth_headers?.reported_status || {};
    const dnsChecks = analysis.auth_headers?.dns_checks || {};
    ['spf', 'dkim', 'dmarc'].forEach((proto) => {
      const val = reportedAuth[proto] && reportedAuth[proto] !== 'NOT_RECORDED'
        ? String(reportedAuth[proto]).toUpperCase()
        : 'NOT EVALUATED';
      const pill = document.createElement('span');
      pill.className = 'auth-pill';
      pill.textContent = `${proto.toUpperCase()}: ${val}`;
      authPills.appendChild(pill);
    });
    if (dnsChecks.spf?.checked) {
      const spfDnsPill = document.createElement('span');
      spfDnsPill.className = 'auth-pill';
      spfDnsPill.textContent = `DNS SPF: ${dnsChecks.spf.record_found ? 'Published' : 'Missing'}`;
      authPills.appendChild(spfDnsPill);
    }
    if (dnsChecks.dmarc?.checked) {
      const dmarcDnsPill = document.createElement('span');
      dmarcDnsPill.className = 'auth-pill';
      dmarcDnsPill.textContent = `DNS DMARC: ${dnsChecks.dmarc.record_found ? `p=${dnsChecks.dmarc.policy || 'set'}` : 'Missing'}`;
      authPills.appendChild(dmarcDnsPill);
    }

    while (findingsList.firstChild) {
      findingsList.removeChild(findingsList.firstChild);
    }

    const findings = threat.findings || [];
    if (findings.length === 0) {
      const li = document.createElement('li');
      li.className = 'finding-item';
      li.textContent = 'No scored threat signals identified in the available evidence.';
      findingsList.appendChild(li);
    } else {
      findings.slice(0, 4).forEach((f) => {
        const li = document.createElement('li');
        li.className = `finding-item ${f.severity === 'CRITICAL' ? 'finding-critical' : f.severity === 'HIGH' ? 'finding-high' : ''}`;
        li.textContent = `[${f.severity}] ${f.signal} (+${f.points} pts)`;
        findingsList.appendChild(li);
      });
    }

    fullReportLink.href = `${WEB_BASE}/analysis/${encodeURIComponent(analysis._id)}`;
  }

  const sessionApi = window.CyberGuardSession;

  async function refreshDashboard() {
    const dashRes = await sessionApi.getDashboardData();
    if (dashRes?.invalidated) {
      showAuthView(dashRes.error || 'Session expired. Please sign in again.');
      return;
    }
    if (dashRes?.offline) {
      setStatus('Backend Offline', 'offline');
      showInfo('Backend server is currently unreachable. Your login session remains saved.');
      return;
    }
    if (dashRes?.ok) {
      renderDashboardData(dashRes);
    }
  }

  // --- Attach ALL UI Event Listeners Immediately (never block behind async network calls) ---
  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    closeSuggestions();
    showError('');
    showInfo('');

    const email = loginEmailInput.value.trim();
    const password = loginPasswordInput.value;
    if (!email || !password) {
      showError('Please enter both your email address and password.');
      return;
    }

    loginBtn.disabled = true;
    loginBtn.textContent = 'Signing In...';
    try {
      const loginRes = await sessionApi.loginUser(email, password);
      if (!loginRes?.ok) {
        showError(loginRes?.error || 'Sign in failed.');
        return;
      }
      loginPasswordInput.value = '';
      await loadRememberedEmails();
      setStatus('Gateway Online', 'online');
      showAuthenticatedView(loginRes.user);
      await refreshDashboard();
    } catch (err) {
      showError(err?.message || 'Unable to sign in.');
    } finally {
      loginBtn.disabled = false;
      loginBtn.textContent = 'Sign In';
    }
  });

  logoutBtn.addEventListener('click', async () => {
    showError('');
    showInfo('');
    await sessionApi.logoutUser();
    showAuthView('');
    showInfo('You have been signed out.');
  });

  openWebPortalBtn.addEventListener('click', () => {
    chrome.tabs.create({ url: WEB_BASE });
  });

  toggleRawBtn.addEventListener('click', () => {
    rawPasteBox.style.display = rawPasteBox.style.display === 'none' ? 'block' : 'none';
  });

  async function extractGmailDirectInPage() {
    try {
      const visibleRoots = Array.from(
        document.querySelectorAll('.adn, .gs, div[role="listitem"]')
      ).filter((el) => el.offsetParent !== null && el.querySelector('.a3s, .ii.gt'));
      const activeMessageRoot = visibleRoots[visibleRoots.length - 1] || document;

      // 1. Try fetching the full RFC 5322 original message from Gmail's same-origin "Show Original" view
      try {
        const msgIdHolder =
          (activeMessageRoot !== document && activeMessageRoot.hasAttribute('data-legacy-message-id') ? activeMessageRoot : null) ||
          (activeMessageRoot !== document ? activeMessageRoot.closest('[data-legacy-message-id]') : null) ||
          activeMessageRoot.querySelector('[data-legacy-message-id]') ||
          Array.from(document.querySelectorAll('[data-legacy-message-id]')).find((el) => el.offsetParent !== null && el.querySelector('.a3s')) ||
          Array.from(document.querySelectorAll('[data-legacy-message-id]')).filter((el) => el.offsetParent !== null).pop();
        const legacyMsgId = msgIdHolder?.getAttribute('data-legacy-message-id') || '';

        let ik = Array.isArray(window.GLOBALS) && typeof window.GLOBALS[9] === 'string'
          ? window.GLOBALS[9]
          : '';
        if (!ik) {
          const ikLink = document.querySelector('a[href*="ik="]');
          ik = ikLink?.getAttribute('href')?.match(/[?&]ik=([a-f0-9]{6,24})/i)?.[1] || '';
        }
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

        if (ik && legacyMsgId) {
          const accountIndex = (window.location.pathname.match(/\/mail\/u\/(\d+)/) || [])[1] || '0';
          const omUrl = `https://mail.google.com/mail/u/${accountIndex}/?ui=2&ik=${encodeURIComponent(ik)}&view=om&th=${encodeURIComponent(legacyMsgId)}`;
          const omResp = await fetch(omUrl, { credentials: 'include' });
          if (omResp.ok) {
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
              return { success: true, emailText: rawText, isFullOriginal: true };
            }
          }
        }
      } catch {
        // Fall back to visible DOM extraction if Show Original fetch is unavailable
      }

      // 2. Fallback: extract from the currently visible active message DOM only (never hidden inbox rows)
      const subjectEl = document.querySelector('h2[data-thread-perm-id], .hP, h2.hP, div[role="main"] h2');
      const subject = subjectEl ? (subjectEl.textContent || '').trim() : '';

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

      const dateEl = activeMessageRoot.querySelector('span.g3') || document.querySelector('span.g3[title], span.g3');
      const rawDateText = dateEl
        ? (dateEl.getAttribute('title') || dateEl.getAttribute('aria-label') || dateEl.textContent || '').trim()
        : '';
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
      });
      const recipientEmail = Array.from(recipientEmails).join(', ');

      const bodyEls = Array.from(
        (activeMessageRoot !== document ? activeMessageRoot : document).querySelectorAll('.a3s, .ii.gt, div[aria-label*="Message Body"]')
      ).filter((el) => el.offsetParent !== null);
      let bodyText = '';
      let bodyHtml = '';
      for (let i = bodyEls.length - 1; i >= 0; i--) {
        const candidate = bodyEls[i];
        const text = candidate.innerText || candidate.textContent || '';
        if (text.trim().length > 0) {
          bodyText = text.trim();
          bodyHtml = candidate.innerHTML || '';
          break;
        }
      }

      if (!bodyText) {
        return { success: false, error: 'No open email message found in Gmail. Open an email first.' };
      }

      const hasHtml = Boolean(bodyHtml && bodyHtml.includes('<'));
      const contentType = hasHtml ? 'text/html; charset="UTF-8"' : 'text/plain; charset="UTF-8"';
      const payload = hasHtml ? bodyHtml : bodyText;
      const headers = ['X-CyberGuard-Source: gmail_dom_scan'];
      if (sender) headers.push(`From: ${sender}`);
      if (recipientEmail) headers.push(`To: ${recipientEmail}`);
      if (ccHeader) headers.push(`Cc: ${ccHeader}`);
      if (replyToHeader) headers.push(`Reply-To: ${replyToHeader}`);
      if (subject) headers.push(`Subject: ${subject}`);
      if (dateHeader) headers.push(`Date: ${dateHeader}`);
      if (mailedByHeader) headers.push(`X-Gmail-Mailed-By: ${mailedByHeader}`);
      if (signedByHeader) headers.push(`X-Gmail-Signed-By: ${signedByHeader}`);
      headers.push(`Content-Type: ${contentType}`);
      return { success: true, emailText: [...headers, '', payload].join('\r\n') };
    } catch (err) {
      return { success: false, error: err?.message || 'Failed to read Gmail message.' };
    }
  }

  function extractFromTab(tabId) {
    return new Promise((resolve) => {
      chrome.tabs.sendMessage(tabId, { action: 'EXTRACT_GMAIL_CONTENT' }, (response) => {
        if (chrome.runtime.lastError) {
          resolve({ needsInjection: true, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(response || { success: false, error: 'No response from Gmail tab.' });
      });
    });
  }

  // --- Scanning Workflow ---
  async function runScanSubmission(rawEmail, filename, sourceNote = '') {
    if (isScanning) return;
    isScanning = true;
    showError('');
    showInfo('');
    scanGmailBtn.disabled = true;
    scanRawBtn.disabled = true;
    scanProgress.style.display = 'block';
    scanProgress.textContent = 'Step 2/3: Running forensic parser and threat engine...';

    try {
      const res = await sessionApi.scanEmailRaw(rawEmail, filename);
      if (!res?.ok) {
        if (res?.invalidated) {
          showAuthView(res.error || 'Session expired. Please sign in again.');
          return;
        }
        showError(res?.error || 'Scan failed.');
        return;
      }

      scanProgress.textContent = 'Step 3/3: Forensic report ready.';
      if (sourceNote) showInfo(sourceNote);
      displayResult(res.analysis);
      await refreshDashboard();
    } catch (err) {
      showError(err?.message || 'Scan failed.');
    } finally {
      isScanning = false;
      scanGmailBtn.disabled = false;
      scanRawBtn.disabled = false;
      setTimeout(() => { scanProgress.style.display = 'none'; }, 1800);
    }
  }

  scanGmailBtn.addEventListener('click', async () => {
    if (isScanning) return;
    showError('');
    showInfo('');
    scanProgress.style.display = 'block';
    scanProgress.textContent = 'Step 1/3: Extracting open Gmail message & headers...';

    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.id) {
        scanProgress.style.display = 'none';
        showError('No active browser tab found.');
        return;
      }
      if (!tab.url || !tab.url.includes('mail.google.com')) {
        scanProgress.style.display = 'none';
        showError('Open an email inside Gmail (mail.google.com), or use "Paste Raw / .EML" below.');
        return;
      }

      let response = null;
      if (chrome.scripting?.executeScript) {
        try {
          const results = await chrome.scripting.executeScript({
            target: { tabId: tab.id },
            world: 'MAIN',
            func: extractGmailDirectInPage
          });
          if (results && results[0] && results[0].result) {
            response = results[0].result;
          }
        } catch {
          // Fall back to content script message if MAIN world injection is unavailable
        }
      }

      if (!response || !response.success) {
        const tabResponse = await extractFromTab(tab.id);
        if (!tabResponse.needsInjection) {
          response = tabResponse;
        } else if (chrome.scripting?.executeScript) {
          try {
            await chrome.scripting.insertCSS({ target: { tabId: tab.id }, files: ['content.css'] }).catch(() => {});
            await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
            response = await extractFromTab(tab.id);
          } catch (injectErr) {
            response = {
              success: false,
              error: `Reload CyberGuard in chrome://extensions/ and refresh Gmail (F5). (${injectErr?.message || 'Injection blocked'})`
            };
          }
        }
      }

      if (!response || !response.success || !response.emailText) {
        scanProgress.style.display = 'none';
        const friendlyError = response?.needsInjection
          ? 'Please reload CyberGuard in chrome://extensions/ and refresh the Gmail tab (F5) once.'
          : (response?.error || 'Could not read the active Gmail message. Open an email thread in Gmail.');
        showError(friendlyError);
        return;
      }

      await runScanSubmission(
        response.emailText,
        response.isFullOriginal ? 'gmail_original_message.eml' : 'gmail_extracted_message.eml',
        response.isFullOriginal
          ? 'Full RFC 5322 source (.eml) fetched via Gmail Show Original.'
          : 'Scanned open Gmail DOM (full mail-server headers were unavailable from this view).'
      );
    } catch (err) {
      scanProgress.style.display = 'none';
      showError(err?.message || 'Unable to extract Gmail content.');
    }
  });

  scanRawBtn.addEventListener('click', async () => {
    const raw = rawEmailInput.value.trim();
    if (!raw) {
      showError('Paste raw email headers/body before analyzing.');
      return;
    }
    await runScanSubmission(raw, 'extension_pasted_email.eml');
  });

  downloadPdfBtn.addEventListener('click', async () => {
    if (!currentAnalysisId) return;
    showError('');
    downloadPdfBtn.disabled = true;
    downloadPdfBtn.textContent = 'Exporting...';
    try {
      const res = await sessionApi.fetchPdfReport(currentAnalysisId);
      if (!res?.ok) {
        if (res?.invalidated) {
          showAuthView(res.error || 'Session expired. Please sign in again.');
          return;
        }
        showError(res?.error || 'Could not download PDF report.');
        return;
      }

      const byteChars = atob(res.base64);
      const byteArray = new Uint8Array(byteChars.length);
      for (let i = 0; i < byteChars.length; i++) {
        byteArray[i] = byteChars.charCodeAt(i);
      }
      const blob = new Blob([byteArray], { type: 'application/pdf' });
      const blobUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = res.filename || 'Forensic_Report.pdf';
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 1500);
    } catch (err) {
      showError(err?.message || 'PDF download failed.');
    } finally {
      downloadPdfBtn.disabled = false;
      downloadPdfBtn.textContent = 'Download PDF';
    }
  });

  // --- Initial Session Hydration (Persistence Across Popup Reopen & Browser Restart) ---
  await loadRememberedEmails();
  const cached = await chrome.storage.local.get([
    'cyberguard_token',
    'cyberguard_refresh_token',
    'cyberguard_user',
    'cyberguard_last_scan'
  ]);

  if (cached.cyberguard_user && (cached.cyberguard_token || cached.cyberguard_refresh_token)) {
    // Immediately render authenticated dashboard from persistent storage without flickering to login
    showAuthenticatedView(cached.cyberguard_user);
    if (cached.cyberguard_last_scan) {
      displayResult(cached.cyberguard_last_scan);
    }
  }

  try {
    const sessionCheck = await sessionApi.checkSession();
    if (sessionCheck?.authenticated && sessionCheck.offline) {
      setStatus('Backend Offline', 'offline');
      showAuthenticatedView(sessionCheck.user);
      showInfo('Backend server is unreachable. Your authenticated session is preserved.');
    } else if (sessionCheck?.authenticated) {
      setStatus('Gateway Online', 'online');
      showInfo('');
      showAuthenticatedView(sessionCheck.user);
      await refreshDashboard();
    } else {
      const online = await sessionApi.checkBackendHealth();
      setStatus(online ? 'Gateway Online' : 'Backend Offline', online ? 'online' : 'offline');
      showAuthView(sessionCheck?.invalidated ? sessionCheck.error : '');
    }
  } catch (err) {
    setStatus('Backend Offline', 'offline');
    if (!cached.cyberguard_user) {
      showAuthView(err?.message || 'Could not initialize extension session.');
    }
  }
});
