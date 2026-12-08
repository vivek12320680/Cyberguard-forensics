// Shared session, token-refresh, and API helper for CyberGuard Forensics Extension
// Runs directly in popup.html (zero dependency on service worker wakeup) and in background.js.

(function (globalScope) {
  const API_BASE = 'https://cyberguard-backend-ctrz.onrender.com/api';
  const HEALTH_URL = 'https://cyberguard-backend-ctrz.onrender.com/health';
  const STORAGE_KEYS = {
    TOKEN: 'cyberguard_token',
    REFRESH_TOKEN: 'cyberguard_refresh_token',
    USER: 'cyberguard_user',
    RECENT_EMAILS: 'cyberguard_recent_emails',
    LAST_SCAN: 'cyberguard_last_scan'
  };

  let activeRefreshPromise = null;
  const inFlightScanHashes = new Set();

  async function getSessionState() {
    const stored = await chrome.storage.local.get([
      STORAGE_KEYS.TOKEN,
      STORAGE_KEYS.REFRESH_TOKEN,
      STORAGE_KEYS.USER
    ]);
    return {
      token: stored[STORAGE_KEYS.TOKEN] || null,
      refreshToken: stored[STORAGE_KEYS.REFRESH_TOKEN] || null,
      user: stored[STORAGE_KEYS.USER] || null
    };
  }

  async function saveSessionState({ token, refreshToken, user }) {
    const payload = {};
    if (token) payload[STORAGE_KEYS.TOKEN] = token;
    if (refreshToken) payload[STORAGE_KEYS.REFRESH_TOKEN] = refreshToken;
    if (user) payload[STORAGE_KEYS.USER] = user;
    if (Object.keys(payload).length > 0) {
      await chrome.storage.local.set(payload);
    }

    if (user?.email) {
      const existing = await chrome.storage.local.get([STORAGE_KEYS.RECENT_EMAILS]);
      const list = Array.isArray(existing[STORAGE_KEYS.RECENT_EMAILS])
        ? existing[STORAGE_KEYS.RECENT_EMAILS]
        : [];
      const normalized = String(user.email).trim().toLowerCase();
      const updated = [normalized, ...list.filter((item) => item !== normalized)].slice(0, 6);
      await chrome.storage.local.set({ [STORAGE_KEYS.RECENT_EMAILS]: updated });
    }
  }

  async function clearSessionState() {
    await chrome.storage.local.remove([
      STORAGE_KEYS.TOKEN,
      STORAGE_KEYS.REFRESH_TOKEN,
      STORAGE_KEYS.USER,
      STORAGE_KEYS.LAST_SCAN
    ]);
  }

  async function refreshAccessToken() {
    if (activeRefreshPromise) {
      return activeRefreshPromise;
    }

    activeRefreshPromise = (async () => {
      const { refreshToken } = await getSessionState();
      if (!refreshToken) {
        return { ok: false, invalidated: true, error: 'No refresh token available.' };
      }

      try {
        const response = await fetch(`${API_BASE}/auth/refresh`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ refreshToken })
        });

        if (response.status === 401 || response.status === 403) {
          await clearSessionState();
          return { ok: false, invalidated: true, error: 'Session expired or revoked. Please sign in again.' };
        }

        if (!response.ok) {
          return { ok: false, invalidated: false, error: `Refresh temporarily unavailable (HTTP ${response.status}).` };
        }

        const data = await response.json();
        await saveSessionState({
          token: data.token,
          refreshToken: data.refreshToken,
          user: data.user
        });
        return { ok: true, token: data.token, user: data.user };
      } catch {
        return { ok: false, invalidated: false, offline: true, error: 'Backend server unreachable.' };
      } finally {
        activeRefreshPromise = null;
      }
    })();

    return activeRefreshPromise;
  }

  async function authenticatedFetch(endpoint, options = {}) {
    let { token, refreshToken } = await getSessionState();

    if (!token && refreshToken) {
      const refreshed = await refreshAccessToken();
      if (!refreshed.ok) {
        return {
          ok: false,
          status: refreshed.invalidated ? 401 : 503,
          invalidated: refreshed.invalidated,
          offline: Boolean(refreshed.offline),
          error: refreshed.error
        };
      }
      token = refreshed.token;
    }

    if (!token) {
      return { ok: false, status: 401, invalidated: true, error: 'Authentication required.' };
    }

    const executeRequest = async (bearerToken) => {
      const headers = new Headers(options.headers || {});
      headers.set('Authorization', `Bearer ${bearerToken}`);
      if (options.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      return fetch(`${API_BASE}${endpoint}`, { ...options, headers });
    };

    let response;
    try {
      response = await executeRequest(token);
    } catch {
      return { ok: false, status: 0, offline: true, invalidated: false, error: 'Backend server is unreachable.' };
    }

    if ((response.status === 401 || response.status === 403) && refreshToken) {
      const refreshed = await refreshAccessToken();
      if (refreshed.ok && refreshed.token) {
        try {
          response = await executeRequest(refreshed.token);
        } catch {
          return { ok: false, status: 0, offline: true, invalidated: false, error: 'Backend server is unreachable.' };
        }
      } else if (refreshed.invalidated) {
        return {
          ok: false,
          status: 401,
          invalidated: true,
          error: refreshed.error || 'Session expired. Please sign in again.'
        };
      } else {
        return {
          ok: false,
          status: 503,
          offline: Boolean(refreshed.offline),
          invalidated: false,
          error: refreshed.error || 'Could not verify session.'
        };
      }
    } else if (response.status === 401 || response.status === 403) {
      const errBody = await response.json().catch(() => ({}));
      if (response.status === 401 || /invalid or expired authorization token|session expired/i.test(errBody.error || '')) {
        await clearSessionState();
        return {
          ok: false,
          status: response.status,
          invalidated: true,
          error: errBody.error || 'Session expired. Please sign in again.'
        };
      }
      return { ok: false, status: response.status, invalidated: false, error: errBody.error || 'Access denied.' };
    }

    return { ok: response.ok, status: response.status, response };
  }

  async function computeSha256Hex(text) {
    const bytes = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  async function loginUser(email, password) {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, clientType: 'extension' })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { ok: false, error: data.error || 'Authentication failed.' };
    }
    await saveSessionState({
      token: data.token,
      refreshToken: data.refreshToken,
      user: data.user
    });
    return { ok: true, user: data.user };
  }

  async function logoutUser() {
    const { token, refreshToken } = await getSessionState();
    try {
      await fetch(`${API_BASE}/auth/logout`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {})
        },
        body: JSON.stringify({ refreshToken })
      });
    } catch {
      // Always clear local storage even if backend is offline during logout
    }
    await clearSessionState();
    return { ok: true };
  }

  async function checkSession() {
    const stored = await getSessionState();
    if (!stored.token && !stored.refreshToken) {
      return { authenticated: false };
    }
    const result = await authenticatedFetch('/auth/me');
    if (result.offline) {
      return {
        authenticated: Boolean(stored.user),
        offline: true,
        user: stored.user,
        error: result.error
      };
    }
    if (!result.ok) {
      return {
        authenticated: false,
        invalidated: Boolean(result.invalidated),
        error: result.error
      };
    }
    const data = await result.response.json();
    await saveSessionState({ user: data.user });
    return { authenticated: true, user: data.user };
  }

  async function scanEmailRaw(rawEmail, filename) {
    const text = typeof rawEmail === 'string' ? rawEmail : '';
    if (!text.trim()) {
      return { ok: false, error: 'Empty email content.' };
    }
    const hash = await computeSha256Hex(text);
    if (inFlightScanHashes.has(hash)) {
      return { ok: false, error: 'Scan already in progress for this message.' };
    }
    inFlightScanHashes.add(hash);
    try {
      const result = await authenticatedFetch('/analyses/raw', {
        method: 'POST',
        body: JSON.stringify({
          raw_email: text,
          filename: filename || 'gmail_extracted_message.eml'
        })
      });
      if (!result.response) {
        return {
          ok: false,
          invalidated: Boolean(result.invalidated),
          offline: Boolean(result.offline),
          error: result.error
        };
      }
      const data = await result.response.json().catch(() => ({}));
      if (!result.ok) {
        return { ok: false, error: data.error || `Scan failed (HTTP ${result.status})` };
      }
      await chrome.storage.local.set({ [STORAGE_KEYS.LAST_SCAN]: data.analysis });
      return { ok: true, analysis: data.analysis };
    } finally {
      inFlightScanHashes.delete(hash);
    }
  }

  async function getDashboardData() {
    const [statsRes, listRes] = await Promise.all([
      authenticatedFetch('/dashboard/stats'),
      authenticatedFetch('/analyses?limit=4')
    ]);
    if (statsRes.invalidated || listRes.invalidated) {
      return { ok: false, invalidated: true, error: 'Session expired. Please sign in again.' };
    }
    if (statsRes.offline || listRes.offline) {
      return { ok: false, offline: true, error: 'Backend server unreachable.' };
    }
    const stats = statsRes.ok ? await statsRes.response.json() : null;
    const list = listRes.ok ? await listRes.response.json() : null;
    return { ok: true, stats, analyses: list?.analyses || [] };
  }

  async function fetchPdfReport(analysisId) {
    const safeId = encodeURIComponent(String(analysisId || ''));
    const result = await authenticatedFetch(`/reports/${safeId}/pdf`);
    if (!result.response) {
      return {
        ok: false,
        invalidated: Boolean(result.invalidated),
        error: result.error || 'Could not download PDF report.'
      };
    }
    if (!result.ok) {
      const errData = await result.response.json().catch(() => ({}));
      return { ok: false, error: errData.error || `Failed to export PDF (HTTP ${result.status})` };
    }
    const buffer = await result.response.arrayBuffer();
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    const disposition = result.response.headers.get('Content-Disposition') || '';
    const filename = disposition.match(/filename="?([^";]+)"?/i)?.[1] || `Forensic_Report_${safeId}.pdf`;
    return { ok: true, base64: btoa(binary), filename };
  }

  async function checkBackendHealth() {
    try {
      const res = await fetch(HEALTH_URL);
      return res.ok;
    } catch {
      return false;
    }
  }

  globalScope.CyberGuardSession = {
    STORAGE_KEYS,
    getSessionState,
    saveSessionState,
    clearSessionState,
    refreshAccessToken,
    authenticatedFetch,
    loginUser,
    logoutUser,
    checkSession,
    scanEmailRaw,
    getDashboardData,
    fetchPdfReport,
    checkBackendHealth
  };
})(typeof self !== 'undefined' ? self : window);
