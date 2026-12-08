// Background service worker for CyberGuard Forensics Extension (Manifest V3)
// Delegates to shared session.js so content scripts and popup share identical storage & refresh logic.

importScripts('session.js');

chrome.runtime.onInstalled.addListener(() => {
  console.log('CyberGuard Forensics extension initialized.');
});

chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  (async () => {
    try {
      const api = self.CyberGuardSession;
      if (request.action === 'LOGIN') {
        sendResponse(await api.loginUser(request.email, request.password));
        return;
      }
      if (request.action === 'LOGOUT') {
        sendResponse(await api.logoutUser());
        return;
      }
      if (request.action === 'CHECK_SESSION') {
        sendResponse(await api.checkSession());
        return;
      }
      if (request.action === 'SCAN_EMAIL') {
        sendResponse(await api.scanEmailRaw(request.raw_email, request.filename));
        return;
      }
      if (request.action === 'GET_DASHBOARD_DATA') {
        sendResponse(await api.getDashboardData());
        return;
      }
      if (request.action === 'FETCH_PDF_REPORT') {
        sendResponse(await api.fetchPdfReport(request.analysisId));
        return;
      }
      sendResponse({ ok: false, error: 'Unsupported extension action.' });
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || 'Unexpected extension error.' });
    }
  })();
  return true;
});
