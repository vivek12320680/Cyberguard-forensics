const API_BASE = '/api';

export function getAuthToken(): string | null {
  return localStorage.getItem('token');
}

export function setAuthToken(token: string | null): void {
  if (token) {
    localStorage.setItem('token', token);
  } else {
    localStorage.removeItem('token');
  }
}

export function getRefreshToken(): string | null {
  return localStorage.getItem('refresh_token');
}

export function setRefreshToken(token: string | null): void {
  if (token) {
    localStorage.setItem('refresh_token', token);
  } else {
    localStorage.removeItem('refresh_token');
  }
}

export function getRememberedEmails(): string[] {
  try {
    const raw = localStorage.getItem('cyberguard_recent_emails');
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((item) => typeof item === 'string') : [];
  } catch {
    return [];
  }
}

export function rememberLoginEmail(email: string): void {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return;
  const existing = getRememberedEmails();
  const updated = [normalized, ...existing.filter((item) => item !== normalized)].slice(0, 6);
  localStorage.setItem('cyberguard_recent_emails', JSON.stringify(updated));
}

let refreshPromise: Promise<string | null> | null = null;

async function tryRefreshAccessToken(): Promise<string | null> {
  if (refreshPromise) return refreshPromise;
  const currentRefreshToken = getRefreshToken();
  if (!currentRefreshToken) return null;

  refreshPromise = (async () => {
    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken: currentRefreshToken })
      });
      if (!response.ok) {
        if (response.status === 401 || response.status === 403) {
          setAuthToken(null);
          setRefreshToken(null);
        }
        return null;
      }
      const data = await response.json();
      if (data.token) setAuthToken(data.token);
      if (data.refreshToken) setRefreshToken(data.refreshToken);
      return data.token || null;
    } catch {
      return null;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

async function fetchWithAutoRefresh(endpoint: string, options: RequestInit = {}): Promise<Response> {
  const token = getAuthToken();
  const execute = (bearerToken: string | null) => {
    const headers = new Headers(options.headers || {});
    if (bearerToken && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${bearerToken}`);
    }
    if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    return fetch(`${API_BASE}${endpoint}`, { ...options, headers });
  };

  let response = await execute(token);
  const isAuthEndpoint = endpoint.startsWith('/auth/login') || endpoint.startsWith('/auth/register') || endpoint.startsWith('/auth/refresh');
  if (!isAuthEndpoint && (response.status === 401 || response.status === 403) && getRefreshToken()) {
    const newToken = await tryRefreshAccessToken();
    if (newToken) {
      const retryHeaders = new Headers(options.headers || {});
      retryHeaders.set('Authorization', `Bearer ${newToken}`);
      response = await execute(newToken);
    }
  }
  return response;
}

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const response = await fetchWithAutoRefresh(endpoint, options);

  if (!response.ok) {
    let errorMsg = `HTTP Error ${response.status}`;
    try {
      const errorData = await response.json();
      errorMsg = errorData.error || errorData.message || errorMsg;
    } catch {
      // fallback text
    }
    throw new Error(errorMsg);
  }

  return response.json() as Promise<T>;
}

export const api = {
  // Auth
  login: (credentials: { email: string; password: string }) =>
    request<any>('/auth/login', { method: 'POST', body: JSON.stringify({ ...credentials, clientType: 'web' }) }),
  register: (data: any) =>
    request<any>('/auth/register', { method: 'POST', body: JSON.stringify({ ...data, clientType: 'web' }) }),
  logout: (refreshToken?: string | null) =>
    fetch(`${API_BASE}/auth/logout`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(getAuthToken() ? { Authorization: `Bearer ${getAuthToken()}` } : {})
      },
      body: JSON.stringify({ refreshToken: refreshToken || undefined })
    }).catch(() => undefined),
  requestPasswordReset: (email: string) =>
    request<{ message: string }>('/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email })
    }),
  resetPassword: (data: { token: string; newPassword: string }) =>
    request<{ message: string }>('/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify(data)
    }),
  getMe: () => request<any>('/auth/me'),
  changePassword: (data: { currentPassword: string; newPassword: string }) =>
    request<{ message: string; token: string; refreshToken?: string }>('/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(data)
    }),

  // Analyses
  analyzeRaw: (data: { raw_email: string; filename?: string }) =>
    request<any>('/analyses/raw', { method: 'POST', body: JSON.stringify(data) }),
  uploadEml: (file: File) => {
    const formData = new FormData();
    formData.append('file', file);
    return request<any>('/analyses/upload', { method: 'POST', body: formData });
  },
  getAnalyses: (params?: { page?: number; limit?: number; severity?: string; search?: string }) => {
    const query = new URLSearchParams();
    if (params?.page) query.append('page', params.page.toString());
    if (params?.limit) query.append('limit', params.limit.toString());
    if (params?.severity) query.append('severity', params.severity);
    if (params?.search) query.append('search', params.search);
    return request<any>(`/analyses?${query.toString()}`);
  },
  getAnalysisById: (id: string) => request<any>(`/analyses/${id}`),
  deleteAnalysis: (id: string) => request<any>(`/analyses/${id}`, { method: 'DELETE' }),
  verifyEvidenceHash: (id: string) => request<any>(`/analyses/${id}/verify-hash`),

  // Admin Management & Audit Logs
  getAllUsers: () => request<any>('/admin/users'),
  updateUserRole: (id: string, data: { role?: string; isActive?: boolean }) =>
    request<any>(`/admin/users/${id}/role`, { method: 'PATCH', body: JSON.stringify(data) }),
  createAdminPasswordResetLink: (id: string) =>
    request<{ resetUrl: string; expiresAt: string }>(`/admin/users/${id}/password-reset`, {
      method: 'POST',
      body: JSON.stringify({})
    }),
  getAuditLogs: (params?: { page?: number; limit?: number; action?: string }) => {
    const query = new URLSearchParams();
    if (params?.page) query.append('page', params.page.toString());
    if (params?.limit) query.append('limit', params.limit.toString());
    if (params?.action) query.append('action', params.action);
    return request<any>(`/admin/audit-logs?${query.toString()}`);
  },

  // Cases
  getCases: (params?: { status?: string; severity?: string }) => {
    const query = new URLSearchParams();
    if (params?.status) query.append('status', params.status);
    if (params?.severity) query.append('severity', params.severity);
    return request<any>(`/cases?${query.toString()}`);
  },
  getCaseById: (id: string) => request<any>(`/cases/${id}`),
  createCase: (data: any) => request<any>('/cases', { method: 'POST', body: JSON.stringify(data) }),
  updateCase: (id: string, data: any) =>
    request<any>(`/cases/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
  addCaseNote: (id: string, text: string) =>
    request<any>(`/cases/${id}/notes`, { method: 'POST', body: JSON.stringify({ text }) }),

  // Intelligence & Correlation
  queryIp: (ip: string) => request<any>('/intel/ip', { method: 'POST', body: JSON.stringify({ ip }) }),
  getCorrelationGraph: () => request<any>('/intel/correlation-graph'),

  // Reports
  downloadReportPdf: async (analysisId: string): Promise<void> => {
    if (!getAuthToken() && !getRefreshToken()) {
      throw new Error('You must sign in before downloading a report.');
    }

    const response = await fetchWithAutoRefresh(`/reports/${encodeURIComponent(analysisId)}/pdf`);
    if (!response.ok) {
      let errorMessage = `HTTP Error ${response.status}`;
      try {
        const errorData = await response.json();
        errorMessage = errorData.error || errorData.message || errorMessage;
      } catch {
        // Keep the HTTP status message when the server does not return JSON.
      }
      throw new Error(errorMessage);
    }

    const contentDisposition = response.headers.get('Content-Disposition') || '';
    const filename = contentDisposition.match(/filename="?([^";]+)"?/i)?.[1] || `Forensic_Report_${analysisId}.pdf`;
    const objectUrl = URL.createObjectURL(await response.blob());
    const downloadLink = document.createElement('a');
    downloadLink.href = objectUrl;
    downloadLink.download = filename;
    downloadLink.style.display = 'none';
    document.body.appendChild(downloadLink);
    downloadLink.click();
    downloadLink.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  },

  // Dashboard
  getDashboardStats: () => request<any>('/dashboard/stats'),
  getSystemHealth: () => request<any>('/admin/system-health'),

  // AI Investigator
  askAi: (analysisId: string, query: string, conversationHistory: string[] = []) =>
    request<any>('/ai/ask', {
      method: 'POST',
      body: JSON.stringify({ analysisId, query, conversationHistory })
    })
};
