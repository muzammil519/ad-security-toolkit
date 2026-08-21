const TOKEN_KEY = 'ad_toolkit_token';
const ROLE_KEY = 'ad_toolkit_role';
const USERNAME_KEY = 'ad_toolkit_username';

export function getToken() {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function getSession() {
  return {
    token: sessionStorage.getItem(TOKEN_KEY),
    role: sessionStorage.getItem(ROLE_KEY),
    username: sessionStorage.getItem(USERNAME_KEY),
  };
}

export function setSession({ access_token, role, username }) {
  sessionStorage.setItem(TOKEN_KEY, access_token);
  sessionStorage.setItem(ROLE_KEY, role);
  sessionStorage.setItem(USERNAME_KEY, username);
}

export function clearSession() {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(ROLE_KEY);
  sessionStorage.removeItem(USERNAME_KEY);
}

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function request(path, { method = 'GET', body, params, raw = false } = {}) {
  const token = getToken();
  let url = path;
  if (params) {
    const qs = new URLSearchParams(
      Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== ''))
    ).toString();
    if (qs) url += `?${qs}`;
  }

  const res = await fetch(url, {
    method,
    headers: {
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401) {
    clearSession();
    window.location.href = '/login';
    throw new ApiError('Session expired', 401);
  }

  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = await res.json();
      detail = j.detail || detail;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(detail, res.status);
  }

  if (raw) return res;
  if (res.status === 204) return null;
  return res.json();
}

export const api = {
  login: (username, password) =>
    request('/api/auth/login', { method: 'POST', body: { username, password } }),

  runAssessment: () => request('/api/assessment/run', { method: 'POST' }),

  dashboardSummary: () => request('/api/dashboard/summary'),

  listFindings: ({ severity, category, status } = {}) =>
    request('/api/findings', { params: { severity, category, status } }),
  getFinding: (id) => request(`/api/findings/${id}`),
  updateFindingStatus: (id, status_value, note) =>
    request(`/api/findings/${id}/status`, { method: 'PATCH', params: { status_value, note } }),

  attackPaths: () => request('/api/attack-paths'),

  listPrincipals: (object_type) => request('/api/ad-objects/principals', { params: { object_type } }),
  getPrincipal: (dn) => request(`/api/ad-objects/principals/${encodeURIComponent(dn)}`),
  listGroups: () => request('/api/ad-objects/groups'),

  auditLog: (limit = 200) => request('/api/audit-log', { params: { limit } }),

  downloadPdfReport: async () => {
    const res = await request('/api/reports/pdf', { raw: true });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ad_security_assessment_report.pdf';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};

export { ApiError };
