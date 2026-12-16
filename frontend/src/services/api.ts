const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? ''

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

export interface Tenant {
  id: number
  name: string
  slug: string
  description?: string | null
  is_active: boolean
}

export interface User {
  id: number
  email: string
  username: string
  full_name?: string | null
  is_active: boolean
  is_superuser: boolean
  tenant_id: number
  role_id: number
}

export interface CyberAsset {
  id: number
  name: string
  asset_type: string
  classification?: string | null
  criticality?: string | null
  owner?: string | null
  is_active: boolean
  tenant_id: number
}

export interface ScanTarget {
  id: number
  name: string
  target: string
  target_type: string
  authorization_reference: string
  description?: string | null
  is_active: boolean
  tenant_id: number
}

export type ScannerName = 'nmap' | 'openvas'

export interface ScanJob {
  id: number
  scanner: ScannerName
  status: string
  progress: number
  phase?: string | null
  target_id: number
  requested_by: number
  authorization_reference: string
  external_task_id?: string | null
  external_report_id?: string | null
  error_message?: string | null
  created_at: string
}

export interface SecurityFinding {
  id: number
  tenant_id: number
  scan_job_id?: number | null
  observation_id?: number | null
  nipe_job_id?: number | null
  engagement_id?: number | null
  finding_type: string
  title: string
  description: string
  severity: string
  confidence: string
  status: string
  source: string
  evidence?: string | null
  verification_tier?: string | null
  specialist_family?: string | null
  risk_score?: number | null
  risk_level?: string | null
  risk_factors?: string | null
  cvss_score?: number | null
  cve?: string | null
  cwe?: string | null
  cpe?: string | null
  cve_ids?: string[] | null
  max_cvss_score?: number | null
  cvss_vector?: string | null
  max_epss_score?: number | null
  is_kev?: boolean
  review_notes?: string | null
  reviewed_by?: number | null
  reviewed_at?: string | null
}

export interface NipeJobStatus {
  id: number
  tenant_id: number
  engagement_id: number
  status: string
  mode: string
  scope_hash: string
  current_phase?: string | null
  progress: number
  logs_tail?: string | null
  error_message?: string | null
  abort_requested: number
  created_at: string
  started_at?: string | null
  completed_at?: string | null
}

export interface NipeLaunchPayload {
  human_confirmed: boolean
  mode: 'network_only' | 'web_only' | 'network_and_web'
  allow_mutating_probes?: boolean
  requests_per_second?: number
}

export interface PentestTest {
  id: number
  engagement_id: number
  tenant_id: number
  title: string
  technique: string
  target: string
  status: string
  severity: string
  evidence?: string | null
  remediation?: string | null
  tested_by?: number | null
  created_at: string
  updated_at?: string | null
}

export interface PentestEngagement {
  id: number
  tenant_id: number
  name: string
  client_contact?: string | null
  authorized_by?: string | null
  authorization_reference: string
  scope: string
  rules_of_engagement?: string | null
  status: string
  start_date?: string | null
  end_date?: string | null
  created_by: number
  created_at: string
  updated_at?: string | null
  tests?: PentestTest[]
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  const token = localStorage.getItem('access_token')

  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  if (init.body instanceof URLSearchParams) {
    headers.set('Content-Type', 'application/x-www-form-urlencoded')
  } else if (init.body instanceof FormData) {
    // FormData sets its own multipart boundary.
  } else if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const response = await fetch(`${API_BASE_URL}${path}`, { ...init, headers })

  const isLoginRequest =
    path.startsWith('/api/v1/auth/login') || path.startsWith('/api/v1/auth/refresh')

  if (response.status === 401 && !isLoginRequest) {
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    window.location.href = '/login'
    throw new ApiError(401, 'Authentication required')
  }
  if (!response.ok) {
    let detail = `Request failed with status ${response.status}`
    try {
      const body = await response.json()
      if (typeof body?.detail === 'string') {
        detail = body.detail
      }
    } catch {
      // Keep the generic message when the response has no JSON body.
    }
    throw new ApiError(response.status, detail)
  }

  return response.status === 204 ? (undefined as T) : response.json()
}

export function login(username: string, password: string, mfaCode?: string) {
  const body = new URLSearchParams({ username, password })
  const headers: Record<string, string> = {}
  if (mfaCode?.trim()) {
    headers['X-MFA-Code'] = mfaCode.trim()
  }
  return request<{ access_token: string; refresh_token: string }>('/api/v1/auth/login', {
    method: 'POST',
    body,
    headers,
  })
}

export function logout() {
  localStorage.removeItem('access_token')
  localStorage.removeItem('refresh_token')
}

export const api = {
  getCurrentUser: () => request<User>('/api/v1/auth/me'),
  getAssets: () => request<CyberAsset[]>('/api/v1/assets/'),
  getTenants: () => request<Tenant[]>('/api/v1/tenants/'),
  getUsers: () => request<User[]>('/api/v1/users/'),
  getScanTargets: () => request<ScanTarget[]>('/api/v1/scans/targets'),
  getScanJobs: () => request<ScanJob[]>('/api/v1/scans/jobs'),
  createScanTarget: (target: Omit<ScanTarget, 'id'>) =>
    request<ScanTarget>('/api/v1/scans/targets', {
      method: 'POST',
      body: JSON.stringify(target),
    }),
  createScanJob: (targetId: number, scanner: ScannerName = 'nmap') =>
    request<ScanJob>('/api/v1/scans/jobs', {
      method: 'POST',
      body: JSON.stringify({ target_id: targetId, scanner }),
    }),
  getFindings: (params?: { is_kev?: boolean; min_cvss?: number }) => {
    const q = new URLSearchParams()
    if (params?.is_kev !== undefined) q.set('is_kev', String(params.is_kev))
    if (params?.min_cvss !== undefined) q.set('min_cvss', String(params.min_cvss))
    const qs = q.toString() ? `?${q.toString()}` : ''
    return request<SecurityFinding[]>(`/api/v1/findings/${qs}`)
  },
  reviewFinding: (
    findingId: number,
    update: Partial<Pick<SecurityFinding, 'status' | 'severity' | 'confidence' | 'review_notes'>>,
  ) =>
    request<SecurityFinding>(`/api/v1/findings/${findingId}`, {
      method: 'PATCH',
      body: JSON.stringify(update),
    }),
  createAsset: (asset: Omit<CyberAsset, 'id'>) =>
    request<CyberAsset>('/api/v1/assets/', {
      method: 'POST',
      body: JSON.stringify(asset),
    }),
  getPentestEngagements: () =>
    request<PentestEngagement[]>('/api/v1/pentests/engagements'),
  getPentestEngagement: (engagementId: number) =>
    request<PentestEngagement>(`/api/v1/pentests/engagements/${engagementId}`),
  createPentestEngagement: (
    engagement: Pick<
      PentestEngagement,
      | 'tenant_id'
      | 'name'
      | 'authorization_reference'
      | 'scope'
      | 'status'
    > &
      Partial<
        Pick<
          PentestEngagement,
          | 'client_contact'
          | 'authorized_by'
          | 'rules_of_engagement'
          | 'start_date'
          | 'end_date'
        >
      >,
  ) =>
    request<PentestEngagement>('/api/v1/pentests/engagements', {
      method: 'POST',
      body: JSON.stringify(engagement),
    }),
  updatePentestEngagement: (
    engagementId: number,
    update: Partial<
      Pick<
        PentestEngagement,
        | 'name'
        | 'client_contact'
        | 'authorized_by'
        | 'authorization_reference'
        | 'scope'
        | 'rules_of_engagement'
        | 'status'
        | 'start_date'
        | 'end_date'
      >
    >,
  ) =>
    request<PentestEngagement>(`/api/v1/pentests/engagements/${engagementId}`, {
      method: 'PUT',
      body: JSON.stringify(update),
    }),
  createPentestTest: (
    engagementId: number,
    test: Pick<PentestTest, 'title' | 'technique' | 'target'> &
      Partial<Pick<PentestTest, 'status' | 'severity' | 'evidence' | 'remediation'>>,
  ) =>
    request<PentestTest>(`/api/v1/pentests/engagements/${engagementId}/tests`, {
      method: 'POST',
      body: JSON.stringify(test),
    }),
  launchNipe: (engagementId: number, payload: NipeLaunchPayload) =>
    request<NipeJobStatus>(`/api/v1/pentests/engagements/${engagementId}/nipe/launch`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getNipeStatus: (engagementId: number) =>
    request<NipeJobStatus>(`/api/v1/pentests/engagements/${engagementId}/nipe/status`),
  abortNipe: (engagementId: number, reason = 'Aborted by analyst') =>
    request<NipeJobStatus>(`/api/v1/pentests/engagements/${engagementId}/nipe/abort`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  syncNipeFindings: (engagementId: number) =>
    request<{ imported: number; updated: number; total: number }>(
      `/api/v1/pentests/engagements/${engagementId}/nipe/sync-findings`,
      { method: 'POST' },
    ),
  updatePentestTest: (
    testId: number,
    update: Partial<
      Pick<
        PentestTest,
        'title' | 'technique' | 'target' | 'status' | 'severity' | 'evidence' | 'remediation'
      >
    >,
  ) =>
    request<PentestTest>(`/api/v1/pentests/tests/${testId}`, {
      method: 'PATCH',
      body: JSON.stringify(update),
    }),
}
