<template>
  <div class="findings-view">
    <div class="page-header">
      <div>
        <h1>Security Findings</h1>
        <p>Review automated observations without losing their original evidence.</p>
      </div>
      <button class="btn btn-secondary" @click="loadFindings">Refresh</button>
    </div>

    <p v-if="errorMessage" class="error-message">{{ errorMessage }}</p>
    <p v-if="successMessage" class="success-message">{{ successMessage }}</p>

    <section class="panel">
      <div v-if="findings.length === 0" class="empty-state">No findings available.</div>
      <article v-for="finding in findings" :key="finding.id" class="finding-row">
        <div class="finding-content">
          <div class="finding-heading">
            <h2>{{ finding.title }}</h2>
            <span class="finding-type">{{ finding.finding_type }}</span>
            <span
              v-if="finding.risk_level"
              class="risk-badge"
              :class="finding.risk_level"
            >
              {{ finding.finding_type === 'vulnerability' ? 'CVSS risk' : 'exposure risk' }}:
              {{ finding.risk_level }} {{ finding.risk_score }}/100
            </span>
          </div>
          <p>{{ finding.description }}</p>
          <code>{{ finding.evidence }}</code>
          <div v-if="finding.cvss_score != null || finding.max_cvss_score != null || finding.cve || finding.is_kev || finding.verification_tier" class="vuln-meta">
            <span v-if="finding.is_kev" class="kev-pill">CISA KEV</span>
            <span v-if="finding.verification_tier" class="tier-chip" :class="finding.verification_tier">
              {{ finding.verification_tier }}
            </span>
            <span v-if="(finding.max_cvss_score ?? finding.cvss_score) != null" class="cvss-chip">
              CVSS {{ (finding.max_cvss_score ?? finding.cvss_score)!.toFixed(1) }}
            </span>
            <span v-if="finding.max_epss_score != null" class="epss-chip">
              EPSS {{ (finding.max_epss_score * 100).toFixed(1) }}%
            </span>
            <template v-if="finding.cve_ids && finding.cve_ids.length">
              <a
                v-for="cid in finding.cve_ids.slice(0, 5)"
                :key="cid"
                class="cve-chip"
                :href="`https://nvd.nist.gov/vuln/detail/${cid}`"
                target="_blank"
                rel="noopener noreferrer"
              >
                {{ cid }}
              </a>
            </template>
            <span v-else-if="finding.cve" class="cve-chip">{{ finding.cve }}</span>
          </div>
          <small>
            Source: {{ finding.source }}
            <template v-if="finding.scan_job_id"> | Job #{{ finding.scan_job_id }}</template>
            <template v-if="finding.nipe_job_id"> | NIPE #{{ finding.nipe_job_id }}</template>
          </small>
        </div>

        <div class="finding-controls">
          <label>
            Status
            <select v-model="finding.status">
              <option v-for="status in statuses" :key="status" :value="status">{{ status }}</option>
            </select>
          </label>
          <label>
            Severity
            <select v-model="finding.severity">
              <option v-for="severity in severities" :key="severity" :value="severity">{{ severity }}</option>
            </select>
          </label>
          <label>
            Confidence
            <select v-model="finding.confidence">
              <option v-for="confidence in confidences" :key="confidence" :value="confidence">{{ confidence }}</option>
            </select>
          </label>
          <label>
            Review notes
            <textarea v-model="finding.review_notes" rows="2" maxlength="4000" />
          </label>
          <button class="btn btn-primary" :disabled="savingId === finding.id" @click="saveReview(finding)">
            {{ savingId === finding.id ? 'Saving...' : 'Save Review' }}
          </button>
        </div>
      </article>
    </section>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, type SecurityFinding } from '@/services/api'

const findings = ref<SecurityFinding[]>([])
const errorMessage = ref('')
const successMessage = ref('')
const savingId = ref<number | null>(null)
const statuses = ['unverified', 'pending_review', 'verified', 'false_positive', 'accepted', 'remediated']
const severities = ['informational', 'low', 'medium', 'high', 'critical']
const confidences = ['low', 'medium', 'high']

async function loadFindings() {
  errorMessage.value = ''
  try {
    findings.value = await api.getFindings()
  } catch (error) {
    errorMessage.value = 'Unable to load findings.'
    console.error(error)
  }
}

async function saveReview(finding: SecurityFinding) {
  savingId.value = finding.id
  errorMessage.value = ''
  try {
    const updated = await api.reviewFinding(finding.id, {
      status: finding.status,
      severity: finding.severity,
      confidence: finding.confidence,
      review_notes: finding.review_notes ?? '',
    })
    const index = findings.value.findIndex((item) => item.id === finding.id)
    if (index >= 0) findings.value[index] = updated
    successMessage.value = `Finding #${finding.id} reviewed.`
  } catch (error) {
    errorMessage.value = 'Unable to save finding review.'
    console.error(error)
  } finally {
    savingId.value = null
  }
}

onMounted(loadFindings)
</script>

<style scoped>
.findings-view {
  max-width: 1280px;
  margin: 0 auto;
}

.kev-pill {
  background: #b91c1c;
  color: #fff;
  padding: 0.15rem 0.5rem;
  border-radius: 4px;
  font-size: 0.75rem;
  font-weight: 700;
}

.tier-chip {
  background: #1e3a8a;
  color: #dbeafe;
  padding: 0.15rem 0.5rem;
  border-radius: 4px;
  font-size: 0.75rem;
}

.tier-chip.poc_verified {
  background: #166534;
  color: #dcfce7;
}

.epss-chip {
  background: #374151;
  color: #e5e7eb;
  padding: 0.15rem 0.5rem;
  border-radius: 4px;
  font-size: 0.75rem;
}

.page-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
}

.page-header p {
  color: #64748b;
}

.panel {
  background: white;
  border-radius: 0.5rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
  margin-top: 1.5rem;
}

.finding-row {
  display: grid;
  grid-template-columns: minmax(0, 1.4fr) minmax(280px, 0.8fr);
  gap: 2rem;
  padding: 1.5rem;
  border-bottom: 1px solid #e5e7eb;
}

.finding-row:last-child {
  border-bottom: 0;
}

.finding-heading {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

.finding-heading h2 {
  margin: 0;
  font-size: 1.1rem;
  color: #1e293b;
}

.finding-type {
  padding: 0.2rem 0.45rem;
  border-radius: 0.25rem;
  background: #e0f2fe;
  color: #075985;
  font-size: 0.75rem;
}

.risk-badge {
  padding: 0.2rem 0.45rem;
  border-radius: 0.25rem;
  background: #e2e8f0;
  color: #334155;
  font-size: 0.75rem;
  white-space: nowrap;
}

.risk-badge.informational {
  background: #f1f5f9;
  color: #475569;
}

.risk-badge.low {
  background: #dcfce7;
  color: #166534;
}

.risk-badge.medium {
  background: #fef3c7;
  color: #92400e;
}

.risk-badge.high {
  background: #ffedd5;
  color: #9a3412;
}

.risk-badge.critical {
  background: #fee2e2;
  color: #991b1b;
}

.finding-content p {
  color: #475569;
  line-height: 1.5;
}

.finding-content code {
  display: block;
  padding: 0.75rem;
  overflow-x: auto;
  background: #f8fafc;
  color: #334155;
  font-size: 0.8rem;
}

.finding-content small {
  display: block;
  margin-top: 0.75rem;
  color: #64748b;
}

.finding-controls {
  display: grid;
  gap: 0.75rem;
  align-content: start;
}

.finding-controls label {
  display: grid;
  gap: 0.35rem;
  color: #475569;
  font-size: 0.85rem;
  font-weight: 600;
}

select,
textarea {
  width: 100%;
  padding: 0.55rem;
  border: 1px solid #cbd5e1;
  border-radius: 0.35rem;
  font: inherit;
  font-weight: 400;
}

.btn {
  padding: 0.6rem 1rem;
  border: 0;
  border-radius: 0.35rem;
  font-weight: 600;
  cursor: pointer;
}

.btn-primary {
  background: #2563eb;
  color: white;
}

.btn-secondary {
  background: #e2e8f0;
  color: #1e293b;
}

.btn:disabled {
  cursor: wait;
  opacity: 0.6;
}

.error-message {
  color: #b91c1c;
}

.success-message {
  color: #166534;
}

.empty-state {
  padding: 2rem;
  color: #64748b;
  text-align: center;
}

@media (max-width: 850px) {
  .page-header,
  .finding-row {
    display: block;
  }

  .finding-controls {
    margin-top: 1.5rem;
  }
}
</style>
