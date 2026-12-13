<template>
  <div class="scans-view">
    <div class="page-header">
      <div>
        <h1>Authorized Scans</h1>
        <p>Register approved targets and queue controlled discovery jobs.</p>
      </div>
      <button class="btn btn-primary" @click="showForm = !showForm">
        {{ showForm ? 'Cancel' : 'Register Target' }}
      </button>
    </div>

    <p v-if="errorMessage" class="error-message">{{ errorMessage }}</p>
    <p v-if="successMessage" class="success-message">{{ successMessage }}</p>

    <form v-if="showForm" class="target-form" @submit.prevent="registerTarget">
      <div class="form-group">
        <label for="name">Target name</label>
        <input id="name" v-model="newTarget.name" required />
      </div>
      <div class="form-group">
        <label for="target">Host, IP, or CIDR</label>
        <input id="target" v-model="newTarget.target" placeholder="192.0.2.10" required />
      </div>
      <div class="form-group">
        <label for="authorization">Authorization reference</label>
        <input id="authorization" v-model="newTarget.authorization_reference" placeholder="ROE-2026-001" required />
      </div>
      <button class="btn btn-primary" type="submit" :disabled="isSubmitting">
        {{ isSubmitting ? 'Saving...' : 'Save Target' }}
      </button>
    </form>

    <section class="panel">
      <h2>Registered Targets</h2>
      <table class="data-table">
        <thead>
          <tr>
            <th>Name</th>
            <th>Target</th>
            <th>Authorization</th>
            <th>Status</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="target in targets" :key="target.id">
            <td>{{ target.name }}</td>
            <td>{{ target.target }}</td>
            <td>{{ target.authorization_reference }}</td>
            <td>{{ target.is_active ? 'Active' : 'Inactive' }}</td>
            <td>
              <div class="action-cell">
                <select v-model="scannerByTarget[target.id]" class="scanner-select" aria-label="Scanner">
                  <option value="nmap">Nmap discovery</option>
                  <option value="openvas">OpenVAS vulnerabilities</option>
                </select>
                <button class="btn btn-secondary" :disabled="!target.is_active" @click="queueScan(target.id)">
                  Queue Scan
                </button>
              </div>
            </td>
          </tr>
          <tr v-if="targets.length === 0">
            <td colspan="5" class="empty-state">No authorized targets registered.</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Scan Jobs</h2>
      <table class="data-table">
        <thead>
          <tr>
            <th>Job</th>
            <th>Target</th>
            <th>Scanner</th>
            <th>Status / Progress</th>
            <th>Authorization</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="job in jobs" :key="job.id">
            <td>#{{ job.id }}</td>
            <td>{{ job.target_id }}</td>
            <td>
              <span class="scanner-badge" :class="job.scanner">{{ job.scanner }}</span>
            </td>
            <td>
              <div class="progress-status">{{ job.status }}</div>
              <div class="progress-track" role="progressbar" :aria-valuenow="job.progress" aria-valuemin="0" aria-valuemax="100">
                <div class="progress-fill" :class="job.status" :style="{ width: `${job.progress}%` }"></div>
              </div>
              <small class="progress-phase">{{ job.phase || 'Waiting for worker' }} · {{ job.progress }}%</small>
              <small v-if="job.error_message" class="progress-error">{{ job.error_message }}</small>
            </td>
            <td>{{ job.authorization_reference }}</td>
          </tr>
          <tr v-if="jobs.length === 0">
            <td colspan="5" class="empty-state">No scan jobs queued.</td>
          </tr>
        </tbody>
      </table>
    </section>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onBeforeUnmount, reactive, ref } from 'vue'
import { api, type ScanJob, type ScanTarget, type ScannerName } from '@/services/api'

const targets = ref<ScanTarget[]>([])
const jobs = ref<ScanJob[]>([])
const showForm = ref(false)
const isSubmitting = ref(false)
const scannerByTarget = reactive<Record<number, ScannerName>>({})
let pollTimer: number | undefined
const errorMessage = ref('')
const successMessage = ref('')
const newTarget = reactive({
  name: '',
  target: '',
  target_type: 'host',
  authorization_reference: '',
  description: '',
  is_active: true,
  tenant_id: 0,
})

async function loadData() {
  try {
    ;[targets.value, jobs.value] = await Promise.all([api.getScanTargets(), api.getScanJobs()])
    for (const target of targets.value) {
      if (!scannerByTarget[target.id]) scannerByTarget[target.id] = 'nmap'
    }
  } catch (error) {
    errorMessage.value = 'Unable to load scan data.'
    console.error(error)
  }
}

async function registerTarget() {
  isSubmitting.value = true
  errorMessage.value = ''
  try {
    const target = await api.createScanTarget(newTarget)
    targets.value.push(target)
    showForm.value = false
    successMessage.value = 'Authorized target registered.'
    Object.assign(newTarget, {
      name: '',
      target: '',
      authorization_reference: '',
      description: '',
    })
  } catch (error) {
    errorMessage.value = 'Unable to register target.'
    console.error(error)
  } finally {
    isSubmitting.value = false
  }
}

async function queueScan(targetId: number) {
  errorMessage.value = ''
  const scanner = scannerByTarget[targetId] ?? 'nmap'
  try {
    const job = await api.createScanJob(targetId, scanner)
    jobs.value.unshift(job)
    successMessage.value = `${scanner === 'openvas' ? 'OpenVAS vulnerability' : 'Nmap discovery'} scan #${job.id} queued.`
  } catch (error) {
    errorMessage.value = 'Unable to queue scan job.'
    console.error(error)
  }
}

onMounted(async () => {
  const currentUser = await api.getCurrentUser()
  newTarget.tenant_id = currentUser.tenant_id
  await loadData()
  pollTimer = window.setInterval(async () => {
    const activeJob = jobs.value.some((job) => job.status === 'pending' || job.status === 'running')
    if (activeJob) await loadData()
  }, 2000)
})

onBeforeUnmount(() => {
  if (pollTimer) window.clearInterval(pollTimer)
})
</script>

<style scoped>
.progress-status {
  text-transform: capitalize;
  font-weight: 600;
  margin-bottom: 0.35rem;
}

.progress-track {
  width: 140px;
  height: 6px;
  overflow: hidden;
  border-radius: 999px;
  background: #e2e8f0;
}

.progress-fill {
  height: 100%;
  min-width: 6%;
  background: #2563eb;
  transition: width 0.35s ease;
}

.progress-fill.completed {
  background: #16a34a;
}

.progress-fill.failed {
  background: #dc2626;
}

.progress-phase {
  display: block;
  margin-top: 0.35rem;
  color: #64748b;
  white-space: nowrap;
}

.progress-error {
  display: block;
  margin-top: 0.25rem;
  max-width: 320px;
  color: #b91c1c;
}

.action-cell {
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}

.scanner-select {
  padding: 0.35rem 0.5rem;
  border: 1px solid #cbd5e1;
  border-radius: 0.375rem;
  background: white;
  font-size: 0.85rem;
}

.scanner-badge {
  display: inline-block;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
  text-transform: uppercase;
  background: #e2e8f0;
  color: #334155;
}

.scanner-badge.openvas {
  background: #ede9fe;
  color: #6d28d9;
}

.scans-view {
  max-width: 1200px;
  margin: 0 auto;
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

.target-form,
.panel {
  background: white;
  padding: 1.5rem;
  border-radius: 0.5rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
  margin-top: 1.5rem;
}

.target-form {
  display: grid;
  grid-template-columns: repeat(3, 1fr) auto;
  gap: 1rem;
  align-items: end;
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}

.form-group label {
  font-weight: 500;
  color: #374151;
}

.form-group input {
  padding: 0.6rem;
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
}

.btn {
  padding: 0.6rem 1rem;
  border: none;
  border-radius: 0.375rem;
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
  cursor: not-allowed;
  opacity: 0.6;
}

.data-table {
  width: 100%;
  border-collapse: collapse;
}

.data-table th,
.data-table td {
  padding: 0.9rem;
  text-align: left;
  border-bottom: 1px solid #e5e7eb;
}

.data-table th {
  color: #475569;
  font-size: 0.75rem;
  text-transform: uppercase;
}

.empty-state {
  color: #64748b;
  text-align: center;
}

.error-message {
  color: #b91c1c;
}

.success-message {
  color: #166534;
}

@media (max-width: 800px) {
  .page-header,
  .target-form {
    display: block;
  }

  .target-form .form-group,
  .target-form .btn {
    margin-top: 1rem;
  }

  .data-table {
    display: block;
    overflow-x: auto;
  }
}
</style>
