<template>
  <div class="dashboard">
    <h1>Dashboard</h1>
    <p>Welcome to NexGuard Cyber Security Suite</p>
    <p v-if="errorMessage" class="error-message">{{ errorMessage }}</p>

    <div class="stats-grid">
      <div class="stat-card">
        <h3>Total Assets</h3>
        <p class="stat-value">{{ stats.totalAssets }}</p>
      </div>
      <div class="stat-card">
        <h3>Active Tenants</h3>
        <p class="stat-value">{{ stats.activeTenants }}</p>
      </div>
      <div class="stat-card">
        <h3>Users</h3>
        <p class="stat-value">{{ stats.totalUsers }}</p>
      </div>
      <div class="stat-card">
        <h3>Critical Findings</h3>
        <p class="stat-value" :class="{ danger: stats.criticalFindings > 0 }">
          {{ stats.criticalFindings }}
        </p>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api } from '@/services/api'

const stats = reactive({
  totalAssets: 0,
  activeTenants: 0,
  totalUsers: 0,
  criticalFindings: 0,
})
const errorMessage = ref('')

onMounted(async () => {
  const [assetsResult, tenantsResult, usersResult, findingsResult] =
    await Promise.allSettled([
      api.getAssets(),
      api.getTenants(),
      api.getUsers(),
      api.getFindings(),
    ])

  if (assetsResult.status === 'fulfilled') {
    stats.totalAssets = assetsResult.value.length
  }
  if (tenantsResult.status === 'fulfilled') {
    stats.activeTenants = tenantsResult.value.filter((tenant) => tenant.is_active).length
  }
  if (usersResult.status === 'fulfilled') {
    stats.totalUsers = usersResult.value.length
  }
  if (findingsResult.status === 'fulfilled') {
    stats.criticalFindings = findingsResult.value.filter(
      (finding) =>
        (finding.risk_level === 'critical' || finding.severity === 'critical') &&
        finding.status !== 'false_positive' &&
        finding.status !== 'remediated',
    ).length
  }

  const failed = [assetsResult, tenantsResult, usersResult, findingsResult].filter(
    (result) => result.status === 'rejected',
  )
  if (failed.length > 0) {
    errorMessage.value = 'Some dashboard data could not be loaded.'
  }
})
</script>

<style scoped>
.dashboard {
  max-width: 1200px;
  margin: 0 auto;
}

.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 1.5rem;
  margin-top: 2rem;
}

.stat-card {
  background: white;
  padding: 1.5rem;
  border-radius: 0.5rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
}

.stat-card h3 {
  margin: 0 0 0.5rem 0;
  font-size: 0.875rem;
  color: #64748b;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.stat-value {
  font-size: 2rem;
  font-weight: bold;
  color: #1e293b;
  margin: 0;
}

.stat-value.danger {
  color: #b91c1c;
}

.error-message {
  color: #b91c1c;
}
</style>
