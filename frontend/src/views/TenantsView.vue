<template>
  <div class="tenants-view">
    <h1>Tenants</h1>
    <p v-if="errorMessage" class="error-message">{{ errorMessage }}</p>
    <table class="tenants-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Slug</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="tenant in tenants" :key="tenant.id">
          <td>{{ tenant.name }}</td>
          <td>{{ tenant.slug }}</td>
          <td><span class="status-badge">{{ tenant.is_active ? 'Active' : 'Inactive' }}</span></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { api, type Tenant } from '@/services/api'

const tenants = ref<Tenant[]>([])
const errorMessage = ref('')

onMounted(async () => {
  try {
    tenants.value = await api.getTenants()
  } catch (error) {
    errorMessage.value = 'Unable to load tenants.'
    console.error(error)
  }
})
</script>

<style scoped>
.tenants-view {
  max-width: 1200px;
  margin: 0 auto;
}

.tenants-table {
  width: 100%;
  border-collapse: collapse;
  background: white;
  border-radius: 0.5rem;
  overflow: hidden;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
  margin-top: 1rem;
}

.tenants-table th,
.tenants-table td {
  padding: 1rem;
  text-align: left;
  border-bottom: 1px solid #e5e7eb;
}

.tenants-table th {
  background: #f9fafb;
  font-weight: 600;
  color: #374151;
  text-transform: uppercase;
  font-size: 0.75rem;
  letter-spacing: 0.05em;
}

.status-badge {
  padding: 0.25rem 0.5rem;
  border-radius: 9999px;
  font-size: 0.75rem;
  font-weight: 500;
  background: #dcfce7;
  color: #166534;
}

.error-message {
  color: #b91c1c;
}
</style>