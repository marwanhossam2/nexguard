<template>
  <div class="assets-view">
    <h1>Cyber Assets</h1>
    <button class="btn btn-primary" @click="showAddForm = !showAddForm">
      {{ showAddForm ? 'Cancel' : 'Add Asset' }}
    </button>

    <div v-if="showAddForm" class="add-form">
      <h3>Add New Asset</h3>
      <form @submit.prevent="addAsset">
        <div class="form-group">
          <label>Name</label>
          <input v-model="newAsset.name" type="text" required />
        </div>
        <div class="form-group">
          <label>Asset Type</label>
          <select v-model="newAsset.asset_type" required>
            <option value="server">Server</option>
            <option value="endpoint">Endpoint</option>
            <option value="network_device">Network Device</option>
            <option value="web_app">Web Application</option>
            <option value="api">API</option>
          </select>
        </div>
        <div class="form-group">
          <label>Criticality</label>
          <select v-model="newAsset.criticality">
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary">Create</button>
      </form>
    </div>

    <table class="assets-table">
      <thead>
        <tr>
          <th>Name</th>
          <th>Type</th>
          <th>Criticality</th>
          <th>Owner</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="asset in assets" :key="asset.id">
          <td>{{ asset.name }}</td>
          <td>{{ asset.asset_type }}</td>
          <td>{{ asset.criticality }}</td>
          <td>{{ asset.owner }}</td>
          <td><span class="status-badge">{{ asset.is_active ? 'Active' : 'Inactive' }}</span></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { api, type CyberAsset } from '@/services/api'

const showAddForm = ref(false)
const assets = ref<CyberAsset[]>([])
const newAsset = ref({
  name: '',
  asset_type: 'server',
  classification: '',
  criticality: 'medium',
  owner: '',
  exposure_info: '',
  description: '',
  is_active: true,
  tenant_id: 0,
})

const fetchAssets = async () => {
  try {
    assets.value = await api.getAssets()
  } catch (error) {
    console.error('Failed to fetch assets:', error)
  }
}

const addAsset = async () => {
  try {
    const created = await api.createAsset(newAsset.value)
    assets.value.push(created)
    showAddForm.value = false
    const tenantId = newAsset.value.tenant_id
    newAsset.value = {
      name: '',
      asset_type: 'server',
      classification: '',
      criticality: 'medium',
      owner: '',
      exposure_info: '',
      description: '',
      is_active: true,
      tenant_id: tenantId,
    }
  } catch (error) {
    console.error('Failed to create asset:', error)
  }
}

onMounted(async () => {
  const currentUser = await api.getCurrentUser()
  newAsset.value.tenant_id = currentUser.tenant_id
  await fetchAssets()
})
</script>

<style scoped>
.assets-view {
  max-width: 1200px;
  margin: 0 auto;
}

.btn {
  padding: 0.5rem 1rem;
  border: none;
  border-radius: 0.375rem;
  font-weight: 500;
  cursor: pointer;
  transition: background 0.2s;
}

.btn-primary {
  background: #3b82f6;
  color: white;
}

.btn-primary:hover {
  background: #2563eb;
}

.add-form {
  background: white;
  padding: 1.5rem;
  border-radius: 0.5rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
  margin: 1.5rem 0;
}

.add-form h3 {
  margin-top: 0;
}

.form-group {
  margin-bottom: 1rem;
}

.form-group label {
  display: block;
  margin-bottom: 0.5rem;
  font-weight: 500;
  color: #374151;
}

.form-group input,
.form-group select {
  width: 100%;
  padding: 0.5rem;
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  font-size: 1rem;
}

.assets-table {
  width: 100%;
  border-collapse: collapse;
  background: white;
  border-radius: 0.5rem;
  overflow: hidden;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
  margin-top: 1rem;
}

.assets-table th,
.assets-table td {
  padding: 1rem;
  text-align: left;
  border-bottom: 1px solid #e5e7eb;
}

.assets-table th {
  background: #f9fafb;
  font-weight: 600;
  color: #374151;
  text-transform: uppercase;
  font-size: 0.75rem;
  letter-spacing: 0.05em;
}

.assets-table tr:last-child td {
  border-bottom: none;
}

.status-badge {
  padding: 0.25rem 0.5rem;
  border-radius: 9999px;
  font-size: 0.75rem;
  font-weight: 500;
}

.status-badge {
  background: #dcfce7;
  color: #166534;
}
</style>