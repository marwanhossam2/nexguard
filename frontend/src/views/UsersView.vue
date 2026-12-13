<template>
  <div class="users-view">
    <h1>Users</h1>
    <p v-if="errorMessage" class="error-message">{{ errorMessage }}</p>
    <table class="users-table">
      <thead>
        <tr>
          <th>Username</th>
          <th>Email</th>
          <th>Role</th>
          <th>Tenant</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="user in users" :key="user.id">
          <td>{{ user.username }}</td>
          <td>{{ user.email }}</td>
          <td>{{ user.role_id }}</td>
          <td>{{ user.tenant_id }}</td>
          <td><span class="status-badge">{{ user.is_active ? 'Active' : 'Inactive' }}</span></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { api, type User } from '@/services/api'

const users = ref<User[]>([])
const errorMessage = ref('')

onMounted(async () => {
  try {
    users.value = await api.getUsers()
  } catch (error) {
    errorMessage.value = 'Unable to load users.'
    console.error(error)
  }
})
</script>

<style scoped>
.users-view {
  max-width: 1200px;
  margin: 0 auto;
}

.users-table {
  width: 100%;
  border-collapse: collapse;
  background: white;
  border-radius: 0.5rem;
  overflow: hidden;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
  margin-top: 1rem;
}

.users-table th,
.users-table td {
  padding: 1rem;
  text-align: left;
  border-bottom: 1px solid #e5e7eb;
}

.users-table th {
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