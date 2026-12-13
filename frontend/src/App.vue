<template>
  <div class="app">
    <nav class="navbar">
      <div class="navbar-brand">
        <router-link to="/dashboard">NexGuard</router-link>
        <span class="subtitle">Cyber Security Suite</span>
      </div>
      <div v-if="currentUser" class="navbar-menu">
        <router-link to="/dashboard" class="nav-link">Dashboard</router-link>
        <router-link to="/assets" class="nav-link">Assets</router-link>
        <router-link to="/scans" class="nav-link">Scans</router-link>
        <router-link to="/findings" class="nav-link">Findings</router-link>
        <router-link to="/pentests" class="nav-link">Pentests</router-link>
        <router-link to="/users" class="nav-link">Users</router-link>
        <router-link v-if="currentUser.is_superuser" to="/tenants" class="nav-link">
          Tenants
        </router-link>
      </div>
      <div class="navbar-actions">
        <template v-if="currentUser">
          <span class="user-label">{{ currentUser.username }}</span>
          <button class="btn btn-secondary" @click="handleLogout">Logout</button>
        </template>
        <router-link v-else to="/login" class="btn btn-primary">Login</router-link>
      </div>
    </nav>

    <main class="main-content">
      <router-view />
    </main>

    <footer class="footer">
      <p>&copy; 2026 NexGuard - Beyond Cybersecurity. Towards Complete Information Security.</p>
    </footer>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, logout, type User } from '@/services/api'

const router = useRouter()
const route = useRoute()
const currentUser = ref<User | null>(null)

async function loadCurrentUser() {
  if (!localStorage.getItem('access_token')) {
    currentUser.value = null
    return
  }
  try {
    currentUser.value = await api.getCurrentUser()
  } catch {
    currentUser.value = null
  }
}

async function handleLogout() {
  logout()
  currentUser.value = null
  await router.push('/login')
}

onMounted(loadCurrentUser)
watch(() => route.fullPath, loadCurrentUser)
</script>

<style scoped>
.app {
  display: flex;
  flex-direction: column;
  min-height: 100vh;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}

.navbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 1.5rem;
  padding: 1rem 2rem;
  background: #1e293b;
  color: white;
}

.navbar-brand {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 1.5rem;
  font-weight: bold;
}

.navbar-brand a {
  color: white;
  text-decoration: none;
}

.subtitle {
  font-size: 0.875rem;
  opacity: 0.7;
}

.navbar-menu {
  display: flex;
  flex-wrap: wrap;
  gap: 1.5rem;
}

.nav-link {
  color: #cbd5e1;
  text-decoration: none;
  font-weight: 500;
  transition: color 0.2s;
}

.nav-link:hover,
.nav-link.router-link-active {
  color: white;
}

.navbar-actions {
  display: flex;
  align-items: center;
  gap: 1rem;
}

.user-label {
  color: #cbd5e1;
  font-size: 0.9rem;
}

.btn {
  display: inline-block;
  padding: 0.5rem 1rem;
  border: none;
  border-radius: 0.375rem;
  font-weight: 500;
  text-decoration: none;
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

.btn-secondary {
  background: #334155;
  color: white;
}

.btn-secondary:hover {
  background: #475569;
}

.main-content {
  flex: 1;
  padding: 2rem;
  background: #f8fafc;
}

.footer {
  padding: 1rem 2rem;
  background: #1e293b;
  color: #94a3b8;
  font-size: 0.875rem;
  text-align: center;
}
</style>
