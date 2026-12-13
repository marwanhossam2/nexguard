<template>
  <div class="login-container">
    <div class="login-card">
      <h1>NexGuard</h1>
      <p>Cyber Security Suite</p>
      <p v-if="errorMessage" class="error-message">{{ errorMessage }}</p>
      
      <form @submit.prevent="login" class="login-form">
        <div class="form-group">
          <label for="username">Username</label>
          <input id="username" v-model="credentials.username" type="text" required />
        </div>
        <div class="form-group">
          <label for="password">Password</label>
          <input id="password" v-model="credentials.password" type="password" required />
        </div>
        <div class="form-group">
          <label for="mfa-code">MFA code (only if enabled)</label>
          <input
            id="mfa-code"
            v-model="credentials.mfaCode"
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            maxlength="6"
            pattern="\d{6}"
            placeholder="123456"
          />
        </div>
        <button type="submit" class="btn btn-primary btn-block" :disabled="isSubmitting">
          {{ isSubmitting ? 'Signing in...' : 'Sign In' }}
        </button>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ApiError, login as authenticate } from '@/services/api'

const router = useRouter()
const route = useRoute()
const errorMessage = ref('')
const isSubmitting = ref(false)

const credentials = ref({
  username: '',
  password: '',
  mfaCode: '',
})

const login = async () => {
  errorMessage.value = ''
  isSubmitting.value = true
  try {
    const data = await authenticate(
      credentials.value.username,
      credentials.value.password,
      credentials.value.mfaCode,
    )
    localStorage.setItem('access_token', data.access_token)
    localStorage.setItem('refresh_token', data.refresh_token)
    await router.push(typeof route.query.redirect === 'string' ? route.query.redirect : '/dashboard')
  } catch (error) {
    console.error('Login failed:', error)
    if (error instanceof ApiError && error.status === 429) {
      errorMessage.value = 'Too many login attempts. Please wait and try again.'
    } else if (error instanceof ApiError && error.message.includes('MFA')) {
      errorMessage.value = 'A valid MFA code is required for this account.'
    } else {
      errorMessage.value = 'Invalid username or password.'
    }
  } finally {
    isSubmitting.value = false
  }
}
</script>

<style scoped>
.login-container {
  display: flex;
  justify-content: center;
  align-items: center;
  min-height: 100vh;
  background: #f8fafc;
}

.login-card {
  background: white;
  padding: 2.5rem;
  border-radius: 0.75rem;
  box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
  width: 100%;
  max-width: 400px;
}

.login-card h1 {
  margin: 0 0 0.5rem 0;
  color: #1e293b;
  font-size: 2rem;
}

.login-card p {
  margin: 0 0 1.5rem 0;
  color: #64748b;
}

.login-form {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}

.form-group {
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
}

.form-group label {
  font-weight: 500;
  color: #374151;
  font-size: 0.875rem;
}

.form-group input {
  padding: 0.75rem;
  border: 1px solid #d1d5db;
  border-radius: 0.5rem;
  font-size: 1rem;
}

.btn {
  padding: 0.75rem;
  border: none;
  border-radius: 0.5rem;
  font-weight: 600;
  font-size: 1rem;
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

.btn-block {
  width: 100%;
}

.error-message {
  color: #b91c1c;
  font-size: 0.875rem;
}

.btn:disabled {
  cursor: wait;
  opacity: 0.7;
}
</style>