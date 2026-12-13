import { createRouter, createWebHistory } from 'vue-router'
import DashboardView from '@/views/DashboardView.vue'
import AssetsView from '@/views/AssetsView.vue'
import ScansView from '@/views/ScansView.vue'
import FindingsView from '@/views/FindingsView.vue'
import PentestsView from '@/views/PentestsView.vue'
import UsersView from '@/views/UsersView.vue'
import TenantsView from '@/views/TenantsView.vue'
import LoginView from '@/views/LoginView.vue'

const routes = [
  { path: '/', redirect: '/dashboard' },
  { path: '/dashboard', component: DashboardView, meta: { requiresAuth: true } },
  { path: '/assets', component: AssetsView, meta: { requiresAuth: true } },
  { path: '/scans', component: ScansView, meta: { requiresAuth: true } },
  { path: '/findings', component: FindingsView, meta: { requiresAuth: true } },
  { path: '/pentests', component: PentestsView, meta: { requiresAuth: true } },
  { path: '/users', component: UsersView, meta: { requiresAuth: true } },
  { path: '/tenants', component: TenantsView, meta: { requiresAuth: true } },
  { path: '/login', component: LoginView },
]

const router = createRouter({
  history: createWebHistory(),
  routes,
})

router.beforeEach((to) => {
  const isAuthenticated = Boolean(localStorage.getItem('access_token'))

  if (to.meta.requiresAuth && !isAuthenticated) {
    return { path: '/login', query: { redirect: to.fullPath } }
  }
  if (to.path === '/login' && isAuthenticated) {
    return '/dashboard'
  }
})

export default router