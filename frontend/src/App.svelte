<script lang="ts">
  import { router } from './lib/router.svelte';
  import LoginPage from './pages/LoginPage.svelte';
  import SignupPage from './pages/SignupPage.svelte';
  import AuthorizePage from './pages/AuthorizePage.svelte';
  import DashboardPage from './pages/DashboardPage.svelte';
  import DeveloperPage from './pages/DeveloperPage.svelte';
  import DeveloperDocsPage from './pages/DeveloperDocsPage.svelte';
  import AdminPage from './pages/AdminPage.svelte';
  import LegalPage from './pages/LegalPage.svelte';

  let path = $derived(router.pathname.replace(/\/+$/, '') || '/');
</script>

{#if path === '/'}
  <LoginPage />
{:else if path === '/signup'}
  <SignupPage />
{:else if path === '/authorize' || path === '/oauth/authorize'}
  <AuthorizePage />
{:else if path === '/dashboard'}
  <DashboardPage />
{:else if path === '/developer'}
  <DeveloperPage />
{:else if path === '/developer/docs'}
  <DeveloperDocsPage />
{:else if path === '/admin'}
  <AdminPage />
{:else if path === '/legal'}
  <LegalPage section="legal" />
{:else if path === '/privacy'}
  <LegalPage section="privacy" />
{:else if path === '/terms'}
  <LegalPage section="terms" />
{:else}
  <LoginPage />
{/if}
