<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { apiFetch, getToken, formatDate } from '../lib/api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Spinner from '../components/Spinner.svelte';
  import VerifiedBadge from '../components/VerifiedBadge.svelte';
  import TopActions from '../components/TopActions.svelte';

  let loading = $state(true);
  let apps = $state<any[]>([]);
  let page = $state(1);
  let totalPages = $state(1);
  let total = $state(0);

  // Reason modal (for unverify / ban)
  let reasonOpen = $state(false);
  let reasonAction = $state<'unverify' | 'ban'>('ban');
  let targetApp = $state<any>(null);
  let reasonText = $state('');

  // Notice
  let noticeOpen = $state(false);
  let noticeTitle = $state('');
  let noticeMessage = $state('');

  function notify(title: string, message: string) {
    noticeTitle = title;
    noticeMessage = message;
    noticeOpen = true;
  }

  async function loadPage(p = 1) {
    loading = true;
    try {
      const res = await apiFetch(`/admin/apps?page=${p}&per_page=10`);
      if (res.status === 401 || res.status === 403) {
        router.navigate('/dashboard', { replace: true });
        return;
      }
      if (res.ok) {
        const data = await res.json();
        apps = data.apps || [];
        page = data.page || 1;
        totalPages = data.pages || 1;
        total = data.total || 0;
      }
    } finally {
      loading = false;
    }
  }

  async function verifyApp(app: any) {
    const res = await apiFetch(`/admin/apps/${app.id}/verify`, { method: 'POST' });
    if (res.ok) await loadPage(page);
  }

  async function toggleFeatured(app: any) {
    const action = app.featured ? 'unfeature' : 'feature';
    const res = await apiFetch(`/admin/apps/${app.id}/${action}`, { method: 'POST' });
    if (res.ok) await loadPage(page);
  }

  async function unbanApp(app: any) {
    const res = await apiFetch(`/admin/apps/${app.id}/unban`, { method: 'POST' });
    if (res.ok) await loadPage(page);
  }

  function openReason(action: 'unverify' | 'ban', app: any) {
    reasonAction = action;
    targetApp = app;
    reasonText = '';
    reasonOpen = true;
  }

  async function submitReason() {
    if (!targetApp) return;
    const res = await apiFetch(`/admin/apps/${targetApp.id}/${reasonAction}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: reasonText.trim() || 'No reason provided' })
    });
    reasonOpen = false;
    if (res.ok) await loadPage(page);
  }

  async function sendLegalUpdate(type: 'terms' | 'privacy' | 'both') {
    const res = await apiFetch('/admin/send-legal-updates', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type })
    });
    const data = await res.json().catch(() => ({}));
    notify('Legal Updates', data.message || 'Request completed.');
  }

  onMount(async () => {
    document.title = 'Admin Panel - JoshAtticusID';
    if (!getToken()) {
      router.navigate('/?reason=invalid_token', { replace: true });
      return;
    }
    const adminRes = await apiFetch('/account/is-admin');
    if (!adminRes.ok || !(await adminRes.json()).is_admin) {
      router.navigate('/dashboard', { replace: true });
      return;
    }
    await loadPage(1);
  });
</script>

<div class="page-wrap">
  <header class="top-bar">
    <div class="bar-left">
      <Button variant="tonal" onclick={() => router.navigate('/dashboard')}>
        <span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span>
        Dashboard
      </Button>
      <h1 class="wordmark">Admin Panel</h1>
    </div>
    <div class="bar-right">
      <span class="pill-count">{total} total apps</span>
      <TopActions />
    </div>
  </header>

  <section class="card legal-card">
    <div>
      <h3>Send Legal Update Notifications</h3>
      <p class="muted">Email all users and require re-acknowledgement on next sign-in.</p>
    </div>
    <div class="btn-row">
      <Button variant="tonal" onclick={() => sendLegalUpdate('terms')}>Terms</Button>
      <Button variant="tonal" onclick={() => sendLegalUpdate('privacy')}>Privacy</Button>
      <Button onclick={() => sendLegalUpdate('both')}>Both</Button>
    </div>
  </section>

  {#if loading}
    <div class="center-loading"><Spinner size={36} /></div>
  {:else}
    <div class="apps-list">
      {#each apps as app}
        <div class="card app-row">
          <div class="app-info">
            <div class="app-title">
              <strong>{app.name}</strong>
              {#if app.verified}<VerifiedBadge />{/if}
              {#if app.featured}<span class="featured-chip">FEATURED</span>{/if}
              {#if app.banned}<span class="ban-chip">BANNED</span>{/if}
            </div>
            <div class="muted small">
              Owner: {app.owner_name} ({app.owner_email}) · Created {formatDate(app.created_at)}
            </div>
            <div class="muted small">Client ID: <code>{app.client_id}</code></div>
          </div>

          <div class="btn-row">
            <Button variant={app.featured ? 'outlined' : 'tonal'} onclick={() => toggleFeatured(app)}>
              {app.featured ? 'Unfeature' : 'Feature'}
            </Button>

            {#if app.verified}
              <Button variant="outlined" onclick={() => openReason('unverify', app)}>Unverify</Button>
            {:else}
              <Button variant="tonal" onclick={() => verifyApp(app)}>Verify</Button>
            {/if}

            {#if app.banned}
              <Button variant="tonal" onclick={() => unbanApp(app)}>Unban</Button>
            {:else}
              <Button variant="danger" onclick={() => openReason('ban', app)}>Ban</Button>
            {/if}
          </div>
        </div>
      {/each}
    </div>

    {#if totalPages > 1}
      <div class="pagination">
        <Button variant="tonal" disabled={page <= 1} onclick={() => loadPage(page - 1)}>Previous</Button>
        <span class="muted">Page {page} of {totalPages}</span>
        <Button variant="tonal" disabled={page >= totalPages} onclick={() => loadPage(page + 1)}>Next</Button>
      </div>
    {/if}
  {/if}
</div>

<Dialog
  open={reasonOpen}
  title={reasonAction === 'ban' ? `Ban ${targetApp?.name}` : `Unverify ${targetApp?.name}`}
  onclose={() => (reasonOpen = false)}
>
  <p>Provide a reason to send to the application owner:</p>
  <textarea rows="3" bind:value={reasonText} placeholder="Reason..."></textarea>
  {#snippet actions()}
    <Button variant="tonal" onclick={() => (reasonOpen = false)}>Cancel</Button>
    <Button variant="danger" onclick={submitReason}>Confirm</Button>
  {/snippet}
</Dialog>

<Dialog open={noticeOpen} title={noticeTitle} onclose={() => (noticeOpen = false)}>
  <p>{noticeMessage}</p>
  {#snippet actions()}
    <Button onclick={() => (noticeOpen = false)}>OK</Button>
  {/snippet}
</Dialog>

<style>
  .page-wrap {
    max-width: 1080px;
    margin: 0 auto;
    padding: 32px 24px 64px;
  }

  .top-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    margin-bottom: 24px;
  }

  .bar-left,
  .bar-right {
    display: flex;
    align-items: center;
    gap: 14px;
  }

  .featured-chip {
    padding: 2px 10px;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: var(--md-sys-color-tertiary-container);
    color: var(--md-sys-color-on-tertiary-container);
    font-size: 11px;
    font-weight: 700;
  }

  .bar-left h1 {
    margin: 0;
    font-size: 24px;
  }

  .pill-count {
    padding: 6px 14px;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
    font-size: 13px;
    font-weight: 600;
  }

  .card {
    background-color: var(--md-sys-color-surface-container);
    border-radius: var(--md-sys-shape-corner-large);
    border: 1px solid rgba(196, 198, 208, 0.08);
    padding: 22px 24px;
  }

  .legal-card {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    margin-bottom: 24px;
  }

  .legal-card h3 {
    margin: 0 0 4px;
  }

  .apps-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .app-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }

  .app-title {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 16px;
  }

  .ban-chip {
    padding: 2px 10px;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: var(--md-sys-color-error-container);
    color: var(--md-sys-color-on-error-container);
    font-size: 11px;
    font-weight: 700;
  }

  .btn-row {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }

  .pagination {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 16px;
    margin-top: 24px;
  }

  .center-loading {
    display: flex;
    justify-content: center;
    padding: 80px 0;
  }

  textarea {
    width: 100%;
    padding: 12px;
    border-radius: var(--md-sys-shape-corner-medium);
    border: 1.5px solid var(--md-sys-color-outline-variant);
    background-color: var(--md-sys-color-surface-container-high);
    color: var(--md-sys-color-on-surface);
    font-family: var(--md-sys-typescale-font);
    font-size: 14px;
  }

  .muted {
    color: var(--md-sys-color-on-surface-variant);
    margin: 0;
    font-size: 14px;
  }

  .small {
    font-size: 12px;
    margin-top: 4px;
  }
</style>
