<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { apiFetch, getToken, formatDate } from '../lib/api';
  import Button from '../components/Button.svelte';
  import TextField from '../components/TextField.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Spinner from '../components/Spinner.svelte';
  import VerifiedBadge from '../components/VerifiedBadge.svelte';
  import TopActions from '../components/TopActions.svelte';

  let loading = $state(true);
  let apps = $state<any[]>([]);

  // Create/Edit modal
  let formOpen = $state(false);
  let editingAppId = $state<string | null>(null);
  let appName = $state('');
  let appShortName = $state('');
  let appWebsite = $state('');
  let appSigninUrl = $state('');
  let redirectUrisText = $state('');
  let formError = $state('');
  let saving = $state(false);
  let iconError = $state('');

  // Secret modal
  let secretModalOpen = $state(false);
  let createdClientId = $state('');
  let createdSecret = $state('');

  async function loadApps() {
    if (!getToken()) {
      router.navigate('/?reason=invalid_token', { replace: true });
      return;
    }
    loading = true;
    try {
      const res = await apiFetch('/account/developer/apps');
      if (res.status === 401) {
        router.navigate('/?reason=expired_token', { replace: true });
        return;
      }
      if (res.ok) {
        const data = await res.json();
        apps = data.apps || [];
      }
    } finally {
      loading = false;
    }
  }

  function openCreate() {
    editingAppId = null;
    appName = '';
    appShortName = '';
    appWebsite = '';
    appSigninUrl = '';
    redirectUrisText = '';
    formError = '';
    formOpen = true;
  }

  function openEdit(app: any) {
    editingAppId = app.id;
    appName = app.name || '';
    appShortName = app.short_name || '';
    appWebsite = app.website || '';
    appSigninUrl = app.signin_url || '';
    redirectUrisText = (app.redirect_uri || '').split(',').join('\n');
    formError = '';
    formOpen = true;
  }

  async function uploadIcon(appId: string, e: Event) {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    iconError = '';
    const form = new FormData();
    form.append('file', file);
    const res = await apiFetch(`/account/developer/apps/${appId}/icon`, {
      method: 'POST',
      body: form
    });
    const data = await res.json().catch(() => ({}));
    input.value = '';
    if (res.ok) {
      await loadApps();
    } else {
      iconError = data.message || 'Icon upload failed (must be a 1:1 square PNG).';
    }
  }

  async function saveApp(e: SubmitEvent) {
    e.preventDefault();
    formError = '';
    const uris = redirectUrisText
      .split(/[\n,]/)
      .map((u) => u.trim())
      .filter(Boolean);
    if (!appName.trim() || uris.length === 0) {
      formError = 'Application name and at least one redirect URI are required.';
      return;
    }
    saving = true;
    try {
      const url = editingAppId
        ? `/account/developer/apps/${editingAppId}`
        : '/account/developer/apps';
      const method = editingAppId ? 'PUT' : 'POST';
      const res = await apiFetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: appName.trim(),
          short_name: appShortName.trim(),
          redirect_uris: uris,
          website: appWebsite.trim(),
          signin_url: appSigninUrl.trim()
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        formError = data.message || 'Could not save application.';
        return;
      }
      formOpen = false;
      if (!editingAppId && data.client_secret) {
        createdClientId = data.client_id;
        createdSecret = data.client_secret;
        secretModalOpen = true;
      }
      await loadApps();
    } finally {
      saving = false;
    }
  }

  async function regenerateSecret(app: any) {
    const res = await apiFetch(`/account/developer/apps/${app.id}/regenerate-secret`, {
      method: 'POST'
    });
    if (res.ok) {
      const data = await res.json();
      createdClientId = app.client_id;
      createdSecret = data.client_secret;
      secretModalOpen = true;
    }
  }

  async function deleteApp(appId: string) {
    const res = await apiFetch(`/account/developer/apps/${appId}`, { method: 'DELETE' });
    if (res.ok) {
      apps = apps.filter((a) => a.id !== appId);
    }
  }

  onMount(() => {
    document.title = 'Developer Portal - JoshAtticusID';
    loadApps();
  });
</script>

<div class="page-wrap">
  <header class="top-bar">
    <div class="bar-left">
      <Button variant="tonal" onclick={() => router.navigate('/dashboard')}>
        <span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span>
        Dashboard
      </Button>
      <h1 class="wordmark">Developer Portal</h1>
    </div>
    <div class="bar-right">
      <Button onclick={openCreate}>
        <span class="material-symbols-rounded" style="font-size: 18px;">add</span>
        New Application
      </Button>
      <TopActions />
    </div>
  </header>

  {#if iconError}
    <p class="err-text" style="margin-bottom: 16px;">{iconError}</p>
  {/if}

  {#if loading}
    <div class="center-loading"><Spinner size={36} /></div>
  {:else}
    <section class="apps-section">
      {#if apps.length === 0}
        <div class="card empty">
          <span class="material-symbols-rounded" style="font-size: 40px; opacity: 0.5;">code</span>
          <h3>No OAuth applications yet</h3>
          <p class="muted">Create your first app to integrate Sign in with JoshAtticusID.</p>
          <Button onclick={openCreate}>Create Application</Button>
        </div>
      {:else}
        <div class="apps-grid">
          {#each apps as app}
            <div class="card app-card">
              <div class="app-header">
                <div class="app-title-wrap">
                  {#if app.icon}
                    <img src={`/static/uploads/${app.icon}`} alt={app.name} class="app-icon-preview" />
                  {/if}
                  <h3>
                    {app.name}{#if app.verified}<VerifiedBadge />{/if}
                  </h3>
                </div>
                <span class="muted small">Created {formatDate(app.created_at)}</span>
              </div>
              <div class="meta-row">
                <span class="meta-label">Client ID</span>
                <code>{app.client_id}</code>
              </div>
              <div class="meta-row">
                <span class="meta-label">Redirect URIs</span>
                <code>{app.redirect_uri}</code>
              </div>
              {#if app.signin_url}
                <div class="meta-row">
                  <span class="meta-label">Sign-in URL</span>
                  <code>{app.signin_url}</code>
                </div>
              {/if}
              <div class="card-actions">
                <Button variant="tonal" onclick={() => openEdit(app)}>Edit</Button>
                <label class="icon-upload-btn">
                  <input type="file" accept="image/png" hidden onchange={(e) => uploadIcon(app.id, e)} />
                  <span>{app.icon ? 'Change 1:1 PNG' : 'Upload 1:1 PNG'}</span>
                </label>
                <Button variant="outlined" onclick={() => regenerateSecret(app)}>Regenerate Secret</Button>
                <Button variant="danger" onclick={() => deleteApp(app.id)}>Delete</Button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </section>

    <section class="card docs-card">
      <h3>OAuth 2.0 / OpenID Connect Endpoints</h3>
      <div class="endpoint-list">
        <div><strong>Discovery:</strong> <code>/.well-known/openid-configuration</code></div>
        <div><strong>Authorization:</strong> <code>/oauth/authorize</code></div>
        <div><strong>Token:</strong> <code>/oauth/token</code></div>
        <div><strong>UserInfo:</strong> <code>/oauth/userinfo</code></div>
      </div>
    </section>
  {/if}
</div>

<Dialog
  open={formOpen}
  title={editingAppId ? 'Edit Application' : 'New OAuth Application'}
  onclose={() => (formOpen = false)}
>
  <form onsubmit={saveApp} class="stack-form">
    <TextField id="appName" label="Application Name" bind:value={appName} required />
    <TextField id="appShortName" label="Short Name (for Apps Launcher, optional)" bind:value={appShortName} maxlength={30} />
    <TextField id="appWebsite" label="Website URL (must match a redirect domain for launcher)" bind:value={appWebsite} />
    <TextField id="appSigninUrl" label="Sign-in URL (e.g. https://example.com/auth/joshatticus)" bind:value={appSigninUrl} />
    <div class="textarea-group">
      <label for="uris">Redirect URIs (one per line)</label>
      <textarea id="uris" rows="3" bind:value={redirectUrisText} placeholder="https://example.com/callback"></textarea>
    </div>
    {#if formError}<p class="err-text">{formError}</p>{/if}
    <div class="dialog-btns">
      <Button variant="tonal" onclick={() => (formOpen = false)}>Cancel</Button>
      <Button type="submit" loading={saving}>Save</Button>
    </div>
  </form>
</Dialog>

<Dialog open={secretModalOpen} title="Client Credentials" onclose={() => (secretModalOpen = false)}>
  <p>Copy your client secret now — it will not be shown again.</p>
  <div class="meta-row">
    <span class="meta-label">Client ID</span>
    <code>{createdClientId}</code>
  </div>
  <div class="meta-row" style="margin-top: 12px;">
    <span class="meta-label">Client Secret</span>
    <code>{createdSecret}</code>
  </div>
  {#snippet actions()}
    <Button onclick={() => (secretModalOpen = false)}>Done</Button>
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
    margin-bottom: 32px;
  }

  .bar-left,
  .bar-right {
    display: flex;
    align-items: center;
    gap: 14px;
  }

  .app-title-wrap {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .app-icon-preview {
    width: 32px;
    height: 32px;
    border-radius: 8px;
    object-fit: cover;
  }

  .icon-upload-btn {
    display: inline-flex;
    align-items: center;
    padding: 10px 18px;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.2s;
  }

  .icon-upload-btn:hover {
    background-color: #4a5469;
  }

  .bar-left h1 {
    margin: 0;
    font-size: 24px;
  }

  .center-loading {
    display: flex;
    justify-content: center;
    padding: 80px 0;
  }

  .apps-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
    gap: 20px;
    margin-bottom: 28px;
  }

  .card {
    background-color: var(--md-sys-color-surface-container);
    border-radius: var(--md-sys-shape-corner-large);
    border: 1px solid rgba(196, 198, 208, 0.08);
    padding: 24px;
  }

  .empty {
    text-align: center;
    padding: 48px 24px;
    margin-bottom: 28px;
  }

  .app-header {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 16px;
  }

  .app-header h3 {
    margin: 0;
    font-size: 18px;
  }

  .meta-row {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-bottom: 12px;
  }

  .meta-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  code {
    display: block;
    padding: 8px 12px;
    border-radius: var(--md-sys-shape-corner-small);
    background-color: var(--md-sys-color-surface-container-highest);
    font-size: 13px;
    word-break: break-all;
    color: var(--md-sys-color-primary);
  }

  .card-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 16px;
  }

  .docs-card h3 {
    margin: 0 0 14px;
  }

  .endpoint-list {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
  }

  .stack-form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .textarea-group {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .textarea-group label {
    font-size: 13px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  textarea {
    width: 100%;
    padding: 12px 14px;
    border-radius: var(--md-sys-shape-corner-medium);
    border: 1.5px solid var(--md-sys-color-outline-variant);
    background-color: var(--md-sys-color-surface-container-high);
    color: var(--md-sys-color-on-surface);
    font-family: var(--md-sys-typescale-font);
    font-size: 14px;
    outline: none;
  }

  textarea:focus {
    border-color: var(--md-sys-color-primary);
  }

  .err-text {
    color: var(--md-sys-color-error);
    font-size: 13px;
    margin: 0;
  }

  .dialog-btns {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 8px;
  }

  .muted {
    color: var(--md-sys-color-on-surface-variant);
  }

  .small {
    font-size: 12px;
  }
</style>
