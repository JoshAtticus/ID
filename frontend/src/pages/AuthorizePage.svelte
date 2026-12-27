<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { getToken, clearToken } from '../lib/api';
  import Button from '../components/Button.svelte';
  import VerifiedBadge from '../components/VerifiedBadge.svelte';

  let status = $state<'loading' | 'redirecting' | 'error' | 'ready'>('loading');
  let errorMessage = $state('');
  let signingBackIn = $state(false);
  let appName = $state('');
  let appVerified = $state(false);
  let scopes = $state<{ key: string; label: string }[]>([]);

  function submitAuthorization() {
    const token = getToken();
    if (!token) {
      router.navigate(`/?reason=invalid_token&next=${encodeURIComponent(window.location.href)}`, {
        replace: true
      });
      return;
    }

    const params = router.params;
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = '/oauth/authorize';

    const fields: Record<string, string | null> = {
      client_id: params.get('client_id'),
      scope: params.get('scope'),
      redirect_uri: params.get('redirect_uri'),
      state: params.get('state'),
      nonce: params.get('nonce'),
      code_challenge: params.get('code_challenge'),
      code_challenge_method: params.get('code_challenge_method'),
      token
    };

    for (const [key, value] of Object.entries(fields)) {
      if (value === null) continue;
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = key;
      input.value = value;
      form.appendChild(input);
    }

    document.body.appendChild(form);
    form.submit();
  }

  onMount(async () => {
    document.title = 'Authorize Application - JoshAtticusID';
    const token = getToken();
    if (!token) {
      router.navigate(`/?reason=invalid_token&next=${encodeURIComponent(window.location.href)}`, {
        replace: true
      });
      return;
    }

    try {
      const verifyRes = await fetch('/account/details', {
        headers: { Authorization: token }
      });
      if (!verifyRes.ok) {
        clearToken();
        router.navigate(`/?reason=expired_token&next=${encodeURIComponent(window.location.href)}`, {
          replace: true
        });
        return;
      }

      const params = router.params;
      const clientId = params.get('client_id') || '';
      const scopeParam = params.get('scope') || '';

      const checkAuthRes = await fetch(
        `/oauth/check-authorization?client_id=${encodeURIComponent(clientId)}&scope=${encodeURIComponent(scopeParam)}`,
        { headers: { Authorization: token } }
      );

      if (checkAuthRes.ok) {
        const authStatus = await checkAuthRes.json();
        if (authStatus.authorized && !authStatus.requires_consent) {
          status = 'redirecting';
          submitAuthorization();
          return;
        }
        if (authStatus.authorized && authStatus.requires_consent) {
          signingBackIn = true;
        }
      }

      const appInfoRes = await fetch(`/oauth/app-info?client_id=${encodeURIComponent(clientId)}`);
      const app = await appInfoRes.json();
      if (!appInfoRes.ok) {
        errorMessage = app.error_description || 'This application is not available.';
        status = 'error';
        return;
      }

      appName = app.name || '';
      appVerified = Boolean(app.verified);

      const requestedScopes = scopeParam.split(/\s+/).filter(Boolean);
      const scopeList = requestedScopes.filter((scope) => scope !== 'profile' && scope !== 'openid');

      const descriptions: Record<string, string> = app.scope_descriptions || {};
      scopes = scopeList.map((key) => ({ key, label: descriptions[key] || key }));
      status = 'ready';
    } catch {
      errorMessage = 'An error occurred while loading application details. Please try again.';
      status = 'error';
    }
  });
</script>

<div class="auth-shell">
  {#if status === 'redirecting'}
    <div class="auth-card">
      <h2>Sign in</h2>
      <p class="subtitle">Finishing up sign-in...</p>
    </div>
  {:else if status === 'error'}
    <div class="auth-card">
      <h2>Couldn't sign in</h2>
      <p class="subtitle">{errorMessage}</p>
      <div class="actions-row">
        <Button variant="tonal" onclick={() => window.history.back()}>Go back</Button>
      </div>
    </div>
  {:else if status === 'ready'}
    <div class="auth-card">
      <div class="brand-chip">
        <img src="/static/dist/logo.svg" alt="" class="brand-logo" />
        <span class="wordmark">JoshAtticusID</span>
      </div>

      {#if signingBackIn}
        <h2>You're signing back into {appName}</h2>
        <p class="subtitle">This application has access to your JoshAtticusID.</p>
      {:else}
        <h2>Authorize Application</h2>
        <p class="subtitle">
          The application
          <strong>
            {appName}{#if appVerified}<VerifiedBadge />{/if}
          </strong>
          is requesting access to your JoshAtticusID.
        </p>
      {/if}

      <div class="scope-box">
        <h3>This app will be able to:</h3>
        <div class="scope-list">
          {#if scopes.length > 0}
            {#each scopes as s}
              <div class="scope-item">
                <span class="material-symbols-rounded filled check-icon">check_circle</span>
                <span>{s.label}</span>
              </div>
            {/each}
          {:else}
            <div class="scope-item">
              <span class="material-symbols-rounded filled check-icon">check_circle</span>
              <span>Verify your identity (no personal data requested)</span>
            </div>
          {/if}
        </div>
      </div>

      <div class="actions-row">
        <Button variant="tonal" onclick={() => window.history.back()}>Cancel</Button>
        <Button variant="filled" onclick={submitAuthorization}>Authorize</Button>
      </div>
    </div>
  {/if}
</div>

<style>
  .auth-card {
    width: 100%;
    max-width: 464px;
    padding: 40px 36px 32px;
    border-radius: var(--md-sys-shape-corner-extra-large);
    background-color: var(--md-sys-color-surface-container);
    border: 1px solid rgba(196, 198, 208, 0.1);
    box-shadow: 0 2px 6px rgba(0, 0, 0, 0.25), 0 16px 40px rgba(0, 0, 0, 0.35);
  }

  .brand-logo {
    width: 18px;
    height: 18px;
    display: block;
  }

  .brand-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 14px;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: var(--md-sys-color-primary-container);
    color: var(--md-sys-color-on-primary-container);
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 18px;
  }

  h2 {
    margin: 0 0 10px;
    font-size: 28px;
    font-weight: 600;
    letter-spacing: -0.025em;
    line-height: 1.2;
  }

  .subtitle {
    margin: 0 0 24px;
    color: var(--md-sys-color-on-surface-variant);
    font-size: 15px;
    line-height: 1.55;
  }

  .subtitle strong {
    color: var(--md-sys-color-on-surface);
  }

  .scope-box {
    background-color: var(--md-sys-color-surface-container-high);
    border-radius: var(--md-sys-shape-corner-large);
    padding: 20px;
    margin-bottom: 28px;
  }

  .scope-box h3 {
    margin: 0 0 12px;
    font-size: 14px;
    font-weight: 600;
  }

  .scope-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .scope-item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--md-sys-shape-corner-medium);
    background-color: var(--md-sys-color-surface-container);
    font-size: 14px;
  }

  .check-icon {
    font-size: 18px;
    color: var(--md-sys-color-primary);
    flex-shrink: 0;
  }

  .actions-row {
    display: flex;
    justify-content: flex-end;
    gap: 12px;
  }

  @media (max-width: 520px) {
    .auth-card {
      padding: 28px 22px 24px;
      border-radius: var(--md-sys-shape-corner-large);
    }

    .actions-row {
      flex-direction: column-reverse;
    }
  }
</style>
