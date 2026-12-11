<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { getToken, setToken, clearToken } from '../lib/api';
  import Button from '../components/Button.svelte';
  import TextField from '../components/TextField.svelte';

  let ready = $state(false);
  let mode = $state<'login' | 'forgot'>('login');
  let loginStep = $state<'email' | 'password'>('email');

  let email = $state('');
  let password = $state('');
  let rememberMe = $state(false);
  let emailError = $state('');
  let loginError = $state('');
  let loading = $state(false);

  // Forgot password state
  let forgotStep = $state<'request' | 'verify' | 'success'>('request');
  let forgotEmail = $state('');
  let forgotCode = $state('');
  let forgotNewPassword = $state('');
  let forgotConfirmPassword = $state('');
  let forgotError = $state('');
  let forgotLoading = $state(false);

  function getNextUrl(): string {
    const next = router.params.get('next');
    if (next && next.startsWith('/') && !next.startsWith('//')) return next;
    if (next) {
      try {
        const u = new URL(next);
        if (u.origin === window.location.origin) return u.pathname + u.search + u.hash;
      } catch {
        // ignore invalid URL
      }
    }
    return '/dashboard';
  }

  onMount(async () => {
    document.title = 'Sign in - JoshAtticusID';
    const reason = router.params.get('reason');
    if (reason === 'expired_token' || reason === 'invalid_token') {
      clearToken();
      ready = true;
      return;
    }

    const token = getToken();
    if (token) {
      try {
        const res = await fetch('/account/details', { headers: { Authorization: token } });
        if (res.ok) {
          router.navigate(getNextUrl(), { replace: true });
          return;
        }
        clearToken();
      } catch {
        // stay on login page
      }
    }
    ready = true;
  });

  async function handleNext() {
    emailError = '';
    if (!email.trim()) {
      emailError = 'Please enter your email address';
      return;
    }
    loading = true;
    try {
      const res = await fetch('/account/exists', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim() })
      });
      if (res.ok) {
        loginStep = 'password';
      } else {
        const data = await res.json().catch(() => ({}));
        emailError = data.message || "Couldn't find your JoshAtticusID";
      }
    } catch {
      emailError = 'Network error. Please try again.';
    } finally {
      loading = false;
    }
  }

  async function handleLogin(e: SubmitEvent) {
    e.preventDefault();
    if (loginStep === 'email') {
      await handleNext();
      return;
    }
    loginError = '';
    loading = true;
    try {
      const res = await fetch('/account/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim(),
          password,
          remember_me: rememberMe
        })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.token) {
        setToken(data.token);
        router.navigate(getNextUrl(), { replace: true });
      } else {
        loginError = data.message || 'Invalid email or password';
      }
    } catch {
      loginError = 'Network error. Please try again.';
    } finally {
      loading = false;
    }
  }

  async function handleSendResetCode() {
    forgotError = '';
    if (!forgotEmail.trim()) {
      forgotError = 'Please enter your email address';
      return;
    }
    forgotLoading = true;
    try {
      const res = await fetch('/account/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: forgotEmail.trim() })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        forgotStep = 'verify';
      } else {
        forgotError = data.message || 'Could not send reset code';
      }
    } catch {
      forgotError = 'Network error. Please try again.';
    } finally {
      forgotLoading = false;
    }
  }

  async function handleCompleteReset(e: SubmitEvent) {
    e.preventDefault();
    forgotError = '';
    if (forgotNewPassword !== forgotConfirmPassword) {
      forgotError = 'Passwords do not match';
      return;
    }
    forgotLoading = true;
    try {
      const res = await fetch('/account/password-reset/complete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: forgotEmail.trim(),
          code: forgotCode.trim(),
          new_password: forgotNewPassword
        })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        forgotStep = 'success';
      } else {
        forgotError = data.message || 'Failed to reset password';
      }
    } catch {
      forgotError = 'Network error. Please try again.';
    } finally {
      forgotLoading = false;
    }
  }

  function openForgot() {
    forgotEmail = email;
    forgotError = '';
    forgotStep = 'request';
    mode = 'forgot';
  }
</script>

{#if ready}
  <div class="auth-shell">
    <div class="auth-card">
      {#if mode === 'login'}
        <div class="brand-chip">
          <img src="/static/dist/logo.svg" alt="" class="brand-logo" />
          <span class="wordmark">JoshAtticusID</span>
        </div>
        <h2>{loginStep === 'email' ? 'Sign in' : 'Welcome back'}</h2>
        <p class="subtitle">
          {#if loginStep === 'email'}
            Your one ID for everything <span class="wordmark">JoshAtticus</span> & more
          {:else}
            Signing in as <strong>{email}</strong>
          {/if}
        </p>

        <form onsubmit={handleLogin}>
          {#if loginStep === 'email'}
            <TextField
              id="email"
              label="Email"
              type="email"
              bind:value={email}
              error={emailError}
              required
              autocomplete="email"
            />
          {:else}
            <TextField
              id="password"
              label="Password"
              type="password"
              bind:value={password}
              error={loginError}
              required
              autocomplete="current-password"
            />
            <div class="options-row">
              <label class="checkbox-label">
                <input type="checkbox" bind:checked={rememberMe} />
                <span>Remember me</span>
              </label>
              <button type="button" class="link-btn" onclick={openForgot}>Forgot password?</button>
            </div>
          {/if}

          <div class="actions-row">
            {#if loginStep === 'email'}
              <a
                href="/signup"
                onclick={(e) => {
                  e.preventDefault();
                  router.navigate('/signup');
                }}
              >
                Create account
              </a>
              <Button type="submit" {loading}>Next</Button>
            {:else}
              <button
                type="button"
                class="link-btn"
                onclick={() => {
                  loginStep = 'email';
                  password = '';
                  loginError = '';
                }}
              >
                Switch account
              </button>
              <Button type="submit" {loading}>Sign in</Button>
            {/if}
          </div>
        </form>
      {:else}
        <div class="brand-chip">
          <span class="material-symbols-rounded" style="font-size: 18px;">lock_reset</span>
          <span>Account Recovery</span>
        </div>
        <h2>Reset password</h2>

        {#if forgotStep === 'request'}
          <p class="subtitle">
            Enter your email address and we'll send you a 6-digit code to reset your password.
          </p>
          <form
            onsubmit={(e) => {
              e.preventDefault();
              handleSendResetCode();
            }}
          >
            <TextField
              id="forgotEmail"
              label="Email"
              type="email"
              bind:value={forgotEmail}
              error={forgotError}
              required
            />
            <div class="actions-row">
              <button type="button" class="link-btn" onclick={() => (mode = 'login')}>
                Back to sign in
              </button>
              <Button type="submit" loading={forgotLoading}>Send code</Button>
            </div>
          </form>
        {:else if forgotStep === 'verify'}
          <p class="subtitle">
            We sent a 6-digit reset code to <strong>{forgotEmail}</strong>.
          </p>
          <form onsubmit={handleCompleteReset}>
            <TextField
              id="forgotCode"
              label="6-digit Reset Code"
              bind:value={forgotCode}
              maxlength={6}
              required
            />
            <TextField
              id="forgotNewPassword"
              label="New Password"
              type="password"
              bind:value={forgotNewPassword}
              required
            />
            <TextField
              id="forgotConfirmPassword"
              label="Confirm New Password"
              type="password"
              bind:value={forgotConfirmPassword}
              error={forgotError}
              required
            />
            <div class="actions-row">
              <button type="button" class="link-btn" onclick={() => (mode = 'login')}>
                Back to sign in
              </button>
              <Button type="submit" loading={forgotLoading}>Reset password</Button>
            </div>
          </form>
        {:else}
          <div class="success-banner">
            <span class="material-symbols-rounded filled">check_circle</span>
            <div>
              <strong>Password reset!</strong>
              <p>You can now sign in with your new password.</p>
            </div>
          </div>
          <Button
            fullWidth
            onclick={() => {
              mode = 'login';
              loginStep = 'email';
              email = forgotEmail;
            }}
          >
            Return to sign in
          </Button>
        {/if}
      {/if}
    </div>
  </div>
{/if}

<style>
  .auth-card {
    width: 100%;
    max-width: 456px;
    padding: 40px 36px 34px;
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
    margin: 0 0 8px;
    font-size: 30px;
    font-weight: 600;
    letter-spacing: -0.025em;
  }

  .subtitle {
    margin: 0 0 28px;
    color: var(--md-sys-color-on-surface-variant);
    font-size: 14px;
    line-height: 1.5;
  }

  .subtitle strong {
    color: var(--md-sys-color-on-surface);
  }

  form {
    display: flex;
    flex-direction: column;
    gap: 18px;
  }

  .options-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: -4px;
  }

  .checkbox-label {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 14px;
    color: var(--md-sys-color-on-surface);
    cursor: pointer;
  }

  .checkbox-label input {
    width: 18px;
    height: 18px;
    accent-color: var(--md-sys-color-primary);
  }

  .actions-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 8px;
    gap: 12px;
  }

  .link-btn,
  .actions-row a {
    background: none;
    border: none;
    padding: 0;
    font-family: var(--md-sys-typescale-font);
    font-size: 14px;
    font-weight: 600;
    color: var(--md-sys-color-primary);
    cursor: pointer;
  }

  .link-btn:hover {
    text-decoration: underline;
  }

  .success-banner {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 16px;
    border-radius: var(--md-sys-shape-corner-large);
    background-color: var(--md-sys-color-success-container);
    color: var(--md-sys-color-on-success-container);
    margin-bottom: 24px;
  }

  .success-banner p {
    margin: 4px 0 0;
    font-size: 13px;
    opacity: 0.9;
  }

  @media (max-width: 520px) {
    .auth-card {
      padding: 28px 22px 24px;
      border-radius: var(--md-sys-shape-corner-large);
    }
  }
</style>
