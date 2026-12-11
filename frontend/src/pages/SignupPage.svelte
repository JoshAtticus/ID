<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { setToken } from '../lib/api';
  import Button from '../components/Button.svelte';
  import TextField from '../components/TextField.svelte';

  const totalSteps = 6;
  let step = $state(1);

  let fullName = $state('');
  let email = $state('');
  let verificationCode = $state('');
  let dob = $state('');
  let password = $state('');
  let confirmPassword = $state('');

  let error = $state('');
  let codeVerified = $state(false);
  let loading = $state(false);

  onMount(() => {
    document.title = 'Create Account - JoshAtticusID';
  });

  async function nextStep() {
    error = '';
    if (step === 1) {
      if (!fullName.trim()) {
        error = 'Please enter your full name';
        return;
      }
      step = 2;
      return;
    }

    if (step === 2) {
      if (!email.trim() || !email.includes('@')) {
        error = 'Please enter a valid email address';
        return;
      }
      loading = true;
      try {
        const res = await fetch('/account/send-verification', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: email.trim() })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
          step = 3;
        } else {
          error = data.message || 'Could not send verification code';
        }
      } catch {
        error = 'Network error. Please try again.';
      } finally {
        loading = false;
      }
      return;
    }

    if (step === 3) {
      if (verificationCode.trim().length !== 6) {
        error = 'Please enter the 6-digit code';
        return;
      }
      loading = true;
      try {
        const res = await fetch('/account/check-verification', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email: email.trim(), code: verificationCode.trim() })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.valid) {
          codeVerified = true;
          step = 4;
        } else {
          error = data.message || 'Invalid verification code';
        }
      } catch {
        error = 'Network error. Please try again.';
      } finally {
        loading = false;
      }
      return;
    }

    if (step === 4) {
      if (!dob) {
        error = 'Please enter your date of birth';
        return;
      }
      const birth = new Date(dob);
      const today = new Date();
      let age = today.getFullYear() - birth.getFullYear();
      const m = today.getMonth() - birth.getMonth();
      if (m < 0 || (m === 0 && today.getDate() < birth.getDate())) age--;
      if (age < 13) {
        error = 'You must be at least 13 years old to sign up.';
        return;
      }
      step = 5;
      return;
    }

    if (step === 5) {
      if (password.length < 8) {
        error = 'Password must be at least 8 characters long';
        return;
      }
      if (password !== confirmPassword) {
        error = 'Passwords do not match';
        return;
      }
      step = 6;
    }
  }

  async function submitSignup(e: SubmitEvent) {
    e.preventDefault();
    if (step < totalSteps) {
      await nextStep();
      return;
    }
    error = '';
    loading = true;
    try {
      const res = await fetch('/account/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          full_name: fullName.trim(),
          email: email.trim(),
          verification_code: verificationCode.trim(),
          dob,
          password
        })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.token) {
        setToken(data.token);
        router.navigate('/dashboard', { replace: true });
      } else {
        error = data.message || 'Could not create account';
      }
    } catch {
      error = 'Network error. Please try again.';
    } finally {
      loading = false;
    }
  }
</script>

<div class="auth-shell">
  <div class="signup-card">
    <div class="brand-chip">
      <img src="/static/dist/logo.svg" alt="" class="brand-logo" />
      <span class="wordmark">JoshAtticusID</span>
    </div>
    <h2>Create Account</h2>

    <div class="progress-bar">
      <div class="progress-track"></div>
      <div class="progress-fill" style="width: {((step - 1) / (totalSteps - 1)) * 100}%"></div>
      {#each Array(totalSteps) as _, i}
        <div
          class="progress-step"
          class:active={step === i + 1}
          class:completed={step > i + 1}
        >
          {#if step > i + 1}
            <span class="material-symbols-rounded" style="font-size: 16px;">check</span>
          {:else}
            {i + 1}
          {/if}
        </div>
      {/each}
    </div>

    <form onsubmit={submitSignup}>
      {#if step === 1}
        <h3>What's your name?</h3>
        <TextField id="fullName" label="Full Name" bind:value={fullName} {error} required />
      {:else if step === 2}
        <h3>What's your email address?</h3>
        <TextField id="email" label="Email" type="email" bind:value={email} {error} required />
      {:else if step === 3}
        <h3>Verify your email</h3>
        <p class="hint">We sent a 6-digit code to <strong>{email}</strong></p>
        <TextField
          id="code"
          label="Verification Code"
          bind:value={verificationCode}
          maxlength={6}
          {error}
          success={codeVerified ? 'Code verified!' : ''}
          required
        />
      {:else if step === 4}
        <h3>When's your birthday?</h3>
        <TextField id="dob" label="Date of Birth" type="date" bind:value={dob} {error} required />
      {:else if step === 5}
        <h3>Create a strong password</h3>
        <TextField id="password" label="Password" type="password" bind:value={password} required />
        <TextField
          id="confirmPassword"
          label="Confirm Password"
          type="password"
          bind:value={confirmPassword}
          {error}
          required
        />
      {:else}
        <h3>Review your details</h3>
        <div class="review-list">
          <div class="review-item">
            <span class="review-label">Full Name</span>
            <span class="review-value">{fullName}</span>
          </div>
          <div class="review-item">
            <span class="review-label">Email</span>
            <span class="review-value">{email}</span>
          </div>
          <div class="review-item">
            <span class="review-label">Date of Birth</span>
            <span class="review-value">{dob}</span>
          </div>
        </div>
        {#if error}
          <p class="err-msg">{error}</p>
        {/if}
      {/if}

      <div class="actions-row">
        {#if step > 1}
          <Button
            variant="tonal"
            onclick={() => {
              error = '';
              step -= 1;
            }}
          >
            Back
          </Button>
        {:else}
          <a
            href="/"
            onclick={(e) => {
              e.preventDefault();
              router.navigate('/');
            }}
          >
            Sign in instead
          </a>
        {/if}

        <Button type="submit" {loading}>
          {step === totalSteps ? 'Create Account' : 'Next'}
        </Button>
      </div>
    </form>
  </div>
</div>

<style>
  .signup-card {
    width: 100%;
    max-width: 480px;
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
    background-color: var(--md-sys-color-tertiary-container);
    color: var(--md-sys-color-on-tertiary-container);
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 16px;
  }

  h2 {
    margin: 0 0 24px;
    font-size: 28px;
    font-weight: 600;
    letter-spacing: -0.025em;
  }

  h3 {
    margin: 0 0 8px;
    font-size: 18px;
    font-weight: 600;
  }

  .hint {
    margin: 0 0 8px;
    font-size: 14px;
    color: var(--md-sys-color-on-surface-variant);
  }

  .progress-bar {
    display: flex;
    justify-content: space-between;
    position: relative;
    margin-bottom: 28px;
  }

  .progress-track,
  .progress-fill {
    position: absolute;
    top: 50%;
    left: 0;
    height: 4px;
    transform: translateY(-50%);
    border-radius: 9999px;
  }

  .progress-track {
    right: 0;
    background: var(--md-sys-color-surface-container-highest);
  }

  .progress-fill {
    background: var(--md-sys-color-primary);
    transition: width 0.35s var(--md-sys-motion-emphasized);
  }

  .progress-step {
    width: 30px;
    height: 30px;
    border-radius: var(--md-sys-shape-corner-full);
    background: var(--md-sys-color-surface-container-highest);
    border: 2px solid var(--md-sys-color-outline-variant);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
    z-index: 2;
    transition: all 0.28s var(--md-sys-motion-spring-fast);
  }

  .progress-step.active {
    background: var(--md-sys-color-primary);
    color: var(--md-sys-color-on-primary);
    border-color: var(--md-sys-color-primary);
    transform: scale(1.14);
  }

  .progress-step.completed {
    background: var(--md-sys-color-primary-container);
    color: var(--md-sys-color-on-primary-container);
    border-color: var(--md-sys-color-primary);
  }

  form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .review-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .review-item {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 14px 16px;
    background: var(--md-sys-color-surface-container-high);
    border-radius: var(--md-sys-shape-corner-medium);
    border-left: 4px solid var(--md-sys-color-primary);
  }

  .review-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  .review-value {
    font-size: 15px;
    font-weight: 500;
  }

  .err-msg {
    color: var(--md-sys-color-error);
    font-size: 13px;
    margin: 0;
  }

  .actions-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-top: 8px;
  }

  .actions-row a {
    font-size: 14px;
    font-weight: 600;
  }
</style>
