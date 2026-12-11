<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { apiFetch, getToken } from '../lib/api';
  import Button from '../components/Button.svelte';

  interface Props {
    section: 'legal' | 'privacy' | 'terms';
  }
  let { section }: Props = $props();
  let accepting = $state(false);

  $effect(() => {
    const titles = {
      legal: 'Legal - JoshAtticusID',
      privacy: 'Privacy Policy - JoshAtticusID',
      terms: 'Terms of Service - JoshAtticusID'
    };
    document.title = titles[section];
  });

  onMount(() => {
    window.scrollTo({ top: 0 });
  });

  async function acceptLegal() {
    if (!getToken()) {
      router.navigate('/');
      return;
    }
    accepting = true;
    try {
      const res = await apiFetch('/account/accept-legal', { method: 'POST' });
      if (res.ok) {
        router.navigate('/dashboard');
      }
    } finally {
      accepting = false;
    }
  }
</script>

<div class="legal-wrap">
  <div class="legal-card">
    <div class="top-row">
      <Button variant="tonal" onclick={() => window.history.back()}>
        <span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span>
        Go Back
      </Button>
      <div class="tabs">
        <button class:active={section === 'legal'} onclick={() => router.navigate('/legal')}>All Legal</button>
        <button class:active={section === 'terms'} onclick={() => router.navigate('/terms')}>Terms</button>
        <button class:active={section === 'privacy'} onclick={() => router.navigate('/privacy')}>Privacy</button>
      </div>
    </div>

    {#if section === 'terms' || section === 'legal'}
      <h1>Terms of Service</h1>
      <p class="updated">Last updated: March 8, 2026</p>

      <h2>1. Agreement to Terms</h2>
      <p>By using our service, you agree to be bound by these Terms of Service.</p>

      <h2>2. Changes to Terms or Services</h2>
      <p>
        We may modify the Terms at any time, in our sole discretion. If we do so, we'll let you
        know either by posting the modified Terms on the site or through other communications.
      </p>

      <h2>3. Who May Use the Services</h2>
      <p>
        You may use the Services only if you are 13 years or older and are not barred from using
        the Services under applicable law.
      </p>

      <h2>4. Content on the Services</h2>
      <p>
        You are responsible for your use of the Services and for any Content you provide,
        including compliance with applicable laws, rules, and regulations.
      </p>

      <h2>5. Termination</h2>
      <p>
        We may terminate or suspend your access to and use of the Services, at our sole
        discretion, at any time and without notice to you.
      </p>

      <h2>6. Contact Us</h2>
      <p>
        If you have any questions about these Terms, please contact us at
        <a href="mailto:id@joshattic.us">id@joshattic.us</a>.
      </p>

      {#if section === 'terms'}
        <h2>7. Privacy Policy</h2>
        <p>
          Our Privacy Policy describes how we collect, use, and share your personal information.
          You can view our Privacy Policy at
          <a
            href="/privacy"
            onclick={(e) => {
              e.preventDefault();
              router.navigate('/privacy');
            }}>Privacy Policy</a
          >.
        </p>
      {/if}
    {/if}

    {#if section === 'legal'}
      <hr class="divider" />
    {/if}

    {#if section === 'privacy' || section === 'legal'}
      <h1>Privacy Policy</h1>
      <p class="updated">Last updated: Mar 8, 2026</p>

      <h2>1. Introduction</h2>
      <p>
        Welcome to our Privacy Policy. Your privacy is important to us. This policy explains how
        we collect, use, disclose, and safeguard your information when you use our service.
      </p>

      <h2>2. Information We Collect</h2>
      <p>
        We may collect personal information from you such as your name, email address, and date of
        birth when you register for an account. Plausible Analytics is also used to collect
        statistical information about your use of the service.
      </p>

      <h2>3. How We Use Your Information</h2>
      <p>We use the information we collect to:</p>
      <ul>
        <li>Create and manage your account.</li>
        <li>Provide and improve our services.</li>
        <li>Communicate with you.</li>
      </ul>

      <p>
        Please note that any uploaded content is visible to us and may be removed and/or reported
        to law enforcement should it contain offensive and/or illegal content.
      </p>

      <h2>4. Sharing Your Information</h2>
      <p>
        We do not sell, trade, or otherwise transfer to outside parties your Personally
        Identifiable Information unless we provide users with advance notice. This does not
        include website hosting partners and other parties who assist us in operating our website,
        conducting our business, or serving our users, so long as those parties agree to keep
        this information confidential.
      </p>

      <h2>5. Security of Your Information</h2>
      <p>
        We use administrative, technical, and physical security measures to help protect your
        personal information.
      </p>

      <h2>6. Contact Us</h2>
      <p>
        If you have any questions about this Privacy Policy, please contact us at
        <a href="mailto:id@joshattic.us">id@joshattic.us</a>.
      </p>
    {/if}

    {#if section === 'legal'}
      <div class="bottom-actions">
        <Button variant="tonal" onclick={() => window.history.back()}>Go Back</Button>
        <Button loading={accepting} onclick={acceptLegal}>I have read and agree</Button>
      </div>
    {/if}
  </div>
</div>

<style>
  .legal-wrap {
    min-height: 100vh;
    padding: 36px 20px 64px;
    background-color: var(--md-sys-color-surface);
  }

  .legal-card {
    max-width: 800px;
    margin: 0 auto;
    padding: 36px 40px;
    border-radius: var(--md-sys-shape-corner-extra-large);
    background-color: var(--md-sys-color-surface-container);
    border: 1px solid rgba(196, 198, 208, 0.08);
  }

  .top-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    margin-bottom: 28px;
  }

  .tabs {
    display: flex;
    gap: 6px;
    background-color: var(--md-sys-color-surface-container-high);
    padding: 4px;
    border-radius: var(--md-sys-shape-corner-full);
  }

  .tabs button {
    border: none;
    background: transparent;
    color: var(--md-sys-color-on-surface-variant);
    font-family: var(--md-sys-typescale-font);
    font-size: 13px;
    font-weight: 600;
    padding: 8px 16px;
    border-radius: var(--md-sys-shape-corner-full);
    cursor: pointer;
    transition: background-color 0.2s, color 0.2s;
  }

  .tabs button.active {
    background-color: var(--md-sys-color-primary);
    color: var(--md-sys-color-on-primary);
  }

  h1 {
    margin: 0 0 8px;
    font-size: 30px;
    font-weight: 600;
  }

  .updated {
    margin: 0 0 24px;
    font-size: 13px;
    color: var(--md-sys-color-outline);
  }

  h2 {
    margin: 26px 0 8px;
    font-size: 19px;
    font-weight: 600;
  }

  p,
  ul {
    color: var(--md-sys-color-on-surface-variant);
    line-height: 1.7;
    font-size: 15px;
  }

  ul {
    padding-left: 22px;
  }

  .divider {
    border: none;
    border-top: 1px solid rgba(196, 198, 208, 0.14);
    margin: 40px 0;
  }

  .bottom-actions {
    display: flex;
    gap: 12px;
    margin-top: 32px;
    flex-wrap: wrap;
  }
</style>
