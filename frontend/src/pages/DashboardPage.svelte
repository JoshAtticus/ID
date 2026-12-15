<script lang="ts">
  import { onMount } from 'svelte';
  import { fade } from 'svelte/transition';
  import UAParser from 'ua-parser-js';
  import { router } from '../lib/router.svelte';
  import { apiFetch, clearToken, getToken, formatDate, formatDateTime } from '../lib/api';
  import Button from '../components/Button.svelte';
  import TextField from '../components/TextField.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Spinner from '../components/Spinner.svelte';
  import VerifiedBadge from '../components/VerifiedBadge.svelte';
  import TopActions from '../components/TopActions.svelte';

  type Tab = 'overview' | 'personal' | 'security' | 'apps';
  let activeTab = $state<Tab>('overview');
  let mobileMenuOpen = $state(false);
  let loading = $state(true);

  let user = $state({
    full_name: '',
    email: '',
    dob: '',
    profile_picture: '',
    email_verified: false
  });
  let isAdmin = $state(false);

  // Security state
  let sessions = $state<any[]>([]);
  let loginHistory = $state<any[]>([]);
  let securityScore = $state(0);
  let scoreReasons = $state<any[]>([]);
  let allowLegacySignin = $state(true);

  // Authorized apps
  let authorizedApps = $state<any[]>([]);

  // Profile edit
  let editingProfile = $state(false);
  let editName = $state('');
  let editDob = $state('');
  let savingProfile = $state(false);
  let uploadingAvatar = $state(false);
  let fileInput: HTMLInputElement | undefined = $state();

  // 2-step Password change dialog
  let pwDialogOpen = $state(false);
  let pwStep = $state<'reauth' | 'change'>('reauth');
  let oldPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwError = $state('');
  let pwLoading = $state(false);

  // Legal modal
  let showLegalModal = $state(false);
  let legalMessage = $state('');

  // Notification dialog
  let noticeOpen = $state(false);
  let noticeTitle = $state('');
  let noticeMessage = $state('');

  function notify(title: string, message: string) {
    noticeTitle = title;
    noticeMessage = message;
    noticeOpen = true;
  }

  function parseDevice(ua: string): string {
    if (!ua) return 'Unknown Device';
    const parsed = new UAParser(ua).getResult();
    const browser = parsed.browser.name || 'Browser';
    const os = parsed.os.name || 'Unknown OS';
    return `${browser} on ${os}`;
  }

  async function loadAll() {
    const token = getToken();
    if (!token) {
      router.navigate('/?reason=invalid_token', { replace: true });
      return;
    }

    try {
      const [detailsRes, adminRes, legalRes] = await Promise.all([
        apiFetch('/account/details'),
        apiFetch('/account/is-admin'),
        apiFetch('/account/legal-status')
      ]);

      if (!detailsRes.ok) {
        clearToken();
        router.navigate('/?reason=expired_token', { replace: true });
        return;
      }

      const details = await detailsRes.json();
      user = details;
      editName = details.full_name || '';
      editDob = details.dob || '';

      if (adminRes.ok) {
        const a = await adminRes.json();
        isAdmin = Boolean(a.is_admin);
      }

      if (legalRes.ok) {
        const l = await legalRes.json();
        if (!l.has_accepted_legal || !l.has_acknowledged_legal_update) {
          legalMessage = !l.has_accepted_legal
            ? 'Please review and accept our Terms of Service and Privacy Policy to continue using JoshAtticusID.'
            : 'We have updated our Terms of Service or Privacy Policy. Please review and acknowledge the updates.';
          showLegalModal = true;
        }
      }

      await Promise.all([loadSecurity(), loadApps()]);
    } finally {
      loading = false;
    }
  }

  async function loadSecurity() {
    const res = await apiFetch('/account/security');
    if (res.ok) {
      const data = await res.json();
      sessions = data.sessions || [];
      loginHistory = data.loginHistory || [];
      securityScore = data.securityScore || 0;
      scoreReasons = data.scoreReasons || [];
      allowLegacySignin = data.allowLegacySignin ?? true;
    }
  }

  async function loadApps() {
    const res = await apiFetch('/account/authorized-apps');
    if (res.ok) {
      const data = await res.json();
      authorizedApps = data.apps || [];
    }
  }

  async function handleAvatarChange(e: Event) {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    uploadingAvatar = true;
    try {
      const form = new FormData();
      form.append('file', file);
      const res = await apiFetch('/account/profile-picture', { method: 'POST', body: form });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        user.profile_picture = data.filename || user.profile_picture;
        notify('Updated', 'Profile picture updated successfully.');
      } else {
        notify('Upload failed', data.message || 'Could not upload profile picture.');
      }
    } finally {
      uploadingAvatar = false;
      input.value = '';
    }
  }

  async function saveProfile(e: SubmitEvent) {
    e.preventDefault();
    savingProfile = true;
    try {
      const res = await apiFetch('/account/update-profile', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ full_name: editName.trim(), dob: editDob })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        user.full_name = editName.trim();
        user.dob = editDob;
        editingProfile = false;
        notify('Saved', 'Your profile details have been updated.');
      } else {
        notify('Error', data.message || 'Could not update profile.');
      }
    } finally {
      savingProfile = false;
    }
  }

  function openPasswordDialog() {
    pwStep = 'reauth';
    oldPassword = '';
    newPassword = '';
    confirmPassword = '';
    pwError = '';
    pwDialogOpen = true;
  }

  async function verifyCurrentPassword(e: SubmitEvent) {
    e.preventDefault();
    pwError = '';
    if (!oldPassword) {
      pwError = 'Please enter your current password.';
      return;
    }
    pwLoading = true;
    try {
      const res = await fetch('/account/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: user.email, password: oldPassword })
      });
      if (res.ok) {
        pwStep = 'change';
      } else {
        const data = await res.json().catch(() => ({}));
        pwError = data.message || 'Incorrect password. Please try again.';
      }
    } catch {
      pwError = 'Network error. Please try again.';
    } finally {
      pwLoading = false;
    }
  }

  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    pwError = '';
    if (newPassword !== confirmPassword) {
      pwError = 'New passwords do not match.';
      return;
    }
    pwLoading = true;
    try {
      const res = await apiFetch('/account/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ old_password: oldPassword, new_password: newPassword })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        pwDialogOpen = false;
        oldPassword = '';
        newPassword = '';
        confirmPassword = '';
        notify('Password updated', 'Your password has been changed and other sessions were signed out.');
        await loadSecurity();
      } else {
        pwError = data.message || 'Could not change password.';
      }
    } finally {
      pwLoading = false;
    }
  }

  async function endSession(sessionId: string) {
    const res = await apiFetch('/account/end-session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId })
    });
    if (res.ok) {
      await loadSecurity();
    }
  }

  async function toggleLegacy() {
    const nextVal = !allowLegacySignin;
    const res = await apiFetch('/account/security/toggle-legacy-signin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ allow_legacy_signin: nextVal })
    });
    if (res.ok) {
      allowLegacySignin = nextVal;
    }
  }

  async function revokeApp(appId: string) {
    const res = await apiFetch('/account/revoke-app', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ app_id: appId })
    });
    if (res.ok) {
      authorizedApps = authorizedApps.filter((a) => a.id !== appId);
    }
  }

  async function acceptLegal() {
    const res = await apiFetch('/account/accept-legal', { method: 'POST' });
    if (res.ok) {
      showLegalModal = false;
    }
  }

  onMount(() => {
    document.title = 'Dashboard - JoshAtticusID';
    loadAll();
  });

  function avatarSrc(): string {
    return user.profile_picture
      ? `/static/uploads/${user.profile_picture}`
      : '/static/uploads/default.png';
  }
</script>

<div class="layout">
  <!-- Mobile Top Bar -->
  <header class="mobile-bar">
    <button class="icon-btn" onclick={() => (mobileMenuOpen = !mobileMenuOpen)} aria-label="Menu">
      <span class="material-symbols-rounded">menu</span>
    </button>
    <span class="wordmark mobile-title">JoshAtticusID</span>
    <TopActions
      fullName={user.full_name}
      email={user.email}
      profilePicture={user.profile_picture}
      showManageAccount={false}
    />
  </header>

  <!-- Mobile Scrim -->
  <div
    class="mobile-scrim"
    class:open={mobileMenuOpen}
    role="presentation"
    onclick={() => (mobileMenuOpen = false)}
  ></div>

  <!-- Navigation Rail / Drawer -->
  <aside class="sidebar" class:open={mobileMenuOpen}>
    <div class="sidebar-header">
      <img src="/static/dist/logo.svg" alt="JoshAtticusID" class="logo-img" />
      <span class="wordmark">JoshAtticusID</span>
    </div>

    <nav class="nav-list">
      <button
        class="nav-item"
        class:active={activeTab === 'overview'}
        onclick={() => {
          activeTab = 'overview';
          mobileMenuOpen = false;
        }}
      >
        <span class="material-symbols-rounded" class:filled={activeTab === 'overview'}>home</span>
        <span>Overview</span>
      </button>

      <button
        class="nav-item"
        class:active={activeTab === 'personal'}
        onclick={() => {
          activeTab = 'personal';
          mobileMenuOpen = false;
        }}
      >
        <span class="material-symbols-rounded" class:filled={activeTab === 'personal'}>person</span>
        <span>Personal Info</span>
      </button>

      <button
        class="nav-item"
        class:active={activeTab === 'security'}
        onclick={() => {
          activeTab = 'security';
          mobileMenuOpen = false;
        }}
      >
        <span class="material-symbols-rounded" class:filled={activeTab === 'security'}>security</span>
        <span>Security</span>
      </button>

      <button
        class="nav-item"
        class:active={activeTab === 'apps'}
        onclick={() => {
          activeTab = 'apps';
          mobileMenuOpen = false;
        }}
      >
        <span class="material-symbols-rounded" class:filled={activeTab === 'apps'}>apps</span>
        <span>Connected Apps</span>
      </button>

      <div class="nav-divider"></div>

      <button class="nav-item" onclick={() => router.navigate('/developer')}>
        <span class="material-symbols-rounded">code</span>
        <span>Developer Portal</span>
      </button>

      {#if isAdmin}
        <button class="nav-item" onclick={() => router.navigate('/admin')}>
          <span class="material-symbols-rounded">admin_panel_settings</span>
          <span>Admin Panel</span>
        </button>
      {/if}
    </nav>

    <div class="sidebar-footer">
      <div class="legal-links">
        <a href="/legal" onclick={(e) => { e.preventDefault(); router.navigate('/legal'); }}>Legal</a>
        <span>·</span>
        <a href="/privacy" onclick={(e) => { e.preventDefault(); router.navigate('/privacy'); }}>Privacy</a>
        <span>·</span>
        <a href="/terms" onclick={(e) => { e.preventDefault(); router.navigate('/terms'); }}>Terms</a>
      </div>
    </div>
  </aside>

  <!-- Main Content -->
  <main class="content">
    <div class="desktop-top-actions">
      <TopActions
        fullName={user.full_name}
        email={user.email}
        profilePicture={user.profile_picture}
        showManageAccount={false}
      />
    </div>
    {#if loading}
      <div class="center-loading">
        <Spinner size={36} />
      </div>
    {:else}
      {#key activeTab}
        <div in:fade={{ duration: 150 }}>
          {#if activeTab === 'overview'}
      <div class="hero-card">
        <div class="avatar-wrap">
          <img class="hero-avatar" src={avatarSrc()} alt={user.full_name} />
          <input
            bind:this={fileInput}
            type="file"
            accept="image/*"
            hidden
            onchange={handleAvatarChange}
          />
          <button
            class="avatar-edit-btn"
            onclick={() => fileInput?.click()}
            disabled={uploadingAvatar}
            title="Change profile picture"
          >
            <span class="material-symbols-rounded" style="font-size: 18px;">photo_camera</span>
          </button>
        </div>
        <div>
          <h1>Welcome, {user.full_name}</h1>
          <p class="muted">{user.email}</p>
        </div>
      </div>

      <div class="grid-cards">
        <div class="card">
          <div class="card-head">
            <span class="material-symbols-rounded card-icon">shield</span>
            <h3>Security Score</h3>
          </div>
          <div class="score-value">{securityScore}<span class="score-max">/10</span></div>
          <p class="muted">
            {sessions.length} active {sessions.length === 1 ? 'session' : 'sessions'}
          </p>
          <Button variant="tonal" onclick={() => (activeTab = 'security')}>Review security</Button>
        </div>

        <div class="card">
          <div class="card-head">
            <span class="material-symbols-rounded card-icon">apps</span>
            <h3>Connected Apps</h3>
          </div>
          <div class="score-value">{authorizedApps.length}</div>
          <p class="muted">Third-party apps with access to your ID</p>
          <Button variant="tonal" onclick={() => (activeTab = 'apps')}>Manage apps</Button>
        </div>
      </div>
    {:else if activeTab === 'personal'}
      <h1 class="page-title">Personal Info</h1>

      <div class="card form-card" style="margin-bottom: 20px;">
        <div class="avatar-row">
          <div class="avatar-row-left">
            <img class="personal-avatar" src={avatarSrc()} alt={user.full_name} />
            <div>
              <h3 style="margin: 0 0 4px;">Profile Picture</h3>
              <p class="muted" style="margin: 0;">A profile picture helps personalize your account.</p>
            </div>
          </div>
          <input
            bind:this={fileInput}
            type="file"
            accept="image/*"
            hidden
            onchange={handleAvatarChange}
          />
          <Button variant="tonal" loading={uploadingAvatar} onclick={() => fileInput?.click()}>
            Change photo
          </Button>
        </div>
      </div>

      <div class="card form-card">
        <div class="section-head">
          <h3>Profile Details</h3>
          {#if !editingProfile}
            <Button
              variant="tonal"
              onclick={() => {
                editName = user.full_name || '';
                editDob = user.dob || '';
                editingProfile = true;
              }}
            >
              <span class="material-symbols-rounded" style="font-size: 18px;">edit</span>
              Edit
            </Button>
          {/if}
        </div>

        {#if editingProfile}
          <form onsubmit={saveProfile} class="stack-form">
            <TextField id="fullName" label="Full Name" bind:value={editName} required />
            <TextField id="dob" label="Date of Birth" type="date" bind:value={editDob} required />
            <TextField id="emailReadonly" label="Email" value={user.email} disabled />
            <div class="form-actions">
              <Button variant="tonal" onclick={() => (editingProfile = false)}>Cancel</Button>
              <Button type="submit" loading={savingProfile}>Save</Button>
            </div>
          </form>
        {:else}
          <div class="info-list">
            <div class="info-row">
              <span class="info-label">Full Name</span>
              <span class="info-value">{user.full_name}</span>
            </div>
            <div class="info-row">
              <span class="info-label">Date of Birth</span>
              <span class="info-value">{formatDate(user.dob)}</span>
            </div>
            <div class="info-row">
              <span class="info-label">Email</span>
              <span class="info-value">{user.email}</span>
            </div>
          </div>
        {/if}
      </div>
    {:else if activeTab === 'security'}
      <h1 class="page-title">Security</h1>

      <div class="grid-cards">
        <div class="card">
          <h3>Password</h3>
          <p class="muted">
            Choose a strong password and don't reuse it for other accounts. Changing your password will sign out other sessions.
          </p>
          <Button variant="tonal" onclick={openPasswordDialog}>
            <span class="material-symbols-rounded" style="font-size: 18px;">key</span>
            Change password
          </Button>
        </div>

        <div class="card">
          <h3>Legacy Device Sign-in</h3>
          <p class="muted">
            Allow signing in on older browsers that don't support modern JavaScript.
          </p>
          <div class="toggle-row">
            <span>{allowLegacySignin ? 'Enabled' : 'Disabled'}</span>
            <Button variant={allowLegacySignin ? 'tonal' : 'filled'} onclick={toggleLegacy}>
              {allowLegacySignin ? 'Disable' : 'Enable'}
            </Button>
          </div>
          {#if scoreReasons.length > 0}
            <h4 style="margin-top: 24px;">Recommendations</h4>
            <ul class="reason-list">
              {#each scoreReasons as r}
                <li>
                  {#if typeof r === 'string'}
                    {r}
                  {:else}
                    <strong>{r.reason}</strong>{#if r.recommendation} — {r.recommendation}{/if}
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      </div>

      <div class="card" style="margin-top: 20px;">
        <h3>Active Sessions</h3>
        <div class="item-list">
          {#each sessions as s}
            <div class="list-row">
              <div>
                <strong>{parseDevice(s.deviceName)}</strong>
                {#if s.current}<span class="pill-tag">Current</span>{/if}
                <div class="muted small">Last active: {formatDateTime(s.lastActive)}</div>
              </div>
              {#if !s.current}
                <Button variant="danger" onclick={() => endSession(s.id)}>Sign out</Button>
              {/if}
            </div>
          {/each}
        </div>
      </div>

      <div class="card" style="margin-top: 20px;">
        <h3>Recent Login Activity</h3>
        <div class="item-list">
          {#each loginHistory as h}
            <div class="list-row">
              <div>
                <strong>{parseDevice(h.deviceName)}</strong>
                <div class="muted small">{formatDateTime(h.timestamp)}</div>
              </div>
              <span class="pill-tag">{h.action || 'login'}</span>
            </div>
          {/each}
        </div>
      </div>
    {:else if activeTab === 'apps'}
      <h1 class="page-title">Connected Apps</h1>
      {#if authorizedApps.length === 0}
        <div class="card empty-card">
          <span class="material-symbols-rounded" style="font-size: 40px; opacity: 0.5;">apps</span>
          <p class="muted">You haven't authorized any applications yet.</p>
        </div>
      {:else}
        <div class="item-list">
          {#each authorizedApps as app}
            <div class="card app-row">
              <div>
                <div class="app-name">
                  <strong>{app.name}</strong>
                  {#if app.verified}<VerifiedBadge />{/if}
                </div>
                <div class="muted small">
                  Authorized {formatDate(app.created_at)} · Last used {formatDate(app.last_used)}
                </div>
                <div class="scope-chips">
                  {#each app.scopes as sc}
                    <span class="pill-tag">{sc}</span>
                  {/each}
                </div>
              </div>
              <Button variant="danger" onclick={() => revokeApp(app.id)}>Revoke</Button>
            </div>
          {/each}
        </div>
      {/if}
    {/if}
        </div>
      {/key}
    {/if}
  </main>
</div>

<Dialog open={showLegalModal} title="Legal Terms">
  <p>{legalMessage}</p>
  <p>
    Review our
    <a href="/terms" onclick={(e) => { e.preventDefault(); router.navigate('/terms'); }}>Terms of Service</a>
    and
    <a href="/privacy" onclick={(e) => { e.preventDefault(); router.navigate('/privacy'); }}>Privacy Policy</a>.
  </p>
  {#snippet actions()}
    <Button onclick={acceptLegal}>I Agree</Button>
  {/snippet}
</Dialog>

<Dialog
  open={pwDialogOpen}
  title={pwStep === 'reauth' ? "Verify it's you" : 'Create new password'}
  onclose={() => (pwDialogOpen = false)}
>
  {#if pwStep === 'reauth'}
    <p style="margin-top: 0;">To continue, please sign in again with your current password for <strong>{user.email}</strong>.</p>
    <form onsubmit={verifyCurrentPassword} class="stack-form">
      <TextField
        id="reauthPw"
        label="Current Password"
        type="password"
        bind:value={oldPassword}
        error={pwError}
        required
      />
      <div class="form-actions">
        <Button variant="tonal" onclick={() => (pwDialogOpen = false)}>Cancel</Button>
        <Button type="submit" loading={pwLoading}>Continue</Button>
      </div>
    </form>
  {:else}
    <p style="margin-top: 0;">Choose a strong new password for your JoshAtticusID.</p>
    <form onsubmit={changePassword} class="stack-form">
      <TextField id="newPw" label="New Password" type="password" bind:value={newPassword} required />
      <TextField
        id="confirmPw"
        label="Confirm New Password"
        type="password"
        bind:value={confirmPassword}
        error={pwError}
        required
      />
      <div class="form-actions">
        <Button variant="tonal" onclick={() => (pwDialogOpen = false)}>Cancel</Button>
        <Button type="submit" loading={pwLoading}>Change password</Button>
      </div>
    </form>
  {/if}
</Dialog>

<Dialog open={noticeOpen} title={noticeTitle} onclose={() => (noticeOpen = false)}>
  <p>{noticeMessage}</p>
  {#snippet actions()}
    <Button onclick={() => (noticeOpen = false)}>OK</Button>
  {/snippet}
</Dialog>

<style>
  .layout {
    display: flex;
    min-height: 100vh;
    background-color: var(--md-sys-color-surface);
  }

  .mobile-bar,
  .mobile-scrim {
    display: none;
  }

  .sidebar {
    width: 272px;
    background-color: var(--md-sys-color-surface-container-low);
    border-right: 1px solid rgba(196, 198, 208, 0.08);
    padding: 24px 16px;
    display: flex;
    flex-direction: column;
    position: sticky;
    top: 0;
    height: 100vh;
    flex-shrink: 0;
  }

  .sidebar-header {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 12px 24px;
    font-size: 17px;
    font-weight: 700;
  }

  .logo-img {
    width: 26px;
    height: 26px;
    display: block;
  }

  .nav-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    flex: 1;
  }

  .nav-item {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 12px 16px;
    border: none;
    border-radius: var(--md-sys-shape-corner-full);
    background: transparent;
    color: var(--md-sys-color-on-surface-variant);
    font-family: var(--md-sys-typescale-font);
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    text-align: left;
    transition: background-color 0.2s, color 0.2s, border-radius 0.2s var(--md-sys-motion-spring-fast);
  }

  .nav-item:hover {
    background-color: rgba(226, 226, 233, 0.08);
    color: var(--md-sys-color-on-surface);
  }

  .nav-item.active {
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
  }

  .nav-item:active {
    border-radius: 14px;
  }

  .danger-nav {
    color: var(--md-sys-color-error);
  }

  .nav-divider {
    height: 1px;
    background: rgba(196, 198, 208, 0.1);
    margin: 12px 12px;
  }

  .sidebar-footer {
    padding-top: 12px;
    border-top: 1px solid rgba(196, 198, 208, 0.08);
  }

  .legal-links {
    display: flex;
    gap: 8px;
    justify-content: center;
    font-size: 12px;
    color: var(--md-sys-color-outline);
    margin-top: 12px;
  }

  .content {
    flex: 1;
    padding: 20px 44px 44px;
    max-width: 1040px;
    width: 100%;
    margin: 0 auto;
  }

  .desktop-top-actions {
    display: flex;
    justify-content: flex-end;
    margin-bottom: 16px;
  }

  .center-loading {
    display: flex;
    justify-content: center;
    padding: 80px 0;
  }

  .hero-card {
    display: flex;
    align-items: center;
    gap: 24px;
    padding: 32px;
    border-radius: var(--md-sys-shape-corner-extra-large);
    background: linear-gradient(
      135deg,
      var(--md-sys-color-surface-container-high),
      var(--md-sys-color-surface-container)
    );
    border: 1px solid rgba(196, 198, 208, 0.1);
    margin-bottom: 24px;
  }

  .avatar-wrap {
    position: relative;
    flex-shrink: 0;
  }

  .hero-avatar {
    width: 84px;
    height: 84px;
    border-radius: var(--md-sys-shape-corner-full);
    object-fit: cover;
    border: 3px solid var(--md-sys-color-primary);
  }

  .avatar-edit-btn {
    position: absolute;
    bottom: -2px;
    right: -2px;
    width: 32px;
    height: 32px;
    border-radius: 50%;
    border: none;
    background-color: var(--md-sys-color-primary);
    color: var(--md-sys-color-on-primary);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .hero-card h1,
  .page-title {
    margin: 0 0 6px;
    font-size: 30px;
    font-weight: 600;
    letter-spacing: -0.025em;
  }

  .page-title {
    margin-bottom: 24px;
  }

  .grid-cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 20px;
  }

  .card {
    background-color: var(--md-sys-color-surface-container);
    border-radius: var(--md-sys-shape-corner-large);
    border: 1px solid rgba(196, 198, 208, 0.08);
    padding: 24px;
    transition: border-color 0.2s var(--md-sys-motion-emphasized), background-color 0.2s var(--md-sys-motion-emphasized);
  }

  .card:hover {
    border-color: rgba(196, 198, 208, 0.14);
  }

  .card h3 {
    margin: 0 0 14px;
    font-size: 18px;
    font-weight: 600;
  }

  .card-head {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 8px;
  }

  .card-head h3 {
    margin: 0;
  }

  .card-icon {
    color: var(--md-sys-color-primary);
  }

  .score-value {
    font-size: 40px;
    font-weight: 700;
    letter-spacing: -0.03em;
    color: var(--md-sys-color-primary);
    margin: 8px 0 4px;
  }

  .score-max {
    font-size: 20px;
    color: var(--md-sys-color-on-surface-variant);
  }

  .muted {
    color: var(--md-sys-color-on-surface-variant);
    margin: 0 0 16px;
    font-size: 14px;
  }

  .small {
    font-size: 12px;
    margin: 4px 0 0;
  }

  .form-card {
    max-width: 560px;
  }

  .stack-form {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .form-actions {
    display: flex;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 6px;
  }

  .section-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 16px;
  }

  .section-head h3 {
    margin: 0;
  }

  .info-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .info-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding: 14px 16px;
    border-radius: var(--md-sys-shape-corner-medium);
    background-color: var(--md-sys-color-surface-container-high);
  }

  .info-label {
    font-size: 13px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  .info-value {
    font-size: 15px;
    font-weight: 500;
    color: var(--md-sys-color-on-surface);
  }

  .avatar-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }

  .avatar-row-left {
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .personal-avatar {
    width: 60px;
    height: 60px;
    border-radius: 50%;
    object-fit: cover;
    border: 2px solid var(--md-sys-color-primary);
  }

  .toggle-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 14px 16px;
    border-radius: var(--md-sys-shape-corner-medium);
    background-color: var(--md-sys-color-surface-container-high);
  }

  .reason-list {
    margin: 8px 0 0;
    padding-left: 18px;
    color: var(--md-sys-color-on-surface-variant);
    font-size: 14px;
  }

  .item-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .list-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding: 14px 16px;
    border-radius: var(--md-sys-shape-corner-medium);
    background-color: var(--md-sys-color-surface-container-high);
    transition: background-color 0.18s var(--md-sys-motion-emphasized);
  }

  .list-row:hover {
    background-color: var(--md-sys-color-surface-container-highest);
  }

  .app-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
  }

  .app-name {
    display: flex;
    align-items: center;
    font-size: 16px;
  }

  .scope-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 10px;
  }

  .pill-tag {
    display: inline-block;
    padding: 3px 10px;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
    font-size: 12px;
    font-weight: 600;
    margin-left: 6px;
  }

  .empty-card {
    text-align: center;
    padding: 48px 24px;
  }

  @media (max-width: 820px) {
    .layout {
      flex-direction: column;
    }

    .mobile-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 12px 16px;
      background-color: var(--md-sys-color-surface-container-low);
      border-bottom: 1px solid rgba(196, 198, 208, 0.08);
      position: sticky;
      top: 0;
      z-index: 50;
    }

    .icon-btn {
      background: transparent;
      border: none;
      color: var(--md-sys-color-on-surface);
      cursor: pointer;
      padding: 8px;
      border-radius: 50%;
    }

    .mini-avatar {
      width: 32px;
      height: 32px;
      border-radius: 50%;
      object-fit: cover;
    }

    .mobile-scrim {
      display: block;
      position: fixed;
      inset: 0;
      background: rgba(12, 14, 19, 0.6);
      backdrop-filter: blur(4px);
      -webkit-backdrop-filter: blur(4px);
      opacity: 0;
      pointer-events: none;
      z-index: 55;
      transition: opacity 0.24s var(--md-sys-motion-emphasized);
    }

    .mobile-scrim.open {
      opacity: 1;
      pointer-events: auto;
    }

    .sidebar {
      display: flex;
      position: fixed;
      top: 0;
      bottom: 0;
      left: 0;
      width: min(300px, 82vw);
      height: 100vh;
      border-radius: 0 var(--md-sys-shape-corner-large) var(--md-sys-shape-corner-large) 0;
      box-shadow: 0 12px 36px rgba(0, 0, 0, 0.45);
      z-index: 60;
      transform: translateX(-100%);
      transition: transform 0.28s var(--md-sys-motion-emphasized);
    }

    .sidebar.open {
      transform: translateX(0);
    }

    .desktop-top-actions {
      display: none;
    }

    .content {
      padding: 20px 16px;
    }

    .hero-card {
      flex-direction: column;
      text-align: center;
    }

    .app-row,
    .list-row {
      flex-direction: column;
      align-items: flex-start;
    }
  }
</style>
