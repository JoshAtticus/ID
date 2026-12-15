<script lang="ts">
  import { onMount } from 'svelte';
  import { cubicOut } from 'svelte/easing';
  import { router } from '../lib/router.svelte';
  import { apiFetch, clearToken } from '../lib/api';
  import Button from './Button.svelte';
  import Dialog from './Dialog.svelte';

  function sheetOrPopover(_node: Element) {
    const isMobile = window.innerWidth <= 640;
    if (isMobile) {
      return {
        duration: 280,
        easing: cubicOut,
        css: (t: number) => `transform: translateY(${(1 - t) * 100}%);`
      };
    }
    return {
      duration: 150,
      easing: cubicOut,
      css: (t: number) => `opacity: ${t}; transform: scale(${0.96 + 0.04 * t});`
    };
  }

  type SortMode = 'custom' | 'recent_used' | 'recent_added' | 'name';

  interface LauncherPrefs {
    sort: SortMode;
    pinned: string[];
    order: string[];
  }

  interface Props {
    fullName?: string;
    email?: string;
    profilePicture?: string;
    showManageAccount?: boolean;
  }

  let {
    fullName = '',
    email = '',
    profilePicture = '',
    showManageAccount = true
  }: Props = $props();

  let appsOpen = $state(false);
  let editLauncher = $state(false);
  let profileOpen = $state(false);
  let confirmSignOutOpen = $state(false);
  let signingOut = $state(false);

  let linkedApps = $state<any[]>([]);
  let featuredApps = $state<any[]>([]);
  let launcherLoaded = $state(false);
  let launcherLoading = $state(false);
  let loadedIcons = $state<Record<string, boolean>>({});

  const PREFS_KEY = 'joshatticus_launcher_prefs_v1';
  let prefs = $state<LauncherPrefs>({ sort: 'recent_used', pinned: [], order: [] });
  let dragId = $state<string | null>(null);

  let localName = $state('');
  let localEmail = $state('');
  let localAvatar = $state('');

  let displayName = $derived(fullName || localName);
  let displayEmail = $derived(email || localEmail);
  let avatarSrc = $derived(
    profilePicture || localAvatar
      ? `/static/uploads/${profilePicture || localAvatar}`
      : '/static/uploads/default.png'
  );

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        prefs = {
          sort: parsed.sort || 'recent_used',
          pinned: Array.isArray(parsed.pinned) ? parsed.pinned : [],
          order: Array.isArray(parsed.order) ? parsed.order : []
        };
      }
    } catch {
      // ignore
    }
  }

  function savePrefs() {
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
    } catch {
      // ignore
    }
  }

  function sortApps(list: any[]): any[] {
    const pinnedSet = new Set(prefs.pinned);
    const orderIdx = new Map(prefs.order.map((id, i) => [id, i]));

    const cmp = (a: any, b: any) => {
      const aPin = pinnedSet.has(a.id) ? 0 : 1;
      const bPin = pinnedSet.has(b.id) ? 0 : 1;
      if (aPin !== bPin) return aPin - bPin;

      if (prefs.sort === 'custom') {
        const ai = orderIdx.has(a.id) ? orderIdx.get(a.id)! : 9999;
        const bi = orderIdx.has(b.id) ? orderIdx.get(b.id)! : 9999;
        if (ai !== bi) return ai - bi;
        return (a.name || '').localeCompare(b.name || '');
      }
      if (prefs.sort === 'recent_used') {
        const at = a.last_used ? Date.parse(a.last_used) : 0;
        const bt = b.last_used ? Date.parse(b.last_used) : 0;
        if (bt !== at) return bt - at;
        return (a.name || '').localeCompare(b.name || '');
      }
      if (prefs.sort === 'recent_added') {
        const at = a.created_at ? Date.parse(a.created_at) : 0;
        const bt = b.created_at ? Date.parse(b.created_at) : 0;
        if (bt !== at) return bt - at;
        return (a.name || '').localeCompare(b.name || '');
      }
      return (a.name || '').localeCompare(b.name || '');
    };

    return [...list].sort(cmp);
  }

  let sortedLinked = $derived(sortApps(linkedApps));

  function togglePin(id: string) {
    if (prefs.pinned.includes(id)) {
      prefs.pinned = prefs.pinned.filter((x) => x !== id);
    } else {
      prefs.pinned = [...prefs.pinned, id];
    }
    savePrefs();
  }

  function moveApp(id: string, delta: number) {
    const ids = sortedLinked.map((a) => a.id);
    const idx = ids.indexOf(id);
    const target = idx + delta;
    if (idx < 0 || target < 0 || target >= ids.length) return;
    [ids[idx], ids[target]] = [ids[target], ids[idx]];
    prefs.order = ids;
    prefs.sort = 'custom';
    savePrefs();
  }

  function onDropTile(targetId: string) {
    if (!dragId || dragId === targetId) return;
    const ids = sortedLinked.map((a) => a.id);
    const from = ids.indexOf(dragId);
    const to = ids.indexOf(targetId);
    if (from < 0 || to < 0) return;
    ids.splice(from, 1);
    ids.splice(to, 0, dragId);
    prefs.order = ids;
    prefs.sort = 'custom';
    dragId = null;
    savePrefs();
  }

  function preloadIcons(list: any[]) {
    for (const app of list) {
      if (!app?.icon || loadedIcons[app.icon]) continue;
      const img = new Image();
      img.onload = () => {
        loadedIcons = { ...loadedIcons, [app.icon]: true };
      };
      img.src = app.icon;
      if (img.complete) {
        loadedIcons = { ...loadedIcons, [app.icon]: true };
      }
    }
  }

  async function ensureLauncherLoaded() {
    if (launcherLoaded || launcherLoading) return;
    launcherLoading = true;
    try {
      const res = await apiFetch('/account/launcher-apps');
      if (res.ok) {
        const data = await res.json();
        linkedApps = data.linked || [];
        featuredApps = data.featured || [];
        preloadIcons([...linkedApps, ...featuredApps]);
      }
      launcherLoaded = true;
    } catch {
      // ignore
    } finally {
      launcherLoading = false;
    }
  }

  function toggleApps() {
    profileOpen = false;
    appsOpen = !appsOpen;
    if (!appsOpen) editLauncher = false;
    if (appsOpen) ensureLauncherLoaded();
  }

  function toggleProfile() {
    appsOpen = false;
    editLauncher = false;
    profileOpen = !profileOpen;
  }

  function closePopups() {
    appsOpen = false;
    editLauncher = false;
    profileOpen = false;
  }

  async function confirmSignOut() {
    signingOut = true;
    try {
      await apiFetch('/account/logout', { method: 'POST' }).catch(() => {});
      clearToken();
      confirmSignOutOpen = false;
      router.navigate('/', { replace: true });
    } finally {
      signingOut = false;
    }
  }

  onMount(async () => {
    loadPrefs();
    if (!fullName && !email) {
      const res = await apiFetch('/account/details').catch(() => null);
      if (res && res.ok) {
        const d = await res.json();
        localName = d.full_name || '';
        localEmail = d.email || '';
        localAvatar = d.profile_picture || '';
      }
    }
    // Prefetch launcher apps and icons after initial page load
    setTimeout(() => {
      ensureLauncherLoaded();
    }, 150);
  });
</script>

{#if appsOpen || profileOpen}
  <div class="click-away" role="presentation" onclick={closePopups}></div>
{/if}

<div class="top-actions">
  <!-- Apps Launcher Button -->
  <div class="anchor">
    <button
      class="icon-circle"
      class:active={appsOpen}
      onclick={toggleApps}
      aria-label="JoshAtticus Apps"
      title="Apps"
    >
      <span class="material-symbols-rounded">apps</span>
    </button>

    {#if appsOpen}
      <div class="popup apps-popup" transition:sheetOrPopover>
        <div class="sheet-handle"></div>
        <div class="apps-scroll">
        {#if sortedLinked.length > 0}
          <div class="launcher-header">
            <span class="popup-section-label">Your apps</span>
            <button
              class="mini-icon-btn"
              class:active={editLauncher}
              onclick={() => (editLauncher = !editLauncher)}
              title={editLauncher ? 'Done' : 'Customize & sort'}
            >
              <span class="material-symbols-rounded" style="font-size: 18px;">
                {editLauncher ? 'check' : 'edit'}
              </span>
            </button>
          </div>
        {/if}

        {#if editLauncher && linkedApps.length > 0}
          <div class="sort-bar">
            <label for="launcher-sort">Sort:</label>
            <select
              id="launcher-sort"
              bind:value={prefs.sort}
              onchange={() => savePrefs()}
            >
              <option value="recent_used">Most recently used</option>
              <option value="recent_added">Most recently added</option>
              <option value="name">Name (A–Z)</option>
              <option value="custom">Custom order</option>
            </select>
          </div>
        {/if}

        {#if sortedLinked.length > 0}
          <div class="apps-grid">
            {#each sortedLinked as app, i}
              {#if editLauncher}
                <div
                  class="app-tile editing"
                  role="listitem"
                  draggable="true"
                  ondragstart={() => (dragId = app.id)}
                  ondragover={(e) => e.preventDefault()}
                  ondrop={() => onDropTile(app.id)}
                >
                  <button
                    class="pin-btn"
                    class:pinned={prefs.pinned.includes(app.id)}
                    onclick={() => togglePin(app.id)}
                    title={prefs.pinned.includes(app.id) ? 'Unpin' : 'Pin to top'}
                  >
                    <span class="material-symbols-rounded" style="font-size: 14px;">keep</span>
                  </button>
                  <div class="app-icon-box" class:shimmer={!loadedIcons[app.icon]}>
                    <img
                      src={app.icon}
                      alt={app.name}
                      class="app-icon"
                      class:loaded={loadedIcons[app.icon]}
                      onload={() => (loadedIcons = { ...loadedIcons, [app.icon]: true })}
                    />
                  </div>
                  <span class="app-label" title={app.name}>{app.short_name || app.name}</span>
                  <div class="reorder-btns">
                    <button disabled={i === 0} onclick={() => moveApp(app.id, -1)} aria-label="Move left">
                      <span class="material-symbols-rounded" style="font-size: 14px;">chevron_left</span>
                    </button>
                    <button
                      disabled={i === sortedLinked.length - 1}
                      onclick={() => moveApp(app.id, 1)}
                      aria-label="Move right"
                    >
                      <span class="material-symbols-rounded" style="font-size: 14px;">chevron_right</span>
                    </button>
                  </div>
                </div>
              {:else}
                <a class="app-tile" href={app.url} rel="noopener noreferrer">
                  {#if prefs.pinned.includes(app.id)}
                    <span class="pin-dot" title="Pinned"></span>
                  {/if}
                  <div class="app-icon-box" class:shimmer={!loadedIcons[app.icon]}>
                    <img
                      src={app.icon}
                      alt={app.name}
                      class="app-icon"
                      class:loaded={loadedIcons[app.icon]}
                      onload={() => (loadedIcons = { ...loadedIcons, [app.icon]: true })}
                    />
                  </div>
                  <span class="app-label" title={app.name}>{app.short_name || app.name}</span>
                </a>
              {/if}
            {/each}
          </div>
        {/if}

        {#if featuredApps.length > 0}
          {#if sortedLinked.length > 0}
            <div class="popup-divider"></div>
          {/if}
          <div class="popup-section-label" style="padding: 4px 8px 10px;">Featured</div>
          <div class="apps-grid">
            {#each featuredApps as app}
              <a class="app-tile" href={app.url} rel="noopener noreferrer">
                <div class="app-icon-box" class:shimmer={!loadedIcons[app.icon]}>
                  <img
                    src={app.icon}
                    alt={app.name}
                    class="app-icon"
                    class:loaded={loadedIcons[app.icon]}
                    onload={() => (loadedIcons = { ...loadedIcons, [app.icon]: true })}
                  />
                </div>
                <span class="app-label" title={app.name}>{app.short_name || app.name}</span>
              </a>
            {/each}
          </div>
        {/if}

        {#if launcherLoading && !launcherLoaded}
          <div class="apps-grid">
            {#each [0, 1, 2] as _}
              <div class="app-tile">
                <div class="icon-skeleton shimmer"></div>
                <div class="label-skeleton shimmer"></div>
              </div>
            {/each}
          </div>
        {:else if sortedLinked.length === 0 && featuredApps.length === 0}
          <div class="empty-launcher">
            <span class="material-symbols-rounded" style="font-size: 32px; opacity: 0.45;">apps</span>
            <p>No verified apps available yet.</p>
          </div>
        {/if}
        </div>
      </div>
    {/if}
  </div>

  <!-- Profile Button -->
  <div class="anchor">
    <button
      class="avatar-btn"
      class:active={profileOpen}
      onclick={toggleProfile}
      aria-label="Account menu"
      title={displayEmail || 'Account'}
    >
      <img src={avatarSrc} alt={displayName || 'Profile'} />
    </button>

    {#if profileOpen}
      <div class="popup profile-popup" transition:sheetOrPopover>
        <div class="sheet-handle"></div>
        <div class="profile-top">
          <span class="profile-email">{displayEmail}</span>
          <button class="close-x" onclick={() => (profileOpen = false)} aria-label="Close">
            <span class="material-symbols-rounded" style="font-size: 18px;">close</span>
          </button>
        </div>

        <div class="profile-center">
          <img src={avatarSrc} alt={displayName} class="profile-big-avatar" />
          <div class="profile-greeting">Hi, {displayName || 'there'}!</div>
          <div class="profile-brand">
            <img src="/static/dist/logo.svg" alt="" class="mini-logo" />
            <span class="wordmark">JoshAtticusID</span>
          </div>
        </div>

        <div class="profile-actions">
          {#if showManageAccount}
            <Button
              variant="outlined"
              fullWidth
              onclick={() => {
                profileOpen = false;
                router.navigate('/dashboard');
              }}
            >
              Manage your JoshAtticusID
            </Button>
          {/if}

          <button
            class="subtle-signout"
            onclick={() => {
              profileOpen = false;
              confirmSignOutOpen = true;
            }}
          >
            <span class="material-symbols-rounded" style="font-size: 18px;">logout</span>
            <span>Sign out</span>
          </button>
        </div>
      </div>
    {/if}
  </div>
</div>

<Dialog
  open={confirmSignOutOpen}
  title="Sign out of JoshAtticusID?"
  onclose={() => (confirmSignOutOpen = false)}
>
  <p style="margin: 0;">
    You will be signed out of this device and your active session will be ended.
  </p>
  {#snippet actions()}
    <Button variant="tonal" onclick={() => (confirmSignOutOpen = false)}>Cancel</Button>
    <Button variant="filled" loading={signingOut} onclick={confirmSignOut}>Sign out</Button>
  {/snippet}
</Dialog>

<style>
  .click-away {
    position: fixed;
    inset: 0;
    z-index: 80;
  }

  .top-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    position: relative;
    z-index: 90;
  }

  .anchor {
    position: relative;
  }

  .icon-circle {
    width: 40px;
    height: 40px;
    border-radius: 50%;
    border: none;
    background: transparent;
    color: var(--md-sys-color-on-surface-variant);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background-color 0.18s, color 0.18s;
  }

  .icon-circle:hover,
  .icon-circle.active {
    background-color: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-on-surface);
  }

  .avatar-btn {
    width: 40px;
    height: 40px;
    padding: 2px;
    border-radius: 50%;
    border: 2px solid transparent;
    background: transparent;
    cursor: pointer;
    transition: border-color 0.18s;
  }

  .avatar-btn:hover,
  .avatar-btn.active {
    border-color: var(--md-sys-color-primary);
  }

  .avatar-btn img {
    width: 100%;
    height: 100%;
    border-radius: 50%;
    object-fit: cover;
    display: block;
  }

  .popup {
    position: absolute;
    top: 50px;
    right: 0;
    background-color: var(--md-sys-color-surface-container-high);
    border: 1px solid rgba(196, 198, 208, 0.12);
    border-radius: var(--md-sys-shape-corner-extra-large);
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.48);
    transform-origin: top right;
    z-index: 95;
  }

  .apps-popup {
    width: 332px;
    max-height: 480px;
    overflow: hidden;
    padding: 0;
  }

  .apps-scroll {
    max-height: 480px;
    overflow-y: auto;
    overflow-x: hidden;
    padding: 16px;
  }

  .launcher-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 6px 10px;
  }

  .popup-section-label {
    font-size: 13px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  .mini-icon-btn {
    width: 32px;
    height: 32px;
    border-radius: 50%;
    border: none;
    background: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-on-surface);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .mini-icon-btn.active {
    background: var(--md-sys-color-primary);
    color: var(--md-sys-color-on-primary);
  }

  .sort-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 0 6px 12px;
    font-size: 12px;
    color: var(--md-sys-color-on-surface-variant);
  }

  .sort-bar select {
    flex: 1;
    padding: 6px 10px;
    border-radius: var(--md-sys-shape-corner-small);
    border: 1px solid var(--md-sys-color-outline-variant);
    background-color: var(--md-sys-color-surface-container);
    color: var(--md-sys-color-on-surface);
    font-family: var(--md-sys-typescale-font);
    font-size: 12px;
  }

  .apps-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 6px;
  }

  .app-tile {
    position: relative;
    min-width: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding: 12px 6px;
    border-radius: var(--md-sys-shape-corner-medium);
    color: var(--md-sys-color-on-surface);
    text-decoration: none;
    transition: background-color 0.16s;
  }

  .app-tile:hover {
    background-color: var(--md-sys-color-surface-container-highest);
    text-decoration: none;
  }

  .app-tile.editing {
    background-color: var(--md-sys-color-surface-container);
    cursor: grab;
  }

  .pin-btn {
    position: absolute;
    top: 4px;
    right: 4px;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    border: none;
    background: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-on-surface-variant);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .pin-btn.pinned {
    background: var(--md-sys-color-primary);
    color: var(--md-sys-color-on-primary);
  }

  .pin-dot {
    position: absolute;
    top: 6px;
    right: 8px;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--md-sys-color-primary);
  }

  .reorder-btns {
    display: flex;
    gap: 4px;
  }

  .reorder-btns button {
    width: 22px;
    height: 22px;
    border-radius: 50%;
    border: none;
    background: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-on-surface);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .reorder-btns button:disabled {
    opacity: 0.3;
    cursor: not-allowed;
  }

  .app-icon-box {
    width: 44px;
    height: 44px;
    border-radius: 12px;
    overflow: hidden;
    background-color: var(--md-sys-color-surface-container-highest);
  }

  .app-icon {
    width: 44px;
    height: 44px;
    border-radius: 12px;
    object-fit: cover;
    display: block;
    opacity: 0;
    transition: opacity 0.22s ease;
  }

  .app-icon.loaded {
    opacity: 1;
  }

  .icon-skeleton {
    width: 44px;
    height: 44px;
    border-radius: 12px;
  }

  .label-skeleton {
    width: 56px;
    height: 10px;
    border-radius: 6px;
    margin-top: 2px;
  }

  .shimmer {
    background: linear-gradient(
      90deg,
      var(--md-sys-color-surface-container) 25%,
      var(--md-sys-color-surface-container-highest) 50%,
      var(--md-sys-color-surface-container) 75%
    );
    background-size: 200% 100%;
    animation: m3Shimmer 1.3s ease-in-out infinite;
  }

  @keyframes m3Shimmer {
    0% {
      background-position: 200% 0;
    }
    100% {
      background-position: -200% 0;
    }
  }

  .app-label {
    font-size: 12px;
    font-weight: 500;
    text-align: center;
    max-width: 84px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .popup-divider {
    height: 1px;
    background: rgba(196, 198, 208, 0.12);
    margin: 12px 4px;
  }

  .empty-launcher {
    text-align: center;
    padding: 28px 12px;
    color: var(--md-sys-color-on-surface-variant);
    font-size: 13px;
  }

  .empty-launcher p {
    margin: 8px 0 0;
  }

  .profile-popup {
    width: 316px;
    padding: 18px 20px 16px;
  }

  .profile-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 14px;
  }

  .profile-email {
    font-size: 13px;
    font-weight: 500;
    color: var(--md-sys-color-on-surface-variant);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .close-x {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    border: none;
    background: transparent;
    color: var(--md-sys-color-on-surface-variant);
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .close-x:hover {
    background-color: var(--md-sys-color-surface-container-highest);
  }

  .profile-center {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    margin-bottom: 20px;
  }

  .profile-big-avatar {
    width: 72px;
    height: 72px;
    border-radius: 50%;
    object-fit: cover;
    border: 2px solid var(--md-sys-color-primary);
    margin-bottom: 12px;
  }

  .profile-greeting {
    font-size: 20px;
    font-weight: 600;
    margin-bottom: 6px;
  }

  .profile-brand {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--md-sys-color-on-surface-variant);
  }

  .mini-logo {
    width: 14px;
    height: 14px;
  }

  .profile-actions {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .subtle-signout {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    width: 100%;
    padding: 10px 16px;
    border-radius: var(--md-sys-shape-corner-full);
    border: none;
    background-color: var(--md-sys-color-surface-container);
    color: var(--md-sys-color-on-surface-variant);
    font-family: var(--md-sys-typescale-font);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.18s, color 0.18s;
  }

  .subtle-signout:hover {
    background-color: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-on-surface);
  }

  .sheet-handle {
    display: none;
  }

  @media (max-width: 640px) {
    .click-away {
      background: rgba(12, 14, 19, 0.58);
      backdrop-filter: blur(4px);
      -webkit-backdrop-filter: blur(4px);
    }

    .sheet-handle {
      display: block;
      width: 36px;
      height: 4px;
      border-radius: 9999px;
      background: var(--md-sys-color-outline-variant);
      margin: 0 auto 14px;
    }

    .popup.apps-popup,
    .popup.profile-popup {
      position: fixed;
      top: auto;
      left: 0;
      right: 0;
      bottom: 0;
      width: 100%;
      max-height: 78vh;
      border-radius: 28px 28px 0 0;
      padding: 12px 20px 28px;
      transform-origin: bottom center;
      will-change: transform;
    }
  }
</style>
