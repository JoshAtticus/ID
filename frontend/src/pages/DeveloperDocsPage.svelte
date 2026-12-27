<script lang="ts">
  import { onMount } from 'svelte';
  import { router } from '../lib/router.svelte';
  import { getToken } from '../lib/api';
  import Button from '../components/Button.svelte';
  import TopActions from '../components/TopActions.svelte';
  import VerifiedBadge from '../components/VerifiedBadge.svelte';
  import { LANGUAGES, type DocLang } from '../lib/docSnippets';

  const BASE = 'https://id.joshattic.us';
  const LANG_STORAGE_KEY = 'joshatticus_docs_lang';

  const sections = [
    { id: 'overview', label: 'Endpoints', icon: 'menu_book' },
    { id: 'creating-app', label: 'Developer Apps', icon: 'add_box' },
    { id: 'verification', label: 'Verification & Featured', icon: 'verified' },
    { id: 'discovery', label: 'Discovery & JWKS', icon: 'public' },
    { id: 'scopes', label: 'Scopes & Claims', icon: 'badge' },
    { id: 'oauth-flow', label: 'OAuth 2.0 & OIDC Flow', icon: 'lock' },
    { id: 'tokens', label: 'Token Management', icon: 'key' },
    { id: 'apps-launcher', label: 'Apps Launcher API', icon: 'apps' },
    { id: 'full-example', label: 'Full Example', icon: 'code' },
    { id: 'errors', label: 'Error Codes', icon: 'shield' }
  ];

  let selectedLang = $state<DocLang>('node');
  let activeSection = $state('overview');
  let loggedIn = $state(false);
  let copiedId = $state<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  function setLang(lang: DocLang) {
    selectedLang = lang;
    try {
      localStorage.setItem(LANG_STORAGE_KEY, lang);
    } catch {}
  }

  function copyText(id: string, text: string) {
    navigator.clipboard?.writeText(text).then(() => {
      copiedId = id;
      if (copyTimer) clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        if (copiedId === id) copiedId = null;
      }, 1800);
    });
  }

  function jumpTo(id: string) {
    activeSection = id;
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      window.history.replaceState({}, '', `/developer/docs#${id}`);
    }
  }

  const SNIPPETS = {
    discoveryResponse: `{
  "issuer": "https://id.joshattic.us",
  "authorization_endpoint": "https://id.joshattic.us/oauth/authorize",
  "token_endpoint": "https://id.joshattic.us/oauth/token",
  "userinfo_endpoint": "https://id.joshattic.us/oauth/userinfo",
  "jwks_uri": "https://id.joshattic.us/oauth/jwks",
  "revocation_endpoint": "https://id.joshattic.us/oauth/token/revoke",
  "introspection_endpoint": "https://id.joshattic.us/oauth/token/introspect",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "scopes_supported": ["name", "dob", "email", "profile_picture", "openid"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "claims_supported": ["sub", "name", "email", "email_verified", "picture", "birthdate"],
  "code_challenge_methods_supported": ["S256"]
}`,
    jwksResponse: `{
  "keys": [
    {
      "kty": "RSA",
      "alg": "RS256",
      "use": "sig",
      "kid": "...",
      "n": "...",
      "e": "AQAB"
    }
  ]
}`,
    authorizeUrl: `https://id.joshattic.us/oauth/authorize
  ?client_id=YOUR_CLIENT_ID
  &redirect_uri=https%3A%2F%2Fyourapp.example%2Fauth%2Fcallback
  &response_type=code
  &scope=openid%20email%20name
  &state=GENERATED_STATE
  &code_challenge=GENERATED_S256_CHALLENGE
  &code_challenge_method=S256`,
    tokenCurl: `curl -X POST https://id.joshattic.us/oauth/token \\
  -u "YOUR_CLIENT_ID:YOUR_CLIENT_SECRET" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "grant_type=authorization_code" \\
  -d "code=AUTHORIZATION_CODE" \\
  -d "redirect_uri=https://yourapp.example/auth/callback" \\
  -d "code_verifier=STORED_CODE_VERIFIER"`,
    tokenResponse: `{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid email name",
  "id_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6Ii4uLiJ9..."
}`,
    userinfoCurl: `curl https://id.joshattic.us/oauth/userinfo \\
  -H "Authorization: Bearer ACCESS_TOKEN"`,
    userinfoResponse: `{
  "sub": "42",
  "name": "Josh",
  "email": "josh@joshattic.us",
  "email_verified": true,
  "birthdate": "2011-02-09",
  "picture": "https://id.joshattic.us/static/uploads/..."
}`,
    introspectCurl: `curl -X POST https://id.joshattic.us/oauth/token/introspect \\
  -u "YOUR_CLIENT_ID:YOUR_CLIENT_SECRET" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "token=ACCESS_TOKEN"`,
    introspectResponse: `// Active
{
  "active": true,
  "scope": "openid email name",
  "client_id": "YOUR_CLIENT_ID",
  "username": "josh@joshattic.us",
  "token_type": "Bearer",
  "sub": "42"
}

// Inactive
{
  "active": false
}`,
    revokeCurl: `curl -X POST https://id.joshattic.us/oauth/token/revoke \\
  -u "YOUR_CLIENT_ID:YOUR_CLIENT_SECRET" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "token=ACCESS_TOKEN" \\
  -d "token_type_hint=access_token"`,
    launcherResponse: `{
  "linked": [
    {
      "id": "joshatticus-id",
      "name": "JoshAtticusID",
      "short_name": "ID",
      "icon": "https://id.joshattic.us/static/joshatticusid.png",
      "url": "https://id.joshattic.us/dashboard",
      "website": "https://id.joshattic.us",
      "signin_url": "https://id.joshattic.us/dashboard",
      "verified": true,
      "featured": false,
      "last_used": null,
      "created_at": null
    },
    {
      "id": "a1b2c3d4",
      "name": "Example App",
      "short_name": "Example",
      "icon": "https://id.joshattic.us/static/uploads/app_icon_....png",
      "url": "https://yourapp.example/auth/joshatticus",
      "website": "https://yourapp.example",
      "signin_url": "https://yourapp.example/auth/joshatticus",
      "verified": true,
      "featured": true,
      "last_used": "2026-12-17T03:14:00+00:00",
      "created_at": "2026-11-01T12:00:00+00:00"
    }
  ],
  "featured": [
    {
      "id": "e5f6g7h8",
      "name": "Another Verified App",
      "short_name": "Another",
      "icon": "https://id.joshattic.us/static/uploads/app_icon_....png",
      "url": "https://another.example/auth/joshatticus",
      "website": "https://another.example",
      "signin_url": "https://another.example/auth/joshatticus",
      "verified": true,
      "featured": true,
      "last_used": null,
      "created_at": null
    }
  ]
}`
  };

  let activeLang = $derived(LANGUAGES.find((l) => l.id === selectedLang) || LANGUAGES[0]);

  onMount(() => {
    document.title = 'Developer Documentation - JoshAtticusID';
    loggedIn = !!getToken();
    try {
      const saved = localStorage.getItem(LANG_STORAGE_KEY) as DocLang | null;
      if (saved && LANGUAGES.some((l) => l.id === saved)) {
        selectedLang = saved;
      }
    } catch {}

    const hash = window.location.hash.replace(/^#/, '');
    if (hash && sections.some((s) => s.id === hash)) {
      activeSection = hash;
      requestAnimationFrame(() => {
        document.getElementById(hash)?.scrollIntoView({ behavior: 'instant', block: 'start' });
      });
    }

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            activeSection = entry.target.id;
            break;
          }
        }
      },
      { rootMargin: '-96px 0px -65% 0px', threshold: 0 }
    );

    for (const s of sections) {
      const el = document.getElementById(s.id);
      if (el) observer.observe(el);
    }

    return () => observer.disconnect();
  });
</script>

{#snippet codeBlock(id: string, lang: string, code: string)}
  <div class="code-block">
    <div class="code-header">
      <span class="code-lang">{lang}</span>
      <button type="button" class="copy-btn" onclick={() => copyText(id, code)}>
        <span class="material-symbols-rounded" style="font-size: 16px;">
          {copiedId === id ? 'check' : 'content_copy'}
        </span>
        <span>{copiedId === id ? 'Copied' : 'Copy'}</span>
      </button>
    </div>
    <pre><code>{code}</code></pre>
  </div>
{/snippet}

<div class="docs-page">
  <header class="top-bar">
    <div class="bar-left">
      <Button variant="tonal" onclick={() => router.navigate('/developer')}>
        <span class="material-symbols-rounded" style="font-size: 18px;">arrow_back</span>
        Developer Portal
      </Button>
      <h1 class="wordmark">Developer Docs</h1>
    </div>
    <div class="bar-right">
      <label class="lang-select-wrap">
        <span class="material-symbols-rounded lang-select-icon">code</span>
        <select
          class="lang-select"
          aria-label="Code example language"
          value={selectedLang}
          onchange={(e) => setLang((e.currentTarget as HTMLSelectElement).value as DocLang)}
        >
          {#each LANGUAGES as lang}
            <option value={lang.id}>{lang.label}</option>
          {/each}
        </select>
        <span class="material-symbols-rounded lang-select-chevron">expand_more</span>
      </label>
      {#if loggedIn}
        <TopActions />
      {:else}
        <Button onclick={() => router.navigate('/')}>Sign in</Button>
      {/if}
    </div>
  </header>

  <nav class="mobile-toc" aria-label="Documentation sections">
    {#each sections as sec}
      <button
        type="button"
        class="mobile-toc-pill"
        class:active={activeSection === sec.id}
        onclick={() => jumpTo(sec.id)}
      >
        {sec.label}
      </button>
    {/each}
  </nav>

  <div class="docs-layout">
    <aside class="toc-sidebar" aria-label="Table of contents">
      <div class="toc-inner">
        <div class="toc-title">On this page</div>
        {#each sections as sec}
          <button
            type="button"
            class="toc-link"
            class:active={activeSection === sec.id}
            onclick={() => jumpTo(sec.id)}
          >
            <span class="material-symbols-rounded toc-icon">{sec.icon}</span>
            <span>{sec.label}</span>
          </button>
        {/each}
      </div>
    </aside>

    <main class="docs-content">
      <section id="overview" class="doc-section">
        <h2>Endpoints</h2>
        <div class="base-url-box">
          <span class="meta-label">Base URL</span>
          <div class="inline-copy-row">
            <code>{BASE}</code>
            <button type="button" class="copy-btn" onclick={() => copyText('base', BASE)}>
              <span class="material-symbols-rounded" style="font-size: 16px;">
                {copiedId === 'base' ? 'check' : 'content_copy'}
              </span>
              <span>{copiedId === 'base' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Purpose</th>
                <th>Method</th>
                <th>Path</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>OIDC Discovery</td>
                <td><span class="method get">GET</span></td>
                <td><code>/.well-known/openid-configuration</code></td>
              </tr>
              <tr>
                <td>OAuth Server Metadata</td>
                <td><span class="method get">GET</span></td>
                <td><code>/.well-known/oauth-authorization-server</code></td>
              </tr>
              <tr>
                <td>JWKS</td>
                <td><span class="method get">GET</span></td>
                <td><code>/oauth/jwks</code></td>
              </tr>
              <tr>
                <td>Authorization</td>
                <td><span class="method get">GET</span></td>
                <td><code>/oauth/authorize</code></td>
              </tr>
              <tr>
                <td>Token Exchange</td>
                <td><span class="method post">POST</span></td>
                <td><code>/oauth/token</code></td>
              </tr>
              <tr>
                <td>UserInfo</td>
                <td><span class="method get">GET</span> <span class="method post">POST</span></td>
                <td><code>/oauth/userinfo</code></td>
              </tr>
              <tr>
                <td>Token Introspection</td>
                <td><span class="method post">POST</span></td>
                <td><code>/oauth/token/introspect</code></td>
              </tr>
              <tr>
                <td>Token Revocation</td>
                <td><span class="method post">POST</span></td>
                <td><code>/oauth/token/revoke</code></td>
              </tr>
              <tr>
                <td>Apps Launcher</td>
                <td><span class="method get">GET</span></td>
                <td><code>/oauth/launcher-apps</code></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section id="creating-app" class="doc-section">
        <h2>Developer Apps</h2>
        <p>
          Create and manage OAuth clients in the
          <a href="/developer" onclick={(e) => { e.preventDefault(); router.navigate('/developer'); }}>Developer Portal</a>.
        </p>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Field</th>
                <th>Required</th>
                <th>Rules</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Name</strong></td>
                <td>Yes</td>
                <td>Shown on the consent screen and Apps Launcher.</td>
              </tr>
              <tr>
                <td><strong>Short Name</strong></td>
                <td>No</td>
                <td>Max 30 chars. Used as the Apps Launcher tile label.</td>
              </tr>
              <tr>
                <td><strong>Redirect URIs</strong></td>
                <td>Yes</td>
                <td>Max 10 full URLs. Exact match required.</td>
              </tr>
              <tr>
                <td><strong>Website URL</strong></td>
                <td>Launcher</td>
                <td>Host must match a registered Redirect URI host.</td>
              </tr>
              <tr>
                <td><strong>Sign-in URL</strong></td>
                <td>Recommended</td>
                <td>Route that starts OAuth sign-in. Opened when clicking the app in the Apps Launcher.</td>
              </tr>
              <tr>
                <td><strong>Icon</strong></td>
                <td>Launcher</td>
                <td>Square PNG under 2 MB, uploaded after creation.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section id="verification" class="doc-section">
        <h2>Verification &amp; Featured Status</h2>
        <div class="two-col">
          <div class="mini-card">
            <h4>Verified <VerifiedBadge /></h4>
            <ul>
              <li>Verified badge on the consent screen.</li>
              <li>Access to <code>GET /oauth/launcher-apps</code>.</li>
              <li>Appears in the Apps Launcher and eligible to be marked <strong>Featured</strong> by an admin.</li>
            </ul>
          </div>
          <div class="mini-card">
            <h4>Apps Launcher Requirements</h4>
            <ul>
              <li>Verified by an admin.</li>
              <li>Square PNG icon under 2 MB.</li>
              <li>Website URL host matches a registered Redirect URI host.</li>
            </ul>
          </div>
        </div>
      </section>

      <section id="discovery" class="doc-section">
        <h2>Discovery &amp; JWKS</h2>
        <h3><code>GET /.well-known/openid-configuration</code></h3>
        <p class="muted">Alias: <code>/.well-known/oauth-authorization-server</code></p>
        {@render codeBlock('discovery', 'JSON', SNIPPETS.discoveryResponse)}

        <h3><code>GET /oauth/jwks</code></h3>
        {@render codeBlock('jwks', 'JSON', SNIPPETS.jwksResponse)}
      </section>

      <section id="scopes" class="doc-section">
        <h2>Scopes &amp; Claims</h2>
        <p>Scopes are space-separated. <code>sub</code> is always returned as a string user ID.</p>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Scope</th>
                <th>Claims</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><code>openid</code></td>
                <td>RS256 <code>id_token</code> with <code>iss</code>, <code>sub</code>, <code>aud</code>, <code>exp</code>, <code>iat</code> only (grants no personal data permissions on its own)</td>
              </tr>
              <tr>
                <td><code>profile</code></td>
                <td>Accepted for OIDC compatibility; grants no permissions on its own</td>
              </tr>
              <tr>
                <td><code>name</code></td>
                <td><code>name</code></td>
              </tr>
              <tr>
                <td><code>email</code></td>
                <td><code>email</code>, <code>email_verified</code></td>
              </tr>
              <tr>
                <td><code>dob</code></td>
                <td><code>birthdate</code> in <code>YYYY-MM-DD</code></td>
              </tr>
              <tr>
                <td><code>profile_picture</code></td>
                <td><code>picture</code> as a full HTTPS URL</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section id="oauth-flow" class="doc-section">
        <h2>OAuth 2.0 &amp; OIDC Flow</h2>

        <h3>1. State &amp; PKCE</h3>
        <p>
          <code>state</code> is required, min 8 chars. PKCE supports <code>S256</code> only with a 43 to 128 char
          <code>code_verifier</code>.
        </p>
        {@render codeBlock(`pkce-${selectedLang}`, activeLang.label, activeLang.pkce)}

        <h3>2. Authorize: <code>GET /oauth/authorize</code></h3>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Param</th>
                <th>Required</th>
                <th>Value</th>
              </tr>
            </thead>
            <tbody>
              <tr><td><code>client_id</code></td><td>Yes</td><td>App Client ID</td></tr>
              <tr><td><code>redirect_uri</code></td><td>Yes</td><td>Exact match to a registered Redirect URI</td></tr>
              <tr><td><code>response_type</code></td><td>Yes</td><td><code>code</code></td></tr>
              <tr><td><code>scope</code></td><td>Yes</td><td>Space-separated scopes</td></tr>
              <tr><td><code>state</code></td><td>Yes</td><td>Min 8 chars</td></tr>
              <tr><td><code>code_challenge</code></td><td>Recommended</td><td>Base64URL SHA-256 of <code>code_verifier</code>, 43 to 128 chars</td></tr>
              <tr><td><code>code_challenge_method</code></td><td>With PKCE</td><td><code>S256</code></td></tr>
            </tbody>
          </table>
        </div>
        {@render codeBlock('auth-url', 'Redirect URL', SNIPPETS.authorizeUrl)}
        <p>Authorization codes expire after 10 minutes and are single-use.</p>

        <h3>3. Token Exchange: <code>POST /oauth/token</code></h3>
        <p>
          <code>application/x-www-form-urlencoded</code> with HTTP Basic Auth or <code>client_id</code> /
          <code>client_secret</code> in the form body. Access tokens expire after 1 hour.
        </p>
        {@render codeBlock('token-curl', 'cURL', SNIPPETS.tokenCurl)}
        {@render codeBlock('token-resp', 'JSON Response', SNIPPETS.tokenResponse)}

        <h3>4. Verify <code>id_token</code></h3>
        {@render codeBlock(`id-token-${selectedLang}`, activeLang.label, activeLang.idTokenVerify)}

        <h3>5. UserInfo: <code>GET</code> / <code>POST /oauth/userinfo</code></h3>
        {@render codeBlock('userinfo-curl', 'cURL', SNIPPETS.userinfoCurl)}
        {@render codeBlock('userinfo-resp', 'JSON Response', SNIPPETS.userinfoResponse)}
      </section>

      <section id="tokens" class="doc-section">
        <h2>Token Management</h2>

        <h3>Introspection: <code>POST /oauth/token/introspect</code></h3>
        <p>Requires client auth. Clients can only introspect tokens issued to them.</p>
        {@render codeBlock('introspect-curl', 'cURL', SNIPPETS.introspectCurl)}
        {@render codeBlock('introspect-resp', 'JSON Response', SNIPPETS.introspectResponse)}

        <h3>Revocation: <code>POST /oauth/token/revoke</code></h3>
        <p>Requires client auth. Returns HTTP <code>200</code> with an empty body.</p>
        {@render codeBlock('revoke-curl', 'cURL', SNIPPETS.revokeCurl)}
      </section>

      <section id="apps-launcher" class="doc-section">
        <h2>Apps Launcher API</h2>
        <p>
          <code>GET /oauth/launcher-apps</code>, alias <code>/account/launcher-apps</code>. CORS enabled with credentials.
        </p>

        <div class="callout info">
          <span class="material-symbols-rounded callout-icon">verified</span>
          <div>
            <div class="callout-title">Verified Apps Only</div>
            <p style="margin-bottom: 0;">
              Authenticate with <code>Authorization: Bearer &lt;access_token&gt;</code>.
            </p>
          </div>
        </div>

        {@render codeBlock(`launcher-${selectedLang}`, activeLang.label, activeLang.launcher)}
        {@render codeBlock('launcher-resp', 'JSON Response', SNIPPETS.launcherResponse)}

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Field</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><code>linked</code></td>
                <td>Eligible apps authorized by the user. Always starts with <code>JoshAtticusID</code>.</td>
              </tr>
              <tr>
                <td><code>featured</code></td>
                <td>Eligible admin-featured apps not already in <code>linked</code>.</td>
              </tr>
              <tr>
                <td><code>short_name</code></td>
                <td>Tile label; fall back to <code>name</code> when null.</td>
              </tr>
              <tr>
                <td><code>url</code></td>
                <td><code>signin_url || website</code>.</td>
              </tr>
              <tr>
                <td><code>last_used</code>, <code>created_at</code></td>
                <td>ISO 8601 timestamps or null.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section id="full-example" class="doc-section">
        <h2>Full Example</h2>
        {@render codeBlock(`full-${selectedLang}`, activeLang.framework, activeLang.full)}
      </section>

      <section id="errors" class="doc-section">
        <h2>Error Codes</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Error</th>
                <th>HTTP</th>
                <th>Cause</th>
              </tr>
            </thead>
            <tbody>
              <tr><td><code>invalid_request</code></td><td>400</td><td>Missing or short <code>state</code>, invalid PKCE, or missing params.</td></tr>
              <tr><td><code>invalid_client</code></td><td>400 / 401</td><td>Unknown <code>client_id</code> or invalid <code>client_secret</code>.</td></tr>
              <tr><td><code>unauthorized_client</code></td><td>400 / 403</td><td>Application is banned.</td></tr>
              <tr><td><code>invalid_redirect_uri</code></td><td>400</td><td><code>redirect_uri</code> does not match a registered URI.</td></tr>
              <tr><td><code>invalid_scope</code></td><td>400</td><td>Unsupported scope requested.</td></tr>
              <tr><td><code>invalid_grant</code></td><td>400</td><td>PKCE <code>code_verifier</code> mismatch.</td></tr>
              <tr><td><code>invalid_token</code></td><td>401</td><td>Missing, revoked, or expired access token.</td></tr>
              <tr><td><code>access_denied</code></td><td>403</td><td>User denied consent or legacy sign-in disabled on account.</td></tr>
              <tr><td><code>unverified_client</code></td><td>403</td><td>Unverified app called <code>/oauth/launcher-apps</code>.</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </main>
  </div>
</div>

<style>
  .docs-page {
    max-width: 1200px;
    margin: 0 auto;
    padding: 28px 24px 80px;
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

  .bar-left h1 {
    margin: 0;
    font-size: 24px;
  }

  .lang-select-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
    background-color: var(--md-sys-color-surface-container);
    border: 1px solid rgba(196, 198, 208, 0.16);
    border-radius: var(--md-sys-shape-corner-full);
    padding: 0 12px;
    transition: border-color 0.16s, background-color 0.16s;
  }

  .lang-select-wrap:hover,
  .lang-select-wrap:focus-within {
    border-color: var(--md-sys-color-primary);
    background-color: var(--md-sys-color-surface-container-high);
  }

  .lang-select-icon,
  .lang-select-chevron {
    font-size: 18px;
    color: var(--md-sys-color-on-surface-variant);
    pointer-events: none;
  }

  .lang-select {
    appearance: none;
    -webkit-appearance: none;
    border: none;
    background: transparent;
    color: var(--md-sys-color-on-surface);
    font-family: var(--md-sys-typescale-font);
    font-size: 13.5px;
    font-weight: 600;
    padding: 8px 6px;
    cursor: pointer;
    outline: none;
  }

  .lang-select option {
    background-color: var(--md-sys-color-surface-container-high);
    color: var(--md-sys-color-on-surface);
  }

  .mobile-toc {
    display: none;
    gap: 8px;
    overflow-x: auto;
    padding-bottom: 12px;
    margin-bottom: 16px;
    scrollbar-width: thin;
  }

  .mobile-toc-pill {
    flex: 0 0 auto;
    padding: 8px 14px;
    border-radius: var(--md-sys-shape-corner-full);
    border: 1px solid rgba(196, 198, 208, 0.14);
    background-color: var(--md-sys-color-surface-container);
    color: var(--md-sys-color-on-surface-variant);
    font-family: var(--md-sys-typescale-font);
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }

  .mobile-toc-pill.active {
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
    border-color: transparent;
    font-weight: 600;
  }

  .docs-layout {
    display: grid;
    grid-template-columns: 236px minmax(0, 1fr);
    gap: 32px;
    align-items: start;
  }

  .toc-sidebar {
    position: sticky;
    top: 24px;
  }

  .toc-inner {
    background-color: var(--md-sys-color-surface-container-low);
    border: 1px solid rgba(196, 198, 208, 0.08);
    border-radius: var(--md-sys-shape-corner-large);
    padding: 14px 10px;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .toc-title {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--md-sys-color-on-surface-variant);
    padding: 4px 12px 8px;
  }

  .toc-link {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 8px 12px;
    border: none;
    border-radius: var(--md-sys-shape-corner-full);
    background: transparent;
    color: var(--md-sys-color-on-surface-variant);
    font-family: var(--md-sys-typescale-font);
    font-size: 13px;
    font-weight: 500;
    text-align: left;
    cursor: pointer;
    transition: background-color 0.16s, color 0.16s;
  }

  .toc-link:hover {
    background-color: rgba(168, 199, 250, 0.08);
    color: var(--md-sys-color-on-surface);
  }

  .toc-link.active {
    background-color: var(--md-sys-color-secondary-container);
    color: var(--md-sys-color-on-secondary-container);
    font-weight: 600;
  }

  .toc-icon {
    font-size: 18px;
    flex-shrink: 0;
  }

  .docs-content {
    display: flex;
    flex-direction: column;
    gap: 36px;
    min-width: 0;
  }

  .doc-section {
    scroll-margin-top: 24px;
  }

  .doc-section h2 {
    margin: 0 0 12px;
    font-size: 23px;
    font-weight: 700;
    letter-spacing: -0.02em;
    padding-bottom: 8px;
    border-bottom: 1px solid rgba(196, 198, 208, 0.1);
  }

  .doc-section h3 {
    margin: 20px 0 8px;
    font-size: 16px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface);
  }

  .doc-section p,
  .doc-section li {
    color: var(--md-sys-color-on-surface-variant);
    font-size: 14px;
    line-height: 1.6;
  }

  .doc-section ul {
    padding-left: 18px;
    margin: 6px 0 12px;
  }

  .doc-section li {
    margin-bottom: 5px;
  }

  .base-url-box {
    margin-bottom: 14px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .meta-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  .inline-copy-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 12px 8px 14px;
    border-radius: var(--md-sys-shape-corner-medium);
    background-color: var(--md-sys-color-surface-container-lowest);
    border: 1px solid rgba(196, 198, 208, 0.1);
  }

  .inline-copy-row code {
    background: transparent;
    padding: 0;
    font-size: 14px;
  }

  code {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 13px;
    padding: 2px 6px;
    border-radius: 6px;
    background-color: var(--md-sys-color-surface-container-highest);
    color: var(--md-sys-color-primary);
  }

  .code-block {
    margin: 10px 0 14px;
    border-radius: var(--md-sys-shape-corner-medium);
    background-color: var(--md-sys-color-surface-container-lowest);
    border: 1px solid rgba(196, 198, 208, 0.1);
    overflow: hidden;
  }

  .code-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 7px 14px;
    background-color: var(--md-sys-color-surface-container);
    border-bottom: 1px solid rgba(196, 198, 208, 0.08);
  }

  .code-lang {
    font-size: 12px;
    font-weight: 600;
    color: var(--md-sys-color-on-surface-variant);
  }

  .copy-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    border: none;
    border-radius: var(--md-sys-shape-corner-full);
    background-color: rgba(168, 199, 250, 0.12);
    color: var(--md-sys-color-primary);
    font-family: var(--md-sys-typescale-font);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.15s;
  }

  .copy-btn:hover {
    background-color: rgba(168, 199, 250, 0.22);
  }

  .code-block pre {
    margin: 0;
    padding: 14px 16px;
    max-height: 420px;
    overflow: auto;
    line-height: 1.5;
    scrollbar-width: thin;
    scrollbar-color: rgba(196, 198, 208, 0.25) transparent;
  }

  .code-block pre code {
    background: transparent;
    padding: 0;
    color: #dbe4ff;
    font-size: 13px;
  }

  .table-wrap {
    overflow-x: auto;
    margin: 10px 0 16px;
    border-radius: var(--md-sys-shape-corner-medium);
    border: 1px solid rgba(196, 198, 208, 0.1);
    background-color: var(--md-sys-color-surface-container);
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13.5px;
  }

  th,
  td {
    text-align: left;
    padding: 10px 14px;
    border-bottom: 1px solid rgba(196, 198, 208, 0.08);
    vertical-align: top;
  }

  tbody tr:last-child td {
    border-bottom: none;
  }

  th {
    font-size: 11.5px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--md-sys-color-on-surface-variant);
    background-color: var(--md-sys-color-surface-container-high);
  }

  td {
    color: var(--md-sys-color-on-surface-variant);
    line-height: 1.5;
  }

  td strong {
    color: var(--md-sys-color-on-surface);
  }

  .method {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px;
    font-weight: 700;
  }

  .method.get {
    background-color: rgba(141, 216, 154, 0.16);
    color: var(--md-sys-color-success);
  }

  .method.post {
    background-color: rgba(168, 199, 250, 0.18);
    color: var(--md-sys-color-primary);
  }

  .two-col {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
    margin: 10px 0;
  }

  .mini-card {
    background-color: var(--md-sys-color-surface-container);
    border: 1px solid rgba(196, 198, 208, 0.08);
    border-radius: var(--md-sys-shape-corner-large);
    padding: 18px;
  }

  .mini-card h4 {
    margin: 0 0 8px;
    font-size: 15px;
    color: var(--md-sys-color-on-surface);
  }

  .mini-card ul {
    margin: 0;
    padding-left: 18px;
  }

  .callout {
    display: flex;
    gap: 12px;
    padding: 14px 16px;
    border-radius: var(--md-sys-shape-corner-large);
    margin: 14px 0;
    align-items: flex-start;
  }

  .callout.info {
    background-color: rgba(168, 199, 250, 0.09);
    border: 1px solid rgba(168, 199, 250, 0.22);
  }

  .callout-icon {
    font-size: 20px;
    margin-top: 2px;
    flex-shrink: 0;
    color: var(--md-sys-color-primary);
  }

  .callout-title {
    color: var(--md-sys-color-on-surface);
    font-weight: 700;
    margin-bottom: 4px;
  }

  .callout p {
    margin: 4px 0;
  }

  .muted {
    color: var(--md-sys-color-on-surface-variant);
    font-size: 13px;
  }

  @media (max-width: 900px) {
    .docs-layout {
      grid-template-columns: 1fr;
    }

    .toc-sidebar {
      display: none;
    }

    .mobile-toc {
      display: flex;
    }

    .two-col {
      grid-template-columns: 1fr;
    }
  }
</style>
