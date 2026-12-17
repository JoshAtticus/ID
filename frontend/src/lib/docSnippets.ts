export type DocLang = 'node' | 'ts' | 'python' | 'go' | 'rust' | 'php' | 'ruby' | 'csharp';

export interface LangSnippets {
  id: DocLang;
  label: string;
  framework: string;
  pkce: string;
  idTokenVerify: string;
  launcher: string;
  full: string;
}

export const LANGUAGES: LangSnippets[] = [
  {
    id: 'node',
    label: 'Node.js',
    framework: 'Node.js · Express',
    pkce: `import crypto from 'node:crypto';

const state = crypto.randomBytes(16).toString('hex');
const codeVerifier = crypto.randomBytes(32).toString('base64url');
const codeChallenge = crypto
  .createHash('sha256')
  .update(codeVerifier)
  .digest('base64url');`,
    idTokenVerify: `import { createRemoteJWKSet, jwtVerify } from 'jose';

const JWKS = createRemoteJWKSet(new URL('https://id.joshattic.us/oauth/jwks'));

const { payload } = await jwtVerify(idToken, JWKS, {
  issuer: 'https://id.joshattic.us',
  audience: process.env.JOSHATTICUS_CLIENT_ID
});`,
    launcher: `const res = await fetch('https://id.joshattic.us/oauth/launcher-apps', {
  headers: {
    Authorization: \`Bearer \${userOAuthAccessToken}\`
  }
});
const { linked, featured } = await res.json();`,
    full: `import crypto from 'node:crypto';
import express from 'express';
import session from 'express-session';

const app = express();
const ISSUER = 'https://id.joshattic.us';
const CLIENT_ID = process.env.JOSHATTICUS_CLIENT_ID;
const CLIENT_SECRET = process.env.JOSHATTICUS_CLIENT_SECRET;
const REDIRECT_URI = 'https://yourapp.example/auth/callback';

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: true }
}));

// Register this route as your app's Sign-in URL
app.get('/auth/joshatticus', (req, res) => {
  const state = crypto.randomBytes(16).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

  req.session.oauthState = state;
  req.session.codeVerifier = codeVerifier;

  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email name profile_picture',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  });

  res.redirect(\`\${ISSUER}/oauth/authorize?\${params}\`);
});

app.get('/auth/callback', async (req, res) => {
  const { code, state } = req.query;
  const expectedState = req.session.oauthState;
  const codeVerifier = req.session.codeVerifier;
  delete req.session.oauthState;
  delete req.session.codeVerifier;

  if (!code || !state || !expectedState ||
      state.length !== expectedState.length ||
      !crypto.timingSafeEqual(Buffer.from(state), Buffer.from(expectedState))) {
    return res.status(400).send('Invalid OAuth state');
  }

  const basic = Buffer.from(\`\${CLIENT_ID}:\${CLIENT_SECRET}\`).toString('base64');
  const tokenRes = await fetch(\`\${ISSUER}/oauth/token\`, {
    method: 'POST',
    headers: {
      Authorization: \`Basic \${basic}\`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: codeVerifier
    })
  });

  if (!tokenRes.ok) return res.status(401).send('Token exchange failed');
  const tokens = await tokenRes.json();

  const userRes = await fetch(\`\${ISSUER}/oauth/userinfo\`, {
    headers: { Authorization: \`Bearer \${tokens.access_token}\` }
  });
  const profile = await userRes.json();

  req.session.user = {
    sub: profile.sub,
    name: profile.name,
    email: profile.email,
    picture: profile.picture
  };
  req.session.accessToken = tokens.access_token;

  res.redirect('/dashboard');
});

app.get('/api/launcher-apps', async (req, res) => {
  if (!req.session.accessToken) return res.status(401).json({ error: 'Not signed in' });
  const r = await fetch(\`\${ISSUER}/oauth/launcher-apps\`, {
    headers: { Authorization: \`Bearer \${req.session.accessToken}\` }
  });
  res.status(r.status).json(await r.json());
});`
  },
  {
    id: 'ts',
    label: 'TypeScript',
    framework: 'TypeScript · Express',
    pkce: `import crypto from 'node:crypto';

const state: string = crypto.randomBytes(16).toString('hex');
const codeVerifier: string = crypto.randomBytes(32).toString('base64url');
const codeChallenge: string = crypto
  .createHash('sha256')
  .update(codeVerifier)
  .digest('base64url');`,
    idTokenVerify: `import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';

interface IdClaims extends JWTPayload {
  sub: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  birthdate?: string;
  picture?: string;
}

const JWKS = createRemoteJWKSet(new URL('https://id.joshattic.us/oauth/jwks'));

const { payload } = await jwtVerify<IdClaims>(idToken, JWKS, {
  issuer: 'https://id.joshattic.us',
  audience: process.env.JOSHATTICUS_CLIENT_ID!
});`,
    launcher: `interface LauncherApp {
  id: string;
  name: string;
  short_name: string | null;
  icon: string;
  url: string;
  website: string;
  signin_url: string | null;
  verified: boolean;
  featured: boolean;
  last_used: string | null;
  created_at: string | null;
}

const res = await fetch('https://id.joshattic.us/oauth/launcher-apps', {
  headers: { Authorization: \`Bearer \${accessToken}\` }
});
const data: { linked: LauncherApp[]; featured: LauncherApp[] } = await res.json();`,
    full: `import crypto from 'node:crypto';
import express, { type Request, type Response } from 'express';
import session from 'express-session';

declare module 'express-session' {
  interface SessionData {
    oauthState?: string;
    codeVerifier?: string;
    accessToken?: string;
    user?: { sub: string; name?: string; email?: string; picture?: string };
  }
}

const app = express();
const ISSUER = 'https://id.joshattic.us';
const CLIENT_ID = process.env.JOSHATTICUS_CLIENT_ID!;
const CLIENT_SECRET = process.env.JOSHATTICUS_CLIENT_SECRET!;
const REDIRECT_URI = 'https://yourapp.example/auth/callback';

app.use(session({
  secret: process.env.SESSION_SECRET!,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: true }
}));

app.get('/auth/joshatticus', (req: Request, res: Response) => {
  const state = crypto.randomBytes(16).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');

  req.session.oauthState = state;
  req.session.codeVerifier = codeVerifier;

  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email name profile_picture',
    state,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256'
  });

  res.redirect(\`\${ISSUER}/oauth/authorize?\${params}\`);
});

app.get('/auth/callback', async (req: Request, res: Response) => {
  const code = String(req.query.code || '');
  const state = String(req.query.state || '');
  const expectedState = req.session.oauthState;
  const codeVerifier = req.session.codeVerifier || '';
  delete req.session.oauthState;
  delete req.session.codeVerifier;

  if (!code || !expectedState ||
      state.length !== expectedState.length ||
      !crypto.timingSafeEqual(Buffer.from(state), Buffer.from(expectedState))) {
    res.status(400).send('Invalid OAuth state');
    return;
  }

  const basic = Buffer.from(\`\${CLIENT_ID}:\${CLIENT_SECRET}\`).toString('base64');
  const tokenRes = await fetch(\`\${ISSUER}/oauth/token\`, {
    method: 'POST',
    headers: {
      Authorization: \`Basic \${basic}\`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: codeVerifier
    })
  });

  if (!tokenRes.ok) {
    res.status(401).send('Token exchange failed');
    return;
  }
  const tokens = (await tokenRes.json()) as { access_token: string; id_token?: string };

  const userRes = await fetch(\`\${ISSUER}/oauth/userinfo\`, {
    headers: { Authorization: \`Bearer \${tokens.access_token}\` }
  });
  const profile = (await userRes.json()) as {
    sub: string;
    name?: string;
    email?: string;
    picture?: string;
  };

  req.session.user = profile;
  req.session.accessToken = tokens.access_token;
  res.redirect('/dashboard');
});

app.get('/api/launcher-apps', async (req: Request, res: Response) => {
  if (!req.session.accessToken) {
    res.status(401).json({ error: 'Not signed in' });
    return;
  }
  const r = await fetch(\`\${ISSUER}/oauth/launcher-apps\`, {
    headers: { Authorization: \`Bearer \${req.session.accessToken}\` }
  });
  res.status(r.status).json(await r.json());
});`
  },
  {
    id: 'python',
    label: 'Python',
    framework: 'Python · Flask',
    pkce: `import base64, hashlib, secrets

state = secrets.token_hex(16)
code_verifier = secrets.token_urlsafe(48)
digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
code_challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('utf-8')`,
    idTokenVerify: `import os
import jwt
from jwt import PyJWKClient

jwks_client = PyJWKClient('https://id.joshattic.us/oauth/jwks')
signing_key = jwks_client.get_signing_key_from_jwt(id_token)

payload = jwt.decode(
    id_token,
    signing_key.key,
    algorithms=['RS256'],
    issuer='https://id.joshattic.us',
    audience=os.environ['JOSHATTICUS_CLIENT_ID'],
)`,
    launcher: `import requests

res = requests.get(
    'https://id.joshattic.us/oauth/launcher-apps',
    headers={'Authorization': f'Bearer {access_token}'},
    timeout=10,
)
data = res.json()  # {"linked": [...], "featured": [...]}`,
    full: `import base64, hashlib, hmac, os, secrets
from urllib.parse import urlencode
import requests
from flask import Flask, jsonify, redirect, request, session

app = Flask(__name__)
app.secret_key = os.environ['SESSION_SECRET']

ISSUER = 'https://id.joshattic.us'
CLIENT_ID = os.environ['JOSHATTICUS_CLIENT_ID']
CLIENT_SECRET = os.environ['JOSHATTICUS_CLIENT_SECRET']
REDIRECT_URI = 'https://yourapp.example/auth/callback'

# Register this route as your app's Sign-in URL
@app.route('/auth/joshatticus')
def signin():
    state = secrets.token_hex(16)
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('utf-8')

    session['oauth_state'] = state
    session['code_verifier'] = code_verifier

    params = urlencode({
        'client_id': CLIENT_ID,
        'redirect_uri': REDIRECT_URI,
        'response_type': 'code',
        'scope': 'openid email name profile_picture',
        'state': state,
        'code_challenge': code_challenge,
        'code_challenge_method': 'S256',
    })
    return redirect(f'{ISSUER}/oauth/authorize?{params}')

@app.route('/auth/callback')
def callback():
    code = request.args.get('code', '')
    state = request.args.get('state', '')
    expected_state = session.pop('oauth_state', None)
    code_verifier = session.pop('code_verifier', None)

    if not code or not expected_state or not hmac.compare_digest(state, expected_state):
        return 'Invalid OAuth state', 400

    token_res = requests.post(
        f'{ISSUER}/oauth/token',
        auth=(CLIENT_ID, CLIENT_SECRET),
        data={
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': REDIRECT_URI,
            'code_verifier': code_verifier,
        },
        timeout=10,
    )
    if not token_res.ok:
        return 'Token exchange failed', 401
    tokens = token_res.json()

    user_res = requests.get(
        f'{ISSUER}/oauth/userinfo',
        headers={'Authorization': f"Bearer {tokens['access_token']}"},
        timeout=10,
    )
    profile = user_res.json()

    session['user'] = {
        'sub': profile['sub'],
        'name': profile.get('name'),
        'email': profile.get('email'),
        'picture': profile.get('picture'),
    }
    session['access_token'] = tokens['access_token']
    return redirect('/dashboard')

@app.route('/api/launcher-apps')
def launcher_apps():
    token = session.get('access_token')
    if not token:
        return jsonify({'error': 'Not signed in'}), 401
    r = requests.get(
        f'{ISSUER}/oauth/launcher-apps',
        headers={'Authorization': f'Bearer {token}'},
        timeout=10,
    )
    return jsonify(r.json()), r.status_code`
  },
  {
    id: 'go',
    label: 'Go',
    framework: 'Go · net/http',
    pkce: `package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

func generateOAuthParams() (state, verifier, challenge string) {
	sb := make([]byte, 16)
	rand.Read(sb)
	state = hex.EncodeToString(sb)

	vb := make([]byte, 32)
	rand.Read(vb)
	verifier = base64.RawURLEncoding.EncodeToString(vb)

	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}`,
    idTokenVerify: `import (
	"context"
	"os"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

set, err := jwk.Fetch(ctx, "https://id.joshattic.us/oauth/jwks")
tok, err := jwt.Parse(
	[]byte(idToken),
	jwt.WithKeySet(set),
	jwt.WithIssuer("https://id.joshattic.us"),
	jwt.WithAudience(os.Getenv("JOSHATTICUS_CLIENT_ID")),
	jwt.WithValidate(true),
)`,
    launcher: `req, _ := http.NewRequest("GET", "https://id.joshattic.us/oauth/launcher-apps", nil)
req.Header.Set("Authorization", "Bearer "+accessToken)

resp, err := http.DefaultClient.Do(req)
defer resp.Body.Close()`,
    full: `package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const (
	issuer      = "https://id.joshattic.us"
	redirectURI = "https://yourapp.example/auth/callback"
)

var (
	clientID     = os.Getenv("JOSHATTICUS_CLIENT_ID")
	clientSecret = os.Getenv("JOSHATTICUS_CLIENT_SECRET")
)

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randBase64URL(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Register this route as your app's Sign-in URL
func signinHandler(w http.ResponseWriter, r *http.Request) {
	state := randHex(16)
	verifier := randBase64URL(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	http.SetCookie(w, &http.Cookie{Name: "oauth_state", Value: state, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: "pkce_verifier", Value: verifier, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})

	q := url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"response_type":         {"code"},
		"scope":                 {"openid email name profile_picture"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, issuer+"/oauth/authorize?"+q.Encode(), http.StatusFound)
}

func callbackHandler(w http.ResponseWriter, r *http.Request) {
	stateCookie, err1 := r.Cookie("oauth_state")
	verifierCookie, err2 := r.Cookie("pkce_verifier")
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	if err1 != nil || err2 != nil || code == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(stateCookie.Value)) != 1 {
		http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
		return
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifierCookie.Value},
	}
	req, _ := http.NewRequest("POST", issuer+"/oauth/token", strings.NewReader(form.Encode()))
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		http.Error(w, "Token exchange failed", http.StatusUnauthorized)
		return
	}
	defer resp.Body.Close()

	var tokens struct {
		AccessToken string \`json:"access_token"\`
		IDToken     string \`json:"id_token"\`
	}
	json.NewDecoder(resp.Body).Decode(&tokens)

	uReq, _ := http.NewRequest("GET", issuer+"/oauth/userinfo", nil)
	uReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil {
		http.Error(w, "UserInfo failed", http.StatusBadGateway)
		return
	}
	defer uResp.Body.Close()

	body, _ := io.ReadAll(uResp.Body)
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}`
  },
  {
    id: 'rust',
    label: 'Rust',
    framework: 'Rust · Axum + reqwest',
    pkce: `use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};

let mut state_bytes = [0u8; 16];
let mut verifier_bytes = [0u8; 32];
rand::thread_rng().fill_bytes(&mut state_bytes);
rand::thread_rng().fill_bytes(&mut verifier_bytes);

let state = hex::encode(state_bytes);
let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));`,
    idTokenVerify: `use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};

let header = decode_header(&id_token)?;
let kid = header.kid.ok_or("missing kid")?;
let jwks: JwkSet = reqwest::get("https://id.joshattic.us/oauth/jwks").await?.json().await?;
let jwk = jwks.find(&kid).ok_or("key not found")?;

let mut validation = Validation::new(Algorithm::RS256);
validation.set_issuer(&["https://id.joshattic.us"]);
validation.set_audience(&[std::env::var("JOSHATTICUS_CLIENT_ID")?]);

let token_data = decode::<serde_json::Value>(
    &id_token,
    &DecodingKey::from_jwk(jwk)?,
    &validation,
)?;`,
    launcher: `let resp: serde_json::Value = reqwest::Client::new()
    .get("https://id.joshattic.us/oauth/launcher-apps")
    .bearer_auth(&access_token)
    .send()
    .await?
    .json()
    .await?;`,
    full: `use axum::{
    extract::Query,
    http::StatusCode,
    response::{IntoResponse, Redirect},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tower_cookies::{Cookie, CookieManagerLayer, Cookies};

const ISSUER: &str = "https://id.joshattic.us";
const REDIRECT_URI: &str = "https://yourapp.example/auth/callback";

async fn signin(cookies: Cookies) -> impl IntoResponse {
    let mut sb = [0u8; 16];
    let mut vb = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sb);
    rand::thread_rng().fill_bytes(&mut vb);

    let state = hex::encode(sb);
    let verifier = URL_SAFE_NO_PAD.encode(vb);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    let mut sc = Cookie::new("oauth_state", state.clone());
    sc.set_http_only(true);
    sc.set_path("/");
    cookies.add(sc);

    let mut vc = Cookie::new("pkce_verifier", verifier);
    vc.set_http_only(true);
    vc.set_path("/");
    cookies.add(vc);

    let client_id = std::env::var("JOSHATTICUS_CLIENT_ID").unwrap();
    let url = format!(
        "{ISSUER}/oauth/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid%20email%20name&state={}&code_challenge={}&code_challenge_method=S256",
        urlencoding::encode(&client_id),
        urlencoding::encode(REDIRECT_URI),
        state,
        challenge
    );
    Redirect::temporary(&url)
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: String,
}

async fn callback(cookies: Cookies, Query(q): Query<CallbackQuery>) -> impl IntoResponse {
    let expected = cookies.get("oauth_state").map(|c| c.value().to_string());
    let verifier = cookies.get("pkce_verifier").map(|c| c.value().to_string());
    if expected.as_deref() != Some(q.state.as_str()) || verifier.is_none() {
        return (StatusCode::BAD_REQUEST, "Invalid OAuth state").into_response();
    }

    let client = reqwest::Client::new();
    let token_res = client
        .post(format!("{ISSUER}/oauth/token"))
        .basic_auth(
            std::env::var("JOSHATTICUS_CLIENT_ID").unwrap(),
            Some(std::env::var("JOSHATTICUS_CLIENT_SECRET").unwrap()),
        )
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", q.code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier.unwrap().as_str()),
        ])
        .send()
        .await
        .unwrap();

    let tokens: serde_json::Value = token_res.json().await.unwrap();
    let access_token = tokens["access_token"].as_str().unwrap();

    let profile: serde_json::Value = client
        .get(format!("{ISSUER}/oauth/userinfo"))
        .bearer_auth(access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    Json(profile).into_response()
}

pub fn router() -> Router {
    Router::new()
        .route("/auth/joshatticus", get(signin))
        .route("/auth/callback", get(callback))
        .layer(CookieManagerLayer::new())
}`
  },
  {
    id: 'php',
    label: 'PHP',
    framework: 'PHP · cURL',
    pkce: `<?php
$state = bin2hex(random_bytes(16));
$codeVerifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');`,
    idTokenVerify: `<?php
use Firebase\\JWT\\JWK;
use Firebase\\JWT\\JWT;

$jwks = json_decode(file_get_contents('https://id.joshattic.us/oauth/jwks'), true);
$payload = JWT::decode($idToken, JWK::parseKeySet($jwks));

if ($payload->iss !== 'https://id.joshattic.us' || $payload->aud !== getenv('JOSHATTICUS_CLIENT_ID')) {
    throw new RuntimeException('Invalid ID token claims');
}`,
    launcher: `<?php
$ch = curl_init('https://id.joshattic.us/oauth/launcher-apps');
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HTTPHEADER => ["Authorization: Bearer {$accessToken}"],
]);
$data = json_decode(curl_exec($ch), true);`,
    full: `<?php
session_start();

$issuer = 'https://id.joshattic.us';
$clientId = getenv('JOSHATTICUS_CLIENT_ID');
$clientSecret = getenv('JOSHATTICUS_CLIENT_SECRET');
$redirectUri = 'https://yourapp.example/auth/callback.php';

// auth/joshatticus.php (register as your Sign-in URL)
if ($_SERVER['REQUEST_URI'] === '/auth/joshatticus') {
    $state = bin2hex(random_bytes(16));
    $verifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

    $_SESSION['oauth_state'] = $state;
    $_SESSION['code_verifier'] = $verifier;

    $query = http_build_query([
        'client_id' => $clientId,
        'redirect_uri' => $redirectUri,
        'response_type' => 'code',
        'scope' => 'openid email name profile_picture',
        'state' => $state,
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
    ]);
    header("Location: {$issuer}/oauth/authorize?{$query}");
    exit;
}

// auth/callback.php
$code = $_GET['code'] ?? '';
$state = $_GET['state'] ?? '';
$expected = $_SESSION['oauth_state'] ?? '';
$verifier = $_SESSION['code_verifier'] ?? '';
unset($_SESSION['oauth_state'], $_SESSION['code_verifier']);

if (!$code || !$expected || !hash_equals($expected, $state)) {
    http_response_code(400);
    exit('Invalid OAuth state');
}

$ch = curl_init("{$issuer}/oauth/token");
curl_setopt_array($ch, [
    CURLOPT_POST => true,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_USERPWD => "{$clientId}:{$clientSecret}",
    CURLOPT_POSTFIELDS => http_build_query([
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => $redirectUri,
        'code_verifier' => $verifier,
    ]),
]);
$tokens = json_decode(curl_exec($ch), true);

$ch = curl_init("{$issuer}/oauth/userinfo");
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HTTPHEADER => ["Authorization: Bearer {$tokens['access_token']}"],
]);
$profile = json_decode(curl_exec($ch), true);

$_SESSION['user'] = $profile;
$_SESSION['access_token'] = $tokens['access_token'];
header('Location: /dashboard');`
  },
  {
    id: 'ruby',
    label: 'Ruby',
    framework: 'Ruby · Sinatra',
    pkce: `require 'base64'
require 'digest'
require 'securerandom'

state = SecureRandom.hex(16)
code_verifier = SecureRandom.urlsafe_base64(32)
code_challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(code_verifier), padding: false)`,
    idTokenVerify: `require 'json'
require 'jwt'
require 'net/http'

jwks = JSON.parse(Net::HTTP.get(URI('https://id.joshattic.us/oauth/jwks')))
payload, = JWT.decode(
  id_token,
  nil,
  true,
  algorithms: ['RS256'],
  jwks: jwks,
  iss: 'https://id.joshattic.us',
  verify_iss: true,
  aud: ENV.fetch('JOSHATTICUS_CLIENT_ID'),
  verify_aud: true
)`,
    launcher: `uri = URI('https://id.joshattic.us/oauth/launcher-apps')
req = Net::HTTP::Get.new(uri)
req['Authorization'] = "Bearer #{access_token}"
res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: true) { |http| http.request(req) }
data = JSON.parse(res.body)`,
    full: `require 'base64'
require 'digest'
require 'json'
require 'net/http'
require 'securerandom'
require 'sinatra'

enable :sessions
set :session_secret, ENV.fetch('SESSION_SECRET')

ISSUER = 'https://id.joshattic.us'
CLIENT_ID = ENV.fetch('JOSHATTICUS_CLIENT_ID')
CLIENT_SECRET = ENV.fetch('JOSHATTICUS_CLIENT_SECRET')
REDIRECT_URI = 'https://yourapp.example/auth/callback'

get '/auth/joshatticus' do
  state = SecureRandom.hex(16)
  verifier = SecureRandom.urlsafe_base64(32)
  challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)

  session[:oauth_state] = state
  session[:code_verifier] = verifier

  query = URI.encode_www_form(
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'openid email name profile_picture',
    state: state,
    code_challenge: challenge,
    code_challenge_method: 'S256'
  )
  redirect "#{ISSUER}/oauth/authorize?#{query}"
end

get '/auth/callback' do
  expected = session.delete(:oauth_state)
  verifier = session.delete(:code_verifier)
  halt 400, 'Invalid OAuth state' unless expected && Rack::Utils.secure_compare(params[:state].to_s, expected)

  token_uri = URI("#{ISSUER}/oauth/token")
  req = Net::HTTP::Post.new(token_uri)
  req.basic_auth(CLIENT_ID, CLIENT_SECRET)
  req.set_form_data(
    grant_type: 'authorization_code',
    code: params[:code],
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier
  )
  token_res = Net::HTTP.start(token_uri.hostname, token_uri.port, use_ssl: true) { |h| h.request(req) }
  halt 401, 'Token exchange failed' unless token_res.is_a?(Net::HTTPSuccess)
  tokens = JSON.parse(token_res.body)

  user_uri = URI("#{ISSUER}/oauth/userinfo")
  ureq = Net::HTTP::Get.new(user_uri)
  ureq['Authorization'] = "Bearer #{tokens['access_token']}"
  ures = Net::HTTP.start(user_uri.hostname, user_uri.port, use_ssl: true) { |h| h.request(ureq) }

  session[:user] = JSON.parse(ures.body)
  session[:access_token] = tokens['access_token']
  redirect '/dashboard'
end`
  },
  {
    id: 'csharp',
    label: 'C#',
    framework: 'C# · ASP.NET Core',
    pkce: `using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
var codeVerifier = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
var codeChallenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));`,
    idTokenVerify: `using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;

var configManager = new ConfigurationManager<OpenIdConnectConfiguration>(
    "https://id.joshattic.us/.well-known/openid-configuration",
    new OpenIdConnectConfigurationRetriever());
var config = await configManager.GetConfigurationAsync();

var principal = new JwtSecurityTokenHandler().ValidateToken(idToken, new TokenValidationParameters
{
    ValidIssuer = "https://id.joshattic.us",
    ValidAudience = Environment.GetEnvironmentVariable("JOSHATTICUS_CLIENT_ID"),
    IssuerSigningKeys = config.SigningKeys
}, out _);`,
    launcher: `using var req = new HttpRequestMessage(HttpMethod.Get, "https://id.joshattic.us/oauth/launcher-apps");
req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", accessToken);
var res = await httpClient.SendAsync(req);
var json = await res.Content.ReadAsStringAsync();`,
    full: `using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDistributedMemoryCache();
builder.Services.AddSession(o => { o.Cookie.HttpOnly = true; o.Cookie.SameSite = SameSiteMode.Lax; });
builder.Services.AddHttpClient();

var app = builder.Build();
app.UseSession();

const string Issuer = "https://id.joshattic.us";
const string RedirectUri = "https://yourapp.example/auth/callback";
var clientId = Environment.GetEnvironmentVariable("JOSHATTICUS_CLIENT_ID")!;
var clientSecret = Environment.GetEnvironmentVariable("JOSHATTICUS_CLIENT_SECRET")!;

app.MapGet("/auth/joshatticus", (HttpContext ctx) =>
{
    var state = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    var verifier = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    var challenge = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    ctx.Session.SetString("oauth_state", state);
    ctx.Session.SetString("code_verifier", verifier);

    var url = QueryHelpers.AddQueryString($"{Issuer}/oauth/authorize", new Dictionary<string, string?>
    {
        ["client_id"] = clientId,
        ["redirect_uri"] = RedirectUri,
        ["response_type"] = "code",
        ["scope"] = "openid email name profile_picture",
        ["state"] = state,
        ["code_challenge"] = challenge,
        ["code_challenge_method"] = "S256"
    });
    return Results.Redirect(url);
});

app.MapGet("/auth/callback", async (HttpContext ctx, IHttpClientFactory httpFactory, string code, string state) =>
{
    var expected = ctx.Session.GetString("oauth_state");
    var verifier = ctx.Session.GetString("code_verifier");
    ctx.Session.Remove("oauth_state");
    ctx.Session.Remove("code_verifier");

    if (expected is null || !CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(state), Encoding.UTF8.GetBytes(expected)))
        return Results.BadRequest("Invalid OAuth state");

    var http = httpFactory.CreateClient();
    using var tokenReq = new HttpRequestMessage(HttpMethod.Post, $"{Issuer}/oauth/token");
    var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}"));
    tokenReq.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);
    tokenReq.Content = new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "authorization_code",
        ["code"] = code,
        ["redirect_uri"] = RedirectUri,
        ["code_verifier"] = verifier ?? ""
    });

    var tokenRes = await http.SendAsync(tokenReq);
    if (!tokenRes.IsSuccessStatusCode) return Results.Unauthorized();
    using var tokenDoc = JsonDocument.Parse(await tokenRes.Content.ReadAsStringAsync());
    var accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

    using var userReq = new HttpRequestMessage(HttpMethod.Get, $"{Issuer}/oauth/userinfo");
    userReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
    var userRes = await http.SendAsync(userReq);
    var profileJson = await userRes.Content.ReadAsStringAsync();

    ctx.Session.SetString("access_token", accessToken);
    ctx.Session.SetString("user", profileJson);
    return Results.Redirect("/dashboard");
});

app.Run();`
  }
];
