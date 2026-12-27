from flask import Flask, request, jsonify, send_from_directory, redirect, render_template
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix
import jwt
from werkzeug.security import generate_password_hash, check_password_hash
import os
import re
import hashlib
from html import escape as html_escape
from werkzeug.utils import secure_filename
from markupsafe import escape
from datetime import datetime, timedelta, timezone
import uuid
import pathlib
import secrets
import hmac
import hashlib
from sqlalchemy import text, inspect
from urllib.parse import urlparse
import base64
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import importlib.util
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL") or "sqlite:///users.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = "static/uploads"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config['COMMON_PASSWORDS_FILE'] = 'static/resources/common_passwords.txt'
app.config['MAX_LOGIN_ATTEMPTS'] = 5
app.config['LOGIN_TIMEOUT'] = 300
app.config['MAX_CODE_ATTEMPTS'] = 5
app.config['SMTP_SERVER'] = os.environ.get("SMTP_SERVER", "smtp.gmail.com")
app.config['SMTP_PORT'] = int(os.environ.get("SMTP_PORT", 587))
app.config['SMTP_USERNAME'] = os.environ.get("SMTP_USERNAME")
app.config['SMTP_PASSWORD'] = os.environ.get("SMTP_PASSWORD")
app.config['SMTP_FROM_EMAIL'] = os.environ.get("SMTP_FROM_EMAIL")
app.config['SMTP_FROM_NAME'] = os.environ.get("SMTP_FROM_NAME", "JoshAtticusID")

db = SQLAlchemy(app)

trusted_proxy_count = int(os.environ.get("TRUSTED_PROXY_COUNT", 0))
if trusted_proxy_count:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=trusted_proxy_count,
        x_proto=trusted_proxy_count,
        x_host=trusted_proxy_count,
    )

limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
)


def email_rate_limit_key():
    data = request.get_json(silent=True)
    email = data.get("email") if isinstance(data, dict) else None
    if email is None:
        email = request.form.get("email")
    return f"email:{str(email or '').strip().lower()}"


CODE_REQUEST_IP_LIMIT = "5 per minute;20 per hour"
CODE_REQUEST_EMAIL_LIMIT = "3 per 15 minutes;10 per day"
CODE_CHECK_IP_LIMIT = "10 per minute;60 per hour"
CODE_CHECK_EMAIL_LIMIT = "10 per 15 minutes;30 per day"
LOGIN_IP_LIMIT = "20 per minute;200 per hour"
LOGIN_EMAIL_LIMIT = f"{app.config['MAX_LOGIN_ATTEMPTS']} per {app.config['LOGIN_TIMEOUT']} seconds"


def is_failed_login(response):
    return response.status_code == 401


@app.errorhandler(429)
def rate_limit_exceeded(e):
    message = "Too many requests. Please wait a while and try again."
    if request.path == "/account/legacy-login":
        return render_legacy_index_page(
            error=message,
            next_url=request.form.get("next") or "",
            email=request.form.get("email"),
        ), 429
    return jsonify({"valid": False, "message": message}), 429

def run_migrations(app, db):
    migration_folder = os.path.join(os.path.dirname(__file__), 'migrations')
    if not os.path.exists(migration_folder):
        return
    
    print("Checking for migrations...")
    migration_files = sorted([f for f in os.listdir(migration_folder) if f.endswith('.py')])
    
    for filename in migration_files:
        try:
            filepath = os.path.join(migration_folder, filename)
            spec = importlib.util.spec_from_file_location("migration", filepath)
            migration = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(migration)
            if hasattr(migration, 'upgrade'):
                print(f"Running migration: {filename}")
                migration.upgrade(app, db)
        except Exception as e:
            print(f"Error running migration {filename}: {e}")

with app.app_context():
    db.create_all()
    run_migrations(app, db)

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
os.makedirs("instance", exist_ok=True)

# Generate or load RSA key for RS256 signing (atomic creation avoids multi-worker race)
jwt_key_path = "instance/jwt-rs256.pem"
if not os.path.exists(jwt_key_path):
    tmp_key_path = f"{jwt_key_path}.{os.getpid()}.tmp"
    generated_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    pem_bytes = generated_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(tmp_key_path, "wb") as f:
        f.write(pem_bytes)
    try:
        os.link(tmp_key_path, jwt_key_path)
    except FileExistsError:
        pass
    finally:
        if os.path.exists(tmp_key_path):
            os.remove(tmp_key_path)

with open(jwt_key_path, "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None,
        backend=default_backend()
    )

app.config["JWT_PRIVATE_KEY"] = private_key
app.config["JWT_PUBLIC_KEY"] = private_key.public_key()
app.config["JWT_KID"] = os.environ.get("JWT_KID", "jwt-rs256-key-1")

def int_to_base64url(value):
    value_hex = format(value, 'x')
    if len(value_hex) % 2 == 1:
        value_hex = '0' + value_hex
    value_bytes = bytes.fromhex(value_hex)
    return base64.urlsafe_b64encode(value_bytes).rstrip(b'=').decode('utf-8')

@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

ACCESS_TOKEN_LIFETIME_SECONDS = 3600

OAUTH_SCOPES = {
    "name": "Access your full name",
    "dob": "Access your date of birth",
    "email": "Access your email address",
    "profile_picture": "Access your profile picture",
    "openid": "OpenID Connect authentication",
    "profile": "OpenID Connect profile scope (grants no permissions)",
}


def get_public_base_url():
    """Return the canonical HTTPS issuer/base URL so discovery and id_token.iss always match."""
    base = request.url_root.rstrip("/") if request.url_root else "https://id.joshattic.us"
    if base.startswith("http://"):
        base = "https://" + base.split("://", 1)[1]
    elif not base.startswith("https://"):
        base = "https://" + base
    return base


@app.route("/.well-known/openid-configuration", methods=["GET"])
def openid_configuration():
    base = get_public_base_url()

    return jsonify({
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "userinfo_endpoint": f"{base}/oauth/userinfo",
        "jwks_uri": f"{base}/oauth/jwks",
        "revocation_endpoint": f"{base}/oauth/token/revoke",
        "introspection_endpoint": f"{base}/oauth/token/introspect",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": [s for s in OAUTH_SCOPES.keys() if s != "profile"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "claims_supported": ["sub", "name", "email", "email_verified", "picture", "birthdate"],
        "code_challenge_methods_supported": ["S256"],
    })


@app.route("/.well-known/oauth-authorization-server", methods=["GET"])
def oauth_metadata():
    return openid_configuration()

@app.route("/oauth/jwks", methods=["GET"])
def jwks():
    numbers = app.config["JWT_PUBLIC_KEY"].public_numbers()
    return jsonify({
        "keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": app.config["JWT_KID"],
            "n": int_to_base64url(numbers.n),
            "e": int_to_base64url(numbers.e)
        }]
    })

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    dob = db.Column(db.Date, nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    profile_picture = db.Column(db.String(255))
    email_verified = db.Column(db.Boolean, default=False, nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    allow_legacy_signin = db.Column(db.Boolean, default=True, nullable=False)
    sessions = db.relationship("Session", backref="user", lazy=True)
    login_history = db.relationship("LoginHistory", backref="user", lazy=True)
    has_accepted_legal = db.Column(db.Boolean, default=False, nullable=False)
    has_acknowledged_legal_update = db.Column(db.Boolean, default=True, nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class EmailVerification(db.Model):
    __tablename__ = "email_verification"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(100), nullable=False)
    code = db.Column(db.String(6), nullable=False)
    attempts = db.Column(db.Integer, default=0)  # failed verification attempts
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = db.Column(db.DateTime(timezone=True))
    verified = db.Column(db.Boolean, default=False)
    attempts = db.Column(db.Integer, default=0, nullable=False)


class PasswordReset(db.Model):
    __tablename__ = "password_reset"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(100), nullable=False)
    code = db.Column(db.String(6), nullable=False)
    attempts = db.Column(db.Integer, default=0)  # failed verification attempts
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = db.Column(db.DateTime(timezone=True))
    used = db.Column(db.Boolean, default=False)
    attempts = db.Column(db.Integer, default=0, nullable=False)


class RateLimitAttempt(db.Model):
    """DB-backed rate limiting so limits are shared across all gunicorn workers."""
    __tablename__ = "rate_limit_attempt"
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(255), nullable=False, index=True)
    timestamp = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class Session(db.Model):
    id = db.Column(db.String(36), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    token = db.Column(db.String(500), nullable=False, index=True)
    device_name = db.Column(db.String(100))
    location = db.Column(db.String(100))
    last_active = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    created_at = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class LoginHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    device_name = db.Column(db.String(100))
    location = db.Column(db.String(100))
    timestamp = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    action = db.Column(db.String(20), default="login")  # 'login' or 'ended'


class OAuthApp(db.Model):
    __tablename__ = "oauth_app"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    short_name = db.Column(db.String(30))
    client_id = db.Column(db.String(32), unique=True, nullable=False)
    client_secret = db.Column(db.String(64), nullable=False)
    redirect_uri = db.Column(db.String(500), nullable=False)
    website = db.Column(db.String(500))
    signin_url = db.Column(db.String(500))
    icon = db.Column(db.String(255))
    verified = db.Column(db.Boolean, default=False)
    featured = db.Column(db.Boolean, default=False, nullable=False)
    banned = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class OAuthAuthorization(db.Model):
    __tablename__ = "oauth_authorization"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    app_id = db.Column(db.String(36), db.ForeignKey("oauth_app.id"), nullable=False)
    scopes = db.Column(db.String(500), nullable=False)  # Comma-separated list of scopes
    access_token = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    last_used = db.Column(db.DateTime(timezone=True))
    usage_count = db.Column(db.Integer, default=0)
    expires_at = db.Column(db.DateTime(timezone=True))  # access tokens expire after 1 hour
    access_token_expires_at = db.Column(db.DateTime(timezone=True))

    def is_access_token_expired(self):
        expires_at = self.access_token_expires_at
        if expires_at is None:
            return True
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        return expires_at <= datetime.now(timezone.utc)


class OAuthCode(db.Model):
    __tablename__ = "oauth_code"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    app_id = db.Column(db.String(36), db.ForeignKey("oauth_app.id"), nullable=False)
    code = db.Column(db.String(64), unique=True, nullable=False)
    redirect_uri = db.Column(db.String(500), nullable=False)
    scopes = db.Column(db.String(500), nullable=False)
    state = db.Column(db.String(255))
    nonce = db.Column(db.String(255))  # OIDC nonce echoed in id_token when provided
    code_challenge = db.Column(db.String(128))  # PKCE S256 challenge (optional for confidential clients)
    code_challenge_method = db.Column(db.String(10))
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    used = db.Column(db.Boolean, default=False)
    expires_at = db.Column(db.DateTime(timezone=True))


def normalize_token(raw):
    """Strip an optional 'Bearer ' prefix from an Authorization header value."""
    if not raw:
        return None
    raw = raw.strip()
    if raw.startswith("Bearer "):
        return raw[7:].strip()
    return raw or None


def validate_session(raw_token):
    """Decode a JWT AND verify it maps to a session that still exists.

    Returns (payload_dict, user) on success, or (None, None) when the token is
    invalid, expired, or its session has been revoked (logged out / password
    reset). All authenticated endpoints must use this instead of decoding the
    JWT directly, otherwise revoked sessions would keep working.
    """
    token = normalize_token(raw_token)
    if not token:
        return None, None
    try:
        data = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None, None
    if not Session.query.filter_by(token=token, user_id=data.get("user_id")).first():
        # Session was ended (user logout, password reset, admin action)
        return None, None
    update_session_activity(token)
    user = User.query.get(data["user_id"])
    if not user:
        return None, None
    return data, user


def client_ip():
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def rate_limit_check(key, max_attempts, window_seconds):
    """Return True if the caller should be blocked (limit already reached)."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    count = RateLimitAttempt.query.filter(
        RateLimitAttempt.key == key,
        RateLimitAttempt.timestamp >= cutoff,
    ).count()
    return count >= max_attempts


def rate_limit_hit(key):
    """Record one attempt against a rate-limit key and prune stale rows."""
    try:
        now = datetime.now(timezone.utc)
        db.session.add(RateLimitAttempt(key=str(key)[:255], timestamp=now))
        # Opportunistic cleanup: rows older than 24h can never block again
        RateLimitAttempt.query.filter(
            RateLimitAttempt.timestamp < now - timedelta(hours=24)
        ).delete(synchronize_session=False)
        db.session.commit()
    except Exception as e:
        print(f"Rate limit recording error: {e}")
        db.session.rollback()


def register_code_failure(record, max_attempts=5):
    """Count a wrong verification/reset code; invalidate after too many tries.

    Returns True once the record has been invalidated."""
    record.attempts = (record.attempts or 0) + 1
    if record.attempts >= max_attempts:
        db.session.delete(record)
        db.session.commit()
        return True
    db.session.commit()
    return False


def authenticate_client():
    """Authenticate an OAuth client via HTTP Basic auth or form body.

    Returns the OAuthApp row on success, or None."""
    client_id = None
    client_secret = None
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_header.split(" ", 1)[1]).decode("utf-8")
            client_id, client_secret = decoded.split(":", 1)
        except Exception:
            return None
    if not client_id:
        client_id = request.form.get("client_id")
        client_secret = request.form.get("client_secret")
    if not client_id or not client_secret:
        return None
    return OAuthApp.query.filter_by(client_id=client_id, client_secret=client_secret).first()


def oauth_access_token_expired(auth):
    """Check whether an OAuthAuthorization access token has expired."""
    if auth.expires_at is None:
        return False
    expires_at = auth.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at < datetime.now(timezone.utc)


def is_safe_redirect_path(url):
    """Only allow relative same-origin redirect targets (prevents open redirects)."""
    if not url:
        return False
    return url.startswith("/") and not url.startswith("//") and "\\" not in url


# Add this utility function after the model definitions
def is_legacy_browser(user_agent, query_legacy=False):
    if query_legacy:
        return True
    if not user_agent:
        return False
        
    ua = user_agent.lower()
    
    # 1. IE / Trident
    if "msie" in ua or "trident/" in ua:
        return True
        
    # 2. Legacy EdgeHTML (Edge/12-18). Modern Chromium Edge uses Edg/ or EdgA/
    if "edge/" in ua and "edg/" not in ua and "edga/" not in ua and "edgios/" not in ua:
        return True
        
    # 3. Older Chrome < 60
    chrome_match = re.search(r'chrome/(\d+)', ua)
    if chrome_match:
        try:
            version = int(chrome_match.group(1))
            if version < 60:
                return True
        except ValueError:
            pass
            
    # 4. Older Firefox < 60
    firefox_match = re.search(r'firefox/(\d+)', ua)
    if firefox_match:
        try:
            version = int(firefox_match.group(1))
            if version < 60:
                return True
        except ValueError:
            pass
            
    # 5. Older Safari < 11
    if "safari" in ua and "chrome" not in ua and "android" not in ua:
        safari_match = re.search(r'version/(\d+)', ua)
        if safari_match:
            try:
                version = int(safari_match.group(1))
                if version < 11:
                    return True
            except ValueError:
                pass

    # 6. Legacy Opera / Opera Mini / Pre-Blink
    if "opera" in ua or "opios" in ua or "opera mini" in ua:
        opera_match = re.search(r'(?:opera|opr)/(\d+)', ua)
        if opera_match:
            try:
                version = int(opera_match.group(1))
                if version < 45:
                    return True
            except ValueError:
                pass
                
    return False

def render_legacy_index_page(error=None, info=None, next_url="", email=""):
    filepath = os.path.join(app.root_path, "static", "legacy_index.html")
    with open(filepath, "r", encoding="utf-8") as f:
        html = f.read()

    error_box = f'<div class="error-message"><strong>Error:</strong> {escape(error)}</div>' if error else ''
    info_box = f'<div class="info-message">{escape(info)}</div>' if info else ''
    next_field = f'<input type="hidden" name="next" value="{escape(next_url)}">' if next_url else ''

    html = html.replace("<!--ERROR_BOX-->", error_box)
    html = html.replace("<!--INFO_BOX-->", info_box)
    html = html.replace("<!--NEXT_FIELD-->", next_field)
    html = html.replace("<!--EMAIL_VAL-->", str(escape(email or "")))
    return html

BANNED_APP_ERROR_DESCRIPTION = "This app has been banned and cannot be used. If you are a user, do not continue using this app. If you are the app developer, please send an email to id@joshattic.us to appeal this ban."

def get_oauth_app(**filters):
    """Look up an OAuth app; returns (app, None) or (None, error_response)."""
    oauth_app = OAuthApp.query.filter_by(**filters).first() if all(filters.values()) else None
    if not oauth_app:
        return None, None
    if oauth_app.banned:
        return None, (jsonify({"error": "access_denied", "error_description": BANNED_APP_ERROR_DESCRIPTION}), 403)
    return oauth_app, None

def oauth_authorize_csrf_token(session_token, client_id, redirect_uri, scope, state):
    """CSRF token for the cookie-authenticated legacy consent form, bound to the session and request."""
    message = "\x1f".join(["oauth-authorize", session_token or "", client_id or "", redirect_uri or "", scope or "", state or ""])
    return hmac.new(app.config["SECRET_KEY"].encode(), message.encode(), hashlib.sha256).hexdigest()

def render_legacy_authorize_page(oauth_app, client_id, redirect_uri, scope, state, user=None, error=None, csrf_token="", nonce=""):
    filepath = os.path.join(app.root_path, "static", "legacy_authorize.html")
    with open(filepath, "r", encoding="utf-8") as f:
        html = f.read()

    if not is_registered_redirect_uri(oauth_app, redirect_uri):
        redirect_uri = ""
        if not error:
            error = "Invalid client ID or redirect URI."

    app_name = oauth_app.name if oauth_app else "Unknown Application"
    verified_badge = '<span class="badge">VERIFIED</span>' if (oauth_app and oauth_app.verified) else ''

    requested_scopes = [s for s in (scope.split() if scope else []) if s not in {"openid", "profile"}]

    scopes_html = ""
    if requested_scopes:
        for s in requested_scopes:
            desc = OAUTH_SCOPES.get(s, s)
            scopes_html += f'<li class="scope-item">{escape(desc)}</li>\n'
    else:
        scopes_html = '<li class="scope-item">Verify your identity (no personal data requested)</li>\n'

    user_bar = f'<div class="user-signed-in">Signed in as <strong>{escape(user.email)}</strong></div>' if user else ''
    error_box = f'<div class="error-message"><strong>Error:</strong> {escape(error)}</div>' if error else ''

    html = html.replace("<!--APP_NAME-->", str(escape(app_name)))
    html = html.replace("<!--VERIFIED_BADGE-->", verified_badge)
    html = html.replace("<!--SCOPES_LIST-->", scopes_html)
    html = html.replace("<!--CLIENT_ID-->", str(escape(client_id or "")))
    html = html.replace("<!--REDIRECT_URI-->", str(escape(redirect_uri)))
    html = html.replace("<!--SCOPE-->", str(escape(scope or "")))
    html = html.replace("<!--STATE-->", str(escape(state or "")))
    html = html.replace("<!--NONCE-->", str(escape(nonce or "")))
    html = html.replace("<!--CSRF_TOKEN-->", str(escape(csrf_token or "")))
    html = html.replace("<!--CANCEL_URL-->", str(escape(redirect_uri or "#")))
    html = html.replace("<!--USER_INFO_BAR-->", user_bar)
    html = html.replace("<!--ERROR_BOX-->", error_box)
    return html

def decode_session_token(token):
    """Decode a login JWT and require a matching active Session row; raises jwt.InvalidTokenError if revoked."""
    data = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
    session = Session.query.filter_by(token=token, user_id=data.get("user_id")).first()
    if not session:
        raise jwt.InvalidTokenError("Session has been revoked")
    return data

def update_session_activity(token):
    """Update last_active timestamp for the session associated with the token"""
    try:
        session = Session.query.filter_by(token=token).first()
        if session:
            session.last_active = datetime.now(timezone.utc)
            db.session.commit()
    except Exception as e:
        print(f"Error updating session activity: {str(e)}")
        db.session.rollback()
        
def calculate_security_score(user, sessions):
    score = 10.0
    reasons = []
    
    # Check number of active sessions
    session_count = len(sessions)
    if session_count > 3:
        deduction = min(3, (session_count - 3)) * 1.5
        score -= deduction
        reasons.append({
            'reason': f'You have {session_count} active sessions',
            'impact': f'-{deduction:.1f}',
            'action': 'review_sessions',
            'description': 'Having too many active sessions increases security risk'
        })
    
    # Check for inactive sessions (not used in last 7 days)
    current_time = datetime.now(timezone.utc)
    inactive_sessions = [s for s in sessions if s.last_active and (current_time - s.last_active.replace(tzinfo=timezone.utc)).days >= 7]
    if inactive_sessions:
        deduction = len(inactive_sessions) * 1.0
        score -= deduction
        reasons.append({
            'reason': f"{len(inactive_sessions)} inactive {'device' if len(inactive_sessions) == 1 else 'devices'} still signed in",
            'impact': f'-{deduction:.1f}',
            'action': 'end_inactive_sessions',
            'description': 'Consider ending sessions on devices you haven\'t used recently'
        })
    
    # NOTE: we cannot check whether the plaintext password is common after it
    # has been hashed - that check belongs at signup/password-change time.
    return max(0, round(score, 1)), reasons

# Add this function after other utility functions
def is_common_password(password):
    try:
        passwords_file = pathlib.Path(app.config['COMMON_PASSWORDS_FILE'])
        if not passwords_file.exists():
            os.makedirs(passwords_file.parent, exist_ok=True)
            with open(passwords_file, 'w') as f:
                f.write('password\n123456\nadmin\nqwerty\n12345678\n')
        
        with open(passwords_file, 'r') as f:
            common_passwords = set(line.strip().lower() for line in f)
            return password.lower() in common_passwords
    except Exception as e:
        print(f"Error checking common passwords: {str(e)}")
        return False

def validate_password_strength(password):
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one number"
    if is_common_password(password):
        return False, "Password is too common"
    return True, "Password is strong"

def safe_next_path(url, default="/dashboard"):
    if not url or not isinstance(url, str):
        return default
    if "\\" in url or any(ord(c) < 0x21 or ord(c) == 0x7f for c in url):
        return default
    if not url.startswith("/") or url.startswith("//"):
        return default
    try:
        parsed = urlparse(url)
    except ValueError:
        return default
    if parsed.scheme or parsed.netloc:
        return default
    return url

def is_registered_redirect_uri(oauth_app, redirect_uri):
    if not isinstance(redirect_uri, str) or not redirect_uri or not oauth_app or not oauth_app.redirect_uri:
        return False
    try:
        parsed = urlparse(redirect_uri)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.fragment:
        return False
    raw_uris = oauth_app.redirect_uri.split(',')
    return redirect_uri in raw_uris or redirect_uri in [uri.strip() for uri in raw_uris]

def validate_redirect_uri_for_registration(uri):
    if not isinstance(uri, str) or not uri or ',' in uri or '\\' in uri:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in uri):
        return False
    try:
        parsed = urlparse(uri)
    except ValueError:
        return False
    if not parsed.netloc or not parsed.hostname or parsed.fragment or '@' in parsed.netloc:
        return False
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1")

def send_verification_email(email, code):
    try:
        if not all([app.config['SMTP_USERNAME'], app.config['SMTP_PASSWORD'], app.config['SMTP_FROM_EMAIL']]):
            print("SMTP configuration is missing")
            return False

        msg = MIMEMultipart('alternative')
        msg['Subject'] = 'Verify Your Email - JoshAtticusID'
        msg['From'] = f"{app.config['SMTP_FROM_NAME']} <{app.config['SMTP_FROM_EMAIL']}>"
        msg['To'] = email

        text_content = render_template('emails/verify_email.txt', code=code)
        html_content = render_template('emails/verify_email.html', code=code)

        part1 = MIMEText(text_content, 'plain')
        part2 = MIMEText(html_content, 'html')
        msg.attach(part1)
        msg.attach(part2)

        with smtplib.SMTP(app.config['SMTP_SERVER'], app.config['SMTP_PORT']) as server:
            server.starttls()
            server.login(app.config['SMTP_USERNAME'], app.config['SMTP_PASSWORD'])
            server.send_message(msg)
        
        return True
    except Exception as e:
        print(f"Error sending email: {str(e)}")
        return False


def send_email(to_email, subject, text_content, html_content):
    """General email sending function"""
    try:
        if not all([app.config['SMTP_USERNAME'], app.config['SMTP_PASSWORD'], app.config['SMTP_FROM_EMAIL']]):
            print("SMTP configuration is missing")
            return False

        msg = MIMEMultipart('alternative')
        msg['Subject'] = subject
        msg['From'] = f"{app.config['SMTP_FROM_NAME']} <{app.config['SMTP_FROM_EMAIL']}>"
        msg['To'] = to_email

        part1 = MIMEText(text_content, 'plain')
        part2 = MIMEText(html_content, 'html')
        msg.attach(part1)
        msg.attach(part2)

        with smtplib.SMTP(app.config['SMTP_SERVER'], app.config['SMTP_PORT']) as server:
            server.starttls()
            server.login(app.config['SMTP_USERNAME'], app.config['SMTP_PASSWORD'])
            server.send_message(msg)
        
        return True
    except Exception as e:
        print(f"Error sending email: {str(e)}")
        return False


def send_legal_update_email(email, update_type):
    """Send email about legal document updates"""
    try:
        subject = "Important Update to Our Legal Documents"
        update_text = ""
        link = "https://id.joshattic.us/terms"
        
        if update_type == "terms":
            update_text = "Terms of Service"
            link = "https://id.joshattic.us/terms"
        elif update_type == "privacy":
            update_text = "Privacy Policy"
            link = "https://id.joshattic.us/privacy"
        else:
            update_text = "Terms of Service and Privacy Policy"
            link = "https://id.joshattic.us/terms"

        text_content = render_template('emails/legal_update.txt',
                                     update_text=update_text,
                                     link=link)
                                     
        html_content = render_template('emails/legal_update.html',
                                     update_text=update_text,
                                     link=link)
        
        return send_email(email, subject, text_content, html_content)

    except Exception as e:
        print(f"Error sending legal update email: {str(e)}")
        return False
        
        return True
    except Exception as e:
        print(f"Error sending email: {str(e)}")
        return False


def send_new_signin_email(user, device_info, location="Unknown"):
    """Send email notification for new sign-in"""
    try:
        if not all([app.config['SMTP_USERNAME'], app.config['SMTP_PASSWORD'], app.config['SMTP_FROM_EMAIL']]):
            print("SMTP configuration is missing")
            return False

        time_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        
        text_content = render_template('emails/new_signin.txt', 
                                     user_name=user.full_name, 
                                     device_info=device_info, 
                                     location=location,
                                     time=time_str)
                                     
        html_content = render_template('emails/new_signin.html',
                                     user_name=user.full_name, 
                                     device_info=device_info, 
                                     location=location,
                                     time=time_str)

        send_email(user.email, "New sign-in to JoshAtticusID", text_content, html_content)
    except Exception as e:
        print(f"Error sending new signin email: {str(e)}")
        return False


def send_oauth_authorization_email(user, app_name):
    """Send email notification for new OAuth app authorization"""
    current_time = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    text_content = render_template('emails/app_authorized.txt', user=user, app_name=app_name, time=current_time)
    html_content = render_template('emails/app_authorized.html', user=user, app_name=app_name, time=current_time)
    
    send_email(user.email, f"New App Authorized: {app_name}", text_content, html_content)


def send_app_banned_email(owner_email, app_name, reason):
    """Send email to app owner when their app is banned"""
    try:
        text_content = render_template('emails/app_banned.txt', app_name=app_name, reason=reason)
        html_content = render_template('emails/app_banned.html', app_name=app_name, reason=reason)
        
        send_email(owner_email, f"Your App '{app_name}' Has Been Banned", text_content, html_content)
    except Exception as e:
        print(f"Error sending app banned email: {str(e)}")


def send_app_verified_email(owner_email, app_name):
    """Send email to app owner when their app is verified"""
    try:
        user = User.query.filter_by(email=owner_email).first()
        owner_name = user.full_name if user else "Developer"

        text_content = render_template('emails/app_verified.txt', owner_name=owner_name, app_name=app_name)
        html_content = render_template('emails/app_verified.html', owner_name=owner_name, app_name=app_name)

        send_email(owner_email, f"Your App '{app_name}' Is Now Verified!", text_content, html_content)
    except Exception as e:
        print(f"Error sending app verified email: {str(e)}")


def send_app_unverified_email(owner_email, app_name, reason):
    """Send email to app owner when their app verification is removed"""
    text_content = render_template('emails/app_unverified.txt', app_name=app_name, reason=reason)
    html_content = render_template('emails/app_unverified.html', app_name=app_name, reason=reason)
    
    send_email(owner_email, f"Verification Removed: {app_name}", text_content, html_content)


def send_welcome_email(user):
    """Send welcome email to new users"""
    text_content = render_template('emails/welcome.txt', user=user)
    html_content = render_template('emails/welcome.html', user=user)
    
    send_email(user.email, "Welcome to JoshAtticusID! 🎉", text_content, html_content)


def send_password_reset_email(email, code):
    """Send password reset email with verification code"""
    text_content = render_template('emails/password_reset.txt', code=code)
    html_content = render_template('emails/password_reset.html', code=code)
    
    return send_email(email, "Password Reset Code - JoshAtticusID", text_content, html_content)


def generate_verification_code():
    return ''.join([str(secrets.randbelow(10)) for _ in range(6)])


def get_pending_code_record(model, email, pending_filter):
    """Return the newest pending code row for ``email``, deleting older duplicates."""
    records = model.query.filter_by(email=email, **pending_filter).order_by(model.id.desc()).all()
    for duplicate in records[1:]:
        db.session.delete(duplicate)
    return records[0] if records else None


def verify_one_time_code(model, email, code, pending_filter):
    """Check a code for the pending record of ``email``.

    Returns ``(record, None)`` on success or ``(None, reason)`` where reason is
    "invalid", "expired" or "locked". Each guess reserves an attempt atomically
    before comparing so concurrent guesses cannot exceed MAX_CODE_ATTEMPTS;
    the reservation is released only when the guess is correct.
    """
    max_attempts = app.config['MAX_CODE_ATTEMPTS']
    record = get_pending_code_record(model, email, pending_filter)
    if not record:
        return None, "invalid"
    if datetime.now(timezone.utc) > record.expires_at.replace(tzinfo=timezone.utc):
        return None, "expired"

    reserved = model.query.filter(
        model.id == record.id,
        model.attempts < max_attempts,
    ).update({model.attempts: model.attempts + 1}, synchronize_session=False)
    db.session.commit()
    if not reserved:
        return None, "locked"

    db.session.refresh(record)
    if not secrets.compare_digest(str(record.code).encode(), str(code).encode()):
        return None, "locked" if record.attempts >= max_attempts else "invalid"

    model.query.filter(model.id == record.id).update(
        {model.attempts: model.attempts - 1}, synchronize_session=False
    )
    db.session.commit()
    db.session.refresh(record)
    return record, None


def code_error_message(reason, kind):
    if reason == "expired":
        return f"{kind} code has expired"
    if reason == "locked":
        return f"Too many incorrect attempts. Please request a new {kind.lower()} code."
    return f"Invalid {kind.lower()} code"

def validate_file_upload(file):
    if not file or not file.filename:
        return False, "No file provided"
    
    allowed_extensions = {'png', 'jpg', 'jpeg'}
    filename = file.filename.lower()
    
    if not any(filename.endswith('.' + ext) for ext in allowed_extensions):
        return False, "Invalid file type"
    
    magic_numbers = {
        b'\x89PNG\r\n\x1a\n': 'png',
        b'\xff\xd8\xff': 'jpeg'
    }
    
    file.seek(0)
    header = file.read(8)
    file.seek(0)
    
    valid = False
    for magic, ftype in magic_numbers.items():
        if header.startswith(magic):
            valid = True
            break
    
    if not valid:
        return False, "File content does not match extension"
    
    return True, "Valid file"

@app.route("/account/create", methods=["POST"])
@limiter.limit(CODE_CHECK_IP_LIMIT)
@limiter.limit(CODE_CHECK_EMAIL_LIMIT, key_func=email_rate_limit_key)
def create_account():
    data = request.get_json()
    password = data.get("password")
    full_name = data.get("full_name")
    dob = data.get("dob")
    email = data.get("email")
    verification_code = data.get("verification_code")

    if not email or "@" not in email or len(email) > 100:
        return jsonify({"message": "Invalid email format"}), 400

    if not all([password, full_name, dob, verification_code]):
        return jsonify({"message": "Missing required fields"}), 400
    
    if len(full_name) > 100:
        return jsonify({"message": "Name is too long"}), 400

    valid, msg = validate_password_strength(password)
    if not valid:
        return jsonify({"message": msg}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({"message": "Email already exists"}), 409

    verification, reason = verify_one_time_code(
        EmailVerification, email, verification_code, {"verified": False}
    )
    if not verification:
        return jsonify({"message": code_error_message(reason, "Verification")}), 400

    try:
        dob_date = datetime.strptime(dob, "%Y-%m-%d").date()
        
        today = datetime.now().date()
        age = today.year - dob_date.year - ((today.month, today.day) < (dob_date.month, dob_date.day))
        if age < 13:
            return jsonify({"message": "You must be at least 13 years old to sign up."}), 400

        # Check if this is the first user (make them admin)
        user_count = User.query.count()
        is_first_user = user_count == 0

        new_user = User(
            full_name=full_name,
            dob=dob_date,
            email=email,
            email_verified=True,
            is_admin=is_first_user
        )
        new_user.set_password(password)
        
        verification.verified = True
        
        db.session.add(new_user)
        db.session.commit()
        
        # Send welcome email
        send_welcome_email(new_user)
        
        # Auto-login: Generate JWT token for the new user
        current_time = datetime.now(timezone.utc)
        session_id = str(uuid.uuid4())
        token = jwt.encode(
            {
                "user_id": new_user.id,
                "exp": current_time + timedelta(hours=2),
                "jti": session_id
            },
            app.config["SECRET_KEY"],
            algorithm="HS256"
        )
        db.session.add(Session(
            id=session_id,
            user_id=new_user.id,
            token=token,
            device_name=request.headers.get("User-Agent", "Unknown Device"),
            location="Unknown Location",
            last_active=current_time,
            created_at=current_time,
        ))
        db.session.commit()
        
        return jsonify({
            "message": "Account created successfully",
            "token": token
        }), 201
    except Exception as e:
        db.session.rollback()
        return jsonify({"message": "Error creating account"}), 500


@app.route("/account/send-verification", methods=["POST"])
@limiter.limit(CODE_REQUEST_IP_LIMIT)
@limiter.limit(CODE_REQUEST_EMAIL_LIMIT, key_func=email_rate_limit_key)
def send_verification():
    data = request.get_json()
    email = data.get("email")

    if not email or "@" not in email or len(email) > 100:
        return jsonify({"message": "Invalid email format"}), 400

    # Limit code-sending to prevent mail bombing and code-guessing assistance
    ip = client_ip()
    if rate_limit_check(f"sendver:ip:{ip}", 10, 3600) or rate_limit_check(f"sendver:email:{email.lower().strip()}", 5, 3600):
        return jsonify({"message": "Too many verification requests. Please try again later."}), 429

    if User.query.filter_by(email=email).first():
        return jsonify({"message": "Email already exists"}), 409

    code = generate_verification_code()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

    existing = get_pending_code_record(EmailVerification, email, {"verified": False})
    if existing:
        existing.code = code
        existing.expires_at = expires_at
        existing.attempts = 0
        existing.created_at = datetime.now(timezone.utc)
    else:
        verification = EmailVerification(
            email=email,
            code=code,
            expires_at=expires_at
        )
        db.session.add(verification)

    try:
        db.session.commit()
        
        if send_verification_email(email, code):
            return jsonify({"message": "Verification code sent"}), 200
        else:
            return jsonify({"message": "Error sending verification email"}), 500
    except Exception as e:
        db.session.rollback()
        return jsonify({"message": "Error processing request"}), 500


@app.route("/account/check-verification", methods=["POST"])
@limiter.limit(CODE_CHECK_IP_LIMIT)
@limiter.limit(CODE_CHECK_EMAIL_LIMIT, key_func=email_rate_limit_key)
def check_verification():
    data = request.get_json()
    email = data.get("email")
    code = data.get("code")

    if not email or not code:
        return jsonify({"valid": False, "message": "Missing email or code"}), 400

    if len(code) != 6:
        return jsonify({"valid": False, "message": "Code must be 6 digits"}), 400

    verification, reason = verify_one_time_code(EmailVerification, email, code, {"verified": False})
    if not verification:
        return jsonify({"valid": False, "message": code_error_message(reason, "Verification")}), 400

    return jsonify({"valid": True, "message": "Code is valid"}), 200


@app.route("/account/login", methods=["POST"])
@limiter.limit(LOGIN_IP_LIMIT)
@limiter.limit(LOGIN_EMAIL_LIMIT, key_func=email_rate_limit_key, deduct_when=is_failed_login)
def login():
    data = request.get_json()
    email = data.get("email")
    password = data.get("password")
    remember_me = data.get("remember_me", False)

    # Brute-force protection: 5 failures / 5 min per account, 30 / 15 min per IP
    ip = client_ip()
    email_rl_key = f"login:email:{(email or '').lower().strip()}"
    ip_rl_key = f"login:ip:{ip}"
    if rate_limit_check(email_rl_key, 5, 300) or rate_limit_check(ip_rl_key, 30, 900):
        return jsonify({"message": "Too many login attempts. Please try again later."}), 429

    user = User.query.filter_by(email=email).first()

    if user and user.check_password(password):
        current_time = datetime.now(timezone.utc)  # Get current UTC time
        
        # Default to 24 hours, extend to 30 days if remember_me is True
        expiration_delta = timedelta(days=30) if remember_me else timedelta(hours=24)
        session_id = str(uuid.uuid4())

        token = jwt.encode(
            {"user_id": user.id, "exp": current_time + expiration_delta, "jti": session_id},
            app.config["SECRET_KEY"],
            algorithm="HS256",
        )

        # Create new session with explicit timestamp
        session = Session(
            id=session_id,
            user_id=user.id,
            token=token,
            device_name=request.headers.get("User-Agent", "Unknown Device"),
            location="Unknown Location",
            last_active=current_time,
            created_at=current_time,
        )
        db.session.add(session)

        # Record login history with explicit timestamp
        login_record = LoginHistory(
            user_id=user.id,
            device_name=request.headers.get("User-Agent", "Unknown Device"),
            location="Unknown Location",
            timestamp=current_time,
        )
        db.session.add(login_record)

        db.session.commit()
        resp = jsonify({
            "token": token,
            "user": {
                "full_name": user.full_name,
                "email": user.email
            }
        })
        resp.set_cookie(
            "session_token",
            token,
            httponly=True,
            max_age=int(expiration_delta.total_seconds()),
            samesite="None",
            secure=True,
        )
        return resp

    # Record failed login for brute-force protection
    rate_limit_hit(email_rl_key)
    rate_limit_hit(ip_rl_key)
    return jsonify({"message": "Invalid credentials"}), 401


@app.route("/account/password-reset/request", methods=["POST"])
@limiter.limit(CODE_REQUEST_IP_LIMIT)
@limiter.limit(CODE_REQUEST_EMAIL_LIMIT, key_func=email_rate_limit_key)
def request_password_reset():
    """Request a password reset code"""
    data = request.get_json()
    email = data.get("email")

    if not email or "@" not in email or len(email) > 100:
        return jsonify({"message": "Invalid email format"}), 400

    # Limit reset-code requests (prevents mail bombing)
    ip = client_ip()
    if rate_limit_check(f"pwreset:ip:{ip}", 10, 3600) or rate_limit_check(f"pwreset:email:{email.lower().strip()}", 5, 3600):
        return jsonify({"message": "Too many reset requests. Please try again later."}), 429

    user = User.query.filter_by(email=email).first()
    if not user:
        # Don't reveal if user exists or not for security
        return jsonify({"message": "If an account exists with this email, a reset code has been sent"}), 200

    # Generate reset code
    code = generate_verification_code()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

    # Check for existing unused reset request
    existing = get_pending_code_record(PasswordReset, email, {"used": False})
    if existing:
        existing.code = code
        existing.expires_at = expires_at
        existing.attempts = 0
        existing.created_at = datetime.now(timezone.utc)
    else:
        reset_request = PasswordReset(
            email=email,
            code=code,
            expires_at=expires_at
        )
        db.session.add(reset_request)

    try:
        db.session.commit()
        
        if send_password_reset_email(email, code):
            return jsonify({"message": "If an account exists with this email, a reset code has been sent"}), 200
        else:
            return jsonify({"message": "Error sending reset email"}), 500
    except Exception as e:
        db.session.rollback()
        print(f"Error in password reset request: {str(e)}")
        return jsonify({"message": "Error processing request"}), 500


@app.route("/account/password-reset/verify", methods=["POST"])
@limiter.limit(CODE_CHECK_IP_LIMIT)
@limiter.limit(CODE_CHECK_EMAIL_LIMIT, key_func=email_rate_limit_key)
def verify_password_reset():
    """Verify the password reset code"""
    data = request.get_json()
    email = data.get("email")
    code = data.get("code")

    if not email or not code:
        return jsonify({"valid": False, "message": "Missing email or code"}), 400

    if len(code) != 6:
        return jsonify({"valid": False, "message": "Code must be 6 digits"}), 400

    reset_request, reason = verify_one_time_code(PasswordReset, email, code, {"used": False})
    if not reset_request:
        return jsonify({"valid": False, "message": code_error_message(reason, "Reset")}), 400

    return jsonify({"valid": True, "message": "Code is valid"}), 200


@app.route("/account/password-reset/complete", methods=["POST"])
@limiter.limit(CODE_CHECK_IP_LIMIT)
@limiter.limit(CODE_CHECK_EMAIL_LIMIT, key_func=email_rate_limit_key)
def complete_password_reset():
    """Complete the password reset with new password"""
    data = request.get_json()
    email = data.get("email")
    code = data.get("code")
    new_password = data.get("new_password")

    if not all([email, code, new_password]):
        return jsonify({"message": "Missing required fields"}), 400

    # Validate password strength
    valid, msg = validate_password_strength(new_password)
    if not valid:
        return jsonify({"message": msg}), 400

    # Find the reset request
    reset_request, reason = verify_one_time_code(PasswordReset, email, code, {"used": False})
    if not reset_request:
        return jsonify({"message": code_error_message(reason, "Reset")}), 400

    # Find user and update password
    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"message": "User not found"}), 404

    try:
        user.set_password(new_password)
        reset_request.used = True
        
        # End all existing sessions for security
        Session.query.filter_by(user_id=user.id).delete()
        
        db.session.commit()
        
        return jsonify({"message": "Password reset successfully"}), 200
    except Exception as e:
        db.session.rollback()
        print(f"Error completing password reset: {str(e)}")
        return jsonify({"message": "Error resetting password"}), 500


@app.route("/account/exists", methods=["POST"])
def check_user():
    # Rate limit to slow down account enumeration
    ip = client_ip()
    if rate_limit_check(f"exists:ip:{ip}", 30, 3600):
        return jsonify({"message": "Too many requests. Please try again later."}), 429

    data = request.get_json()
    email = data.get("email")

    user = User.query.filter_by(email=email).first()
    if user:
        return jsonify({"message": "User found"})
    return jsonify({"message": "User not found"}), 404


@app.route("/account/verify", methods=["POST"])
def verify():
    token = request.get_json().get("token")
    try:
        data = decode_session_token(token)
        update_session_activity(token)  # Add this line
        return jsonify({"user_id": data["user_id"]})
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/account/details", methods=["GET"])
def get_user_details():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        update_session_activity(token)  # Add this line
        user = User.query.get(data["user_id"])

        if not user:
            return jsonify({"message": "Invalid or revoked token"}), 401

        return jsonify(
            {
                "full_name": user.full_name,
                "email": user.email,
                "dob": user.dob.strftime("%Y-%m-%d"),
                "profile_picture": user.profile_picture,
                "email_verified": user.email_verified,
            }
        )
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        print(f"Error in get_user_details: {str(e)}")
        return jsonify({"message": "Internal server error"}), 500


@app.route("/account/profile-picture", methods=["POST"])
def upload_profile_picture():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])

        if "file" not in request.files:
            return jsonify({"message": "No file provided"}), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({"message": "No file selected"}), 400

        valid, msg = validate_file_upload(file)
        if not valid:
            return jsonify({"message": msg}), 400

        ext = file.filename.rsplit('.', 1)[1].lower()
        filename = secure_filename(f"{user.id}_{secrets.token_hex(8)}.{ext}")
        filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)

        if user.profile_picture:
            old_file = os.path.join(app.config["UPLOAD_FOLDER"], user.profile_picture)
            if os.path.exists(old_file):
                os.remove(old_file)

        file.save(filepath)
        user.profile_picture = filename
        db.session.commit()

        return jsonify({"message": "Profile picture updated", "filename": filename})

    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        return jsonify({"message": "Error uploading file"}), 500


@app.route("/account/recommendations", methods=["GET"])
def get_recommendations():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"error": "Unauthorized"}), 401

    session = Session.query.filter_by(token=token).first()
    if not session:
        return jsonify({"error": "Invalid token"}), 401

    user = User.query.get(session.user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    recommendations = []
    
    if not user.has_acknowledged_legal_update:
        recommendations.append({
            'title': 'Review our updated terms',
            'description': 'We\'ve updated our Privacy Policy and Terms of Service. Please take a moment to review them.',
            'action': 'redirect',
            'action_url': '/legal'
        })

    # Placeholder for other recommendations
    # Example: recommendations.append({'title': 'Enable 2FA', 'description': 'Add an extra layer of security to your account'})

    return jsonify(recommendations)


# Add function to clean expired sessions
def remove_expired_sessions():
    current_time = datetime.now(timezone.utc)
    try:
        expired_sessions = Session.query.all()
        for session in expired_sessions:
            try:
                jwt.decode(
                    session.token, app.config["SECRET_KEY"], algorithms=["HS256"]
                )
            except jwt.ExpiredSignatureError:
                # Create login history record for expired session
                login_record = LoginHistory(
                    user_id=session.user_id,
                    device_name=session.device_name,
                    location=session.location,
                    timestamp=current_time,
                    action="expired",
                )
                db.session.add(login_record)
                db.session.delete(session)
        db.session.commit()
    except Exception as e:
        print(f"Error cleaning expired sessions: {str(e)}")
        db.session.rollback()


# Modify get_security_data to clean expired sessions and include action
@app.route("/account/security", methods=["GET"])
def get_security_data():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        # Clean expired sessions first
        remove_expired_sessions()
        update_session_activity(token)

        # Verify token
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])

        if not user:
            return jsonify({"message": "User not found"}), 404

        # Calculate security score before converting sessions to dict
        security_score, score_reasons = calculate_security_score(user, user.sessions)

        sessions = [
            {
                "id": session.id,
                "deviceName": session.device_name,
                "location": session.location,
                "lastActive": session.last_active.isoformat(),
                "current": session.token == token,
            }
            for session in user.sessions
        ]

        login_history_query = (
            LoginHistory.query.filter_by(user_id=user.id)
            .order_by(LoginHistory.timestamp.desc())
            .limit(10)
            .all()
        )

        login_history = [
            {
                "deviceName": log.device_name,
                "location": log.location,
                "timestamp": log.timestamp.isoformat(),
                "action": log.action,
            }
            for log in login_history_query
        ]

        recommendations = []
        if security_score < 6:
            recommendations.append({
                'type': 'security_review',
                'message': 'Review security suggestions to improve your security score',
                'action': 'review_security'
            })

        return jsonify({
            'sessions': sessions,
            'loginHistory': login_history,
            'securityScore': security_score,
            'scoreReasons': score_reasons,
            'recommendations': recommendations,
            'allowLegacySignin': getattr(user, 'allow_legacy_signin', True)
        })
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        print(f"Security data error: {str(e)}")
        return jsonify({"message": "Internal server error"}), 500


@app.route("/account/security/toggle-legacy-signin", methods=["POST"])
def toggle_legacy_signin():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        if not user:
            return jsonify({"message": "User not found"}), 404

        req_json = request.get_json() or {}
        if "allow_legacy_signin" in req_json:
            user.allow_legacy_signin = bool(req_json["allow_legacy_signin"])
        else:
            user.allow_legacy_signin = not user.allow_legacy_signin

        db.session.commit()
        return jsonify({
            "message": "Legacy sign-in setting updated",
            "allow_legacy_signin": user.allow_legacy_signin
        }), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        db.session.rollback()
        print(f"Error toggling legacy signin: {str(e)}")
        return jsonify({"message": "Error updating legacy signin setting"}), 500


# Modify end_session route to record the action
@app.route("/account/end-session", methods=["POST"])
def end_session():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        session_id = request.json.get("sessionId")

        session = Session.query.filter_by(id=session_id, user_id=user.id).first()
        if session:
            # Record session end in login history
            login_record = LoginHistory(
                user_id=user.id,
                device_name=session.device_name,
                location=session.location,
                timestamp=datetime.now(timezone.utc),
                action="ended",
            )
            db.session.add(login_record)
            db.session.delete(session)
            db.session.commit()
            return jsonify({"message": "Session ended successfully"})

        return jsonify({"message": "Session not found"}), 404
    except:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/account/logout", methods=["POST"])
def logout():
    token = request.headers.get("Authorization") or request.cookies.get("session_token")
    if token:
        try:
            data = decode_session_token(token)
            session = Session.query.filter_by(token=token, user_id=data["user_id"]).first()
            if session:
                db.session.add(LoginHistory(
                    user_id=data["user_id"],
                    device_name=session.device_name,
                    location=session.location,
                    timestamp=datetime.now(timezone.utc),
                    action="ended",
                ))
                db.session.delete(session)
                db.session.commit()
        except Exception:
            db.session.rollback()

    resp = jsonify({"message": "Logged out successfully"})
    resp.delete_cookie("session_token", samesite="None", secure=True)
    return resp


@app.route("/oauth/authorize", methods=["GET", "POST"])
def oauth_authorize():
    if request.method == "GET":
        client_id = request.args.get("client_id")
        redirect_uri = request.args.get("redirect_uri")
        scope = request.args.get("scope", "")
        state = request.args.get("state")
        legacy_override = request.args.get("legacy") == "1"
        
        if not state or len(state) < 8:
            return jsonify({
                "error": "invalid_request",
                "error_description": "State parameter is required for security"
            }), 400

        oauth_app, error = get_oauth_app(client_id=client_id)
        if error:
            return error
        if not oauth_app:
            return jsonify({
                "error": "invalid_client",
                "error_description": "No application found with this client ID"
            }), 400
        
        # Validate redirect URI: must EXACTLY match a registered URI (RFC 6749 3.1.2).
        # Prefix matching is unsafe (registered /auth would also accept /auth/evil),
        # and the requested URI is deliberately not echoed back in errors.
        if not is_registered_redirect_uri(oauth_app, redirect_uri):
            return jsonify({
                "error": "invalid_redirect_uri",
                "error_description": "The redirect URI must exactly match one of the registered URIs"
            }), 400

        requested_scopes = scope.split()
        if not all(s in OAUTH_SCOPES for s in requested_scopes):
            return jsonify({
                "error": "invalid_scope",
                "error_description": f"Invalid scopes: {[s for s in requested_scopes if s not in OAUTH_SCOPES]}"
            }), 400

        user_agent = request.headers.get("User-Agent", "")
        if is_legacy_browser(user_agent, legacy_override):
            token = request.cookies.get("session_token") or request.headers.get("Authorization")
            user = None
            if token:
                try:
                    data = decode_session_token(token)
                    user = User.query.get(data.get("user_id"))
                except Exception:
                    user = None

            if not user:
                from urllib.parse import quote
                current_path = request.full_path if request.query_string else request.path
                return redirect(f"/?legacy=1&error=login_required&next={quote(current_path)}")

            if not getattr(user, 'allow_legacy_signin', True):
                return redirect("/?legacy=1&error=legacy_disabled")

            csrf_token = oauth_authorize_csrf_token(token, client_id, redirect_uri, scope, state)
            nonce = request.args.get("nonce") or ""
            return render_legacy_authorize_page(oauth_app, client_id, redirect_uri, scope, state, user=user, csrf_token=csrf_token, nonce=nonce)

        return send_from_directory("static/dist", "index.html")

    explicit_token = request.headers.get("Authorization") or request.form.get("token")
    token = explicit_token or request.cookies.get("session_token")
    token_from_cookie = not explicit_token
    if not token:
        if request.form.get("legacy") == "1" or is_legacy_browser(request.headers.get("User-Agent", "")):
            return redirect("/?legacy=1&error=login_required")
        return jsonify({"error": "invalid_request", "error_description": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        if not user:
            return jsonify({"error": "invalid_request", "error_description": "User not found"}), 404

        if not getattr(user, 'allow_legacy_signin', True):
            if request.form.get("legacy") == "1" or is_legacy_browser(request.headers.get("User-Agent", "")):
                return redirect("/?legacy=1&error=legacy_disabled")
            return jsonify({"error": "access_denied", "error_description": "Legacy device sign-ins are disabled for this account."}), 403
        
        if request.is_json:
            client_id = request.json.get("client_id")
            scope = request.json.get("scope", "")
            redirect_uri = request.json.get("redirect_uri")
            state = request.json.get("state")
        else:
            client_id = request.form.get("client_id")
            scope = request.form.get("scope", "")
            redirect_uri = request.form.get("redirect_uri")
            state = request.form.get("state")
        
        if not state or len(state) < 8:
            return jsonify({"error": "invalid_request", "error_description": "State parameter is required"}), 400
        
        oauth_app, error = get_oauth_app(client_id=client_id)
        if error:
            return error
        if not oauth_app:
            return jsonify({"error": "invalid_client"}), 400

        if token_from_cookie:
            submitted_csrf = request.form.get("csrf_token") or ""
            expected_csrf = oauth_authorize_csrf_token(token, client_id, redirect_uri, scope, state)
            if not hmac.compare_digest(submitted_csrf, expected_csrf):
                return jsonify({"error": "invalid_request", "error_description": "Invalid or missing CSRF token"}), 403
        
        # Validate redirect URI: must EXACTLY match a registered URI (RFC 6749 3.1.2)
        if not is_registered_redirect_uri(oauth_app, redirect_uri):
            return jsonify({"error": "invalid_redirect_uri"}), 400

        # PKCE (RFC 7636) & OIDC nonce
        params_source = request.json if request.is_json else request.form
        nonce = (params_source.get("nonce") or "").strip() or None
        code_challenge = params_source.get("code_challenge")
        code_challenge_method = params_source.get("code_challenge_method", "S256")
        if code_challenge:
            if code_challenge_method != "S256":
                return jsonify({"error": "invalid_request", "error_description": "Only S256 PKCE is supported"}), 400
            if not (43 <= len(code_challenge) <= 128):
                return jsonify({"error": "invalid_request", "error_description": "Invalid code_challenge length"}), 400

        requested_scopes = scope.split()
        if not all(s in OAUTH_SCOPES for s in requested_scopes):
            return jsonify({"error": "invalid_scope"}), 400
        code = secrets.token_urlsafe(32)
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
        oauth_code = OAuthCode(
            user_id=user.id,
            app_id=oauth_app.id,
            code=code,
            redirect_uri=redirect_uri,
            scopes=scope,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method="S256" if code_challenge else None,
            expires_at=expires_at
        )
        db.session.add(oauth_code)
        db.session.commit()
        from urllib.parse import urlencode
        params = {"code": code}
        if state:
            params["state"] = state
        redirect_url = f"{redirect_uri}?{urlencode(params)}"
        return redirect(redirect_url)
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "invalid_token", "error_description": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid_token", "error_description": "Invalid token"}), 401
    except Exception as e:
        db.session.rollback()
        print(f"Error in OAuth authorize: {str(e)}")
        return jsonify({"error": "server_error"}), 500

@app.route("/oauth/check-authorization", methods=["GET"])
def check_authorization():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"error": "missing_token"}), 401
        
    try:
        data = decode_session_token(token)
        user_id = data["user_id"]
    except:
        return jsonify({"error": "invalid_token"}), 401

    client_id = request.args.get("client_id")
    requested_scopes = request.args.get("scope", "").split()
    
    if not client_id:
        return jsonify({"error": "missing_client_id"}), 400
        
    oauth_app, error = get_oauth_app(client_id=client_id)
    if error:
        return error
    if not oauth_app:
        return jsonify({"error": "invalid_client"}), 404
        
    auth = OAuthAuthorization.query.filter_by(user_id=user_id, app_id=oauth_app.id).first()
    
    if not auth:
        return jsonify({
            "authorized": False,
            "requires_consent": True
        })
        
    # Check scopes
    existing_scopes = auth.scopes.split()
    missing_scopes = [s for s in requested_scopes if s not in existing_scopes]
    
    # Logic: Show consent if missing scopes OR usage_count % 4 == 0 (meaning this is the 4th, 8th, etc. time)
    # We check (usage_count + 1) because usage_count will be incremented after this flow completes
    requires_consent = bool(missing_scopes) or ((auth.usage_count + 1) % 4 == 0)
    
    return jsonify({
        "authorized": True,
        "requires_consent": requires_consent,
        "usage_count": auth.usage_count,
        "missing_scopes": missing_scopes
    })

@app.route("/oauth/app-info", methods=["GET"])
def get_oauth_app_info():
    client_id = request.args.get("client_id")
    if not client_id:
        return jsonify({"error": "missing_client_id"}), 400
        
    oauth_app, error = get_oauth_app(client_id=client_id)
    if error:
        return error
    if not oauth_app:
        return jsonify({"error": "invalid_client"}), 404

    return jsonify({
        "name": oauth_app.name,
        "verified": oauth_app.verified,
        "scope_descriptions": OAUTH_SCOPES
    })
    
@app.route("/oauth/approve", methods=["POST"])
def oauth_approve():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        # Verify user token
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user:
            return jsonify({"message": "User not found"}), 404

        # Get OAuth parameters
        client_id = request.json.get("client_id")
        scope = request.json.get("scope", "")
        redirect_uri = request.json.get("redirect_uri")

        oauth_app, error = get_oauth_app(client_id=client_id)
        if error:
            return error
        if not oauth_app:
            return jsonify({"error": "invalid_client"}), 400

        # Validate redirect_uri
        if not redirect_uri:
            return jsonify({"error": "invalid_request", "details": "Missing redirect_uri"}), 400
        
        # Validate redirect URI: must EXACTLY match a registered URI (RFC 6749 3.1.2)
        if not is_registered_redirect_uri(oauth_app, redirect_uri):
            return jsonify({
                "error": "invalid_redirect_uri",
                "details": "The redirect URI must exactly match one of the registered URIs"
            }), 400

        # Validate scopes
        requested_scopes = scope.split()
        if not all(s in OAUTH_SCOPES for s in requested_scopes):
            return jsonify({"error": "invalid_scope"}), 400

        # Check for existing authorization
        existing_auth = OAuthAuthorization.query.filter_by(
            user_id=user.id,
            app_id=oauth_app.id
        ).first()

        if existing_auth:
            # Update existing authorization
            existing_auth.last_used = datetime.now(timezone.utc)
            existing_auth.scopes = scope  # Update scopes in case they changed
            auth = existing_auth
        else:
            # Create new authorization
            auth = OAuthAuthorization(
                user_id=user.id,
                app_id=oauth_app.id,
                scopes=scope,
                access_token=secrets.token_urlsafe(48)
            )
            db.session.add(auth)
            
            # Send email notification for new authorization (not for re-login)
            send_oauth_authorization_email(user, oauth_app.name)

        db.session.commit()

        return jsonify({
            "code": auth.id,
            "redirect_uri": redirect_uri
        })

    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        db.session.rollback()
        print(f"Error approving OAuth request: {str(e)}")
        return jsonify({"message": "Internal server error"}), 500

@app.route("/oauth/token", methods=["POST"])
def oauth_token():
    # Start with empty client credentials
    client_id = None
    client_secret = None

    # First, try to get credentials from HTTP Basic Auth header (the secure, preferred method)
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Basic "):
        try:
            # The header is "Basic BASE64_STRING", so we split and take the second part
            encoded_creds = auth_header.split(" ", 1)[1]
            # Decode from base64
            decoded_creds = base64.b64decode(encoded_creds).decode("utf-8")
            # Split "client_id:client_secret" into two parts
            client_id, client_secret = decoded_creds.split(":", 1)
        except (ValueError, TypeError):
            return jsonify({"error": "invalid_request", "error_description": "Malformed Authorization header"}), 400

    # If they were not in the header, fall back to checking the request body
    if not client_id:
        client_id = request.form.get("client_id")
        client_secret = request.form.get("client_secret")

    # Now, validate the credentials we found
    if not client_id:
        return jsonify({"error": "invalid_request", "error_description": "Client credentials not provided"}), 400

    oauth_app, error = get_oauth_app(client_id=client_id, client_secret=client_secret)
    if error:
        return jsonify({"error": "unauthorized_client", "error_description": BANNED_APP_ERROR_DESCRIPTION}), 400
    if not oauth_app:
        return jsonify({"error": "invalid_client"}), 401

    grant_type = request.form.get("grant_type")
    code = request.form.get("code")
    redirect_uri = request.form.get("redirect_uri")

    if grant_type != "authorization_code":
        return jsonify({"message": "Unsupported grant_type"}), 400

    oauth_code = OAuthCode.query.filter_by(code=code, app_id=oauth_app.id).first()
    if not oauth_code:
        return jsonify({"message": "Invalid authorization code"}), 400
    # Ensure expires_at is timezone-aware before comparison
    expires_at = oauth_code.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        return jsonify({"message": "Expired authorization code"}), 400

    # Redirect URI must match both a registered URI and the one used at authorize time
    if not is_registered_redirect_uri(oauth_app, redirect_uri):
        return jsonify({"message": "Invalid redirect_uri"}), 400

    if oauth_code.redirect_uri != redirect_uri:
        return jsonify({"message": "Redirect URI mismatch"}), 400

    # PKCE verification (RFC 7636): required when a challenge was stored at
    # authorize time. Protects against authorization-code interception.
    if oauth_code.code_challenge:
        code_verifier = request.form.get("code_verifier", "")
        if not (43 <= len(code_verifier) <= 128):
            return jsonify({"error": "invalid_request", "error_description": "PKCE code_verifier is required"}), 400
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        computed_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("utf-8")
        if computed_challenge != oauth_code.code_challenge:
            return jsonify({"error": "invalid_grant", "error_description": "PKCE verification failed"}), 400

    # Atomically claim the code so concurrent requests cannot replay it
    claimed = OAuthCode.query.filter_by(id=oauth_code.id, used=False).update({"used": True})
    db.session.commit()
    if claimed == 0:
        return jsonify({"message": "Authorization code already used"}), 400

    now_utc = datetime.now(timezone.utc)
    token_expires_at = now_utc + timedelta(hours=1)  # matches advertised expires_in: 3600
    access_token = secrets.token_urlsafe(48)
    access_token_expires_at = datetime.now(timezone.utc) + timedelta(seconds=ACCESS_TOKEN_LIFETIME_SECONDS)
    auth = OAuthAuthorization.query.filter_by(user_id=oauth_code.user_id, app_id=oauth_app.id).first()
    if not auth:
        auth = OAuthAuthorization(
            user_id=oauth_code.user_id,
            app_id=oauth_app.id,
            scopes=oauth_code.scopes,
            access_token=access_token,
            access_token_expires_at=access_token_expires_at,
            expires_at=token_expires_at,
            usage_count=1
        )
        db.session.add(auth)
    else:
        auth.scopes = oauth_code.scopes
        auth.access_token = access_token
        auth.access_token_expires_at = access_token_expires_at
        auth.usage_count = (auth.usage_count or 0) + 1
        auth.last_used = now_utc
        auth.expires_at = token_expires_at
    db.session.commit()

    response_data = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_LIFETIME_SECONDS,
        "scope": oauth_code.scopes,
    }

    scopes_list = oauth_code.scopes.split()
    if "openid" in scopes_list:
        user = User.query.get(oauth_code.user_id)
        base_url = get_public_base_url()
        id_token_payload = {
            "iss": base_url,
            "sub": str(user.id),
            "aud": oauth_app.client_id,
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
            "iat": datetime.now(timezone.utc),
        }
        if oauth_code.nonce:
            id_token_payload["nonce"] = oauth_code.nonce
        
        if "name" in scopes_list:
            id_token_payload["name"] = user.full_name
        if "email" in scopes_list:
            id_token_payload["email"] = user.email
            id_token_payload["email_verified"] = user.email_verified
        if "dob" in scopes_list:
            id_token_payload["birthdate"] = user.dob.strftime("%Y-%m-%d")
        if "profile_picture" in scopes_list:
            if user.profile_picture:
                id_token_payload["picture"] = f"{base_url}/static/uploads/{user.profile_picture}"
            else:
                id_token_payload["picture"] = f"{base_url}/static/uploads/default.png"
                
        id_token = jwt.encode(
            id_token_payload, 
            app.config["JWT_PRIVATE_KEY"], 
            algorithm="RS256", 
            headers={"kid": app.config["JWT_KID"]}
        )
        response_data["id_token"] = id_token

    return jsonify(response_data)


@app.route("/oauth/token/revoke", methods=["POST"])
def oauth_revoke():
    # RFC 7009: revocation requires client authentication, and clients may only
    # revoke their own tokens
    client = authenticate_client()
    if not client:
        return jsonify({"error": "invalid_client"}), 401

    token = request.form.get("token")
    token_type_hint = request.form.get("token_type_hint", "access_token")
    
    if not token:
        return jsonify({"error": "invalid_request"}), 400
    
    auth = OAuthAuthorization.query.filter_by(access_token=token, app_id=client.id).first()
    if auth:
        db.session.delete(auth)
        db.session.commit()
    
    return '', 200


@app.route("/oauth/token/introspect", methods=["POST"])
def oauth_introspect():
    # RFC 7662: introspection requires client authentication; clients may only
    # introspect tokens that were issued to them
    client = authenticate_client()
    if not client:
        return jsonify({"active": False}), 401

    token = request.form.get("token")
    
    if not token:
        return jsonify({"active": False}), 200
    
    auth = OAuthAuthorization.query.filter_by(access_token=token).first()
    
    if not auth or auth.app_id != client.id or auth.is_access_token_expired():
        return jsonify({"active": False}), 200
    
    user = User.query.get(auth.user_id)
    token_app = OAuthApp.query.get(auth.app_id)
    
    if not user or not token_app or token_app.banned:
        return jsonify({"active": False}), 200
    
    return jsonify({
        "active": True,
        "scope": auth.scopes,
        "client_id": token_app.client_id,
        "username": user.email,
        "token_type": "Bearer",
        "sub": str(user.id)
    })

@app.route("/oauth/userinfo", methods=["GET", "POST"])
def oauth_userinfo():
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "invalid_token"}), 401
    access_token = auth_header.split(" ")[1]
    auth = OAuthAuthorization.query.filter_by(access_token=access_token).first()
    if not auth or auth.is_access_token_expired():
        return jsonify({"error": "invalid_token"}), 401
    oauth_app = OAuthApp.query.get(auth.app_id)
    if not oauth_app or oauth_app.banned:
        return jsonify({"error": "invalid_token"}), 401

    # Enforce the advertised 1-hour access token lifetime
    if oauth_access_token_expired(auth):
        db.session.delete(auth)
        db.session.commit()
        return jsonify({"error": "invalid_token"}), 401
    
    auth.last_used = datetime.now(timezone.utc)
    db.session.commit()
    
    user = User.query.get(auth.user_id)
    scopes = auth.scopes.split()
    response = {
        "sub": str(user.id)
    }
    if "name" in scopes:
        response["name"] = user.full_name
    if "dob" in scopes:
        response["birthdate"] = user.dob.strftime("%Y-%m-%d")
    if "email" in scopes:
        response["email"] = user.email
        response["email_verified"] = user.email_verified
    if "profile_picture" in scopes:
        base_url = get_public_base_url()
        if user.profile_picture:
            response["picture"] = f"{base_url}/static/uploads/{user.profile_picture}"
        else:
            response["picture"] = f"{base_url}/static/uploads/default.png"
    return jsonify(response)


@app.route("/account/authorized-apps", methods=["GET"])
def get_authorized_apps():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])

        if not user:
            return jsonify({"message": "User not found"}), 404

        authorizations = OAuthAuthorization.query.filter_by(user_id=user.id).all()
        apps = []

        for auth in authorizations:
            oauth_app = OAuthApp.query.get(auth.app_id)
            if oauth_app:
                apps.append(
                    {
                        "id": auth.id,
                        "name": oauth_app.name,
                        "website": oauth_app.website,
                        "verified": oauth_app.verified,
                        "scopes": auth.scopes.split() if auth.scopes else [],
                        "last_used": (
                            auth.last_used.isoformat() if auth.last_used else None
                        ),
                        "created_at": (
                            auth.created_at.isoformat() if auth.created_at else None
                        ),
                    }
                )

        return jsonify({"apps": apps})

    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        print(f"Error getting authorized apps: {str(e)}")
        return jsonify({"message": "Internal server error"}), 500


@app.route("/account/revoke-app", methods=["POST"])
def revoke_app():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        auth_id = request.json.get("app_id")  # This is actually the authorization ID

        if not user:
            return jsonify({"message": "User not found"}), 404

        # Look up authorization by ID and verify it belongs to the user
        auth = OAuthAuthorization.query.filter_by(
            id=auth_id, user_id=user.id
        ).first()

        if not auth:
            return jsonify({"message": "Authorization not found"}), 404

        db.session.delete(auth)
        db.session.commit()

        return jsonify({"message": "App access revoked successfully"})

    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401
    except Exception as e:
        print(f"Error revoking app: {str(e)}")
        return jsonify({"message": "Internal server error"}), 500


@app.route("/account/developer/apps", methods=["GET"])
def get_developer_apps():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Authorization token is missing"}), 401

    try:
        payload = decode_session_token(token)
        user_id = payload["user_id"]
        
        try:
            # Try to filter by user_id (works if migration has been applied)
            apps = OAuthApp.query.filter_by(user_id=user_id).all()
        except Exception as e:
            # If filtering by user_id fails, the column might not exist yet
            if "user_id" in str(e):
                # Try to run migrations
                perform_migrations()
                # After migration, try again with user_id filter
                try:
                    apps = OAuthApp.query.filter_by(user_id=user_id).all()
                except:
                    # If it still fails, return all apps (fallback for backward compatibility)
                    apps = OAuthApp.query.all()
            else:
                # Some other error occurred
                return jsonify({"message": "Error retrieving applications"}), 500

        return jsonify({
            "apps": [{
                "id": app.id,
                "name": app.name,
                "short_name": app.short_name,
                "client_id": app.client_id,
                "redirect_uri": app.redirect_uri,
                "website": app.website,
                "signin_url": app.signin_url,
                "icon": app.icon,
                "created_at": app.created_at.isoformat(),
                "verified": app.verified,
                "featured": app.featured
            } for app in apps]
        })

    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid or expired token"}), 401
    except Exception as e:
        print(f"Error listing developer apps: {str(e)}")
        return jsonify({"message": "Internal server error"}), 500


@app.route("/account/developer/apps", methods=["POST"])
def create_developer_app():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Authorization token is missing"}), 401

    try:
        payload = decode_session_token(token)
        user_id = payload["user_id"]
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid or expired token"}), 401

    data = request.get_json()
    name = data.get("name")
    short_name = (data.get("short_name") or "").strip()[:30] or None
    redirect_uris = data.get("redirect_uris")
    website = data.get("website")
    signin_url = (data.get("signin_url") or "").strip() or None

    if signin_url:
        parsed_signin = urlparse(signin_url)
        if parsed_signin.scheme not in ("http", "https") or not parsed_signin.netloc:
            return jsonify({"message": "Invalid sign-in URL"}), 400

    if not name or not redirect_uris or not isinstance(redirect_uris, list) or len(redirect_uris) == 0:
        return jsonify({"message": "Application name and at least one redirect URI are required"}), 400
    
    if len(redirect_uris) > 10:
        return jsonify({"message": "You can only have up to 10 redirect URIs"}), 400

    for uri in redirect_uris:
        if not validate_redirect_uri_for_registration(uri):
            return jsonify({"message": f"Invalid redirect URI: {uri}. Redirect URIs must use https (http is only allowed for localhost)"}), 400

    try:
        new_app = OAuthApp(
            user_id=user_id,
            name=name,
            short_name=short_name,
            client_id=secrets.token_hex(16),
            client_secret=secrets.token_hex(32),
            redirect_uri=",".join(redirect_uris),
            website=website,
            signin_url=signin_url,
        )
        db.session.add(new_app)
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        # If there's an error with user_id column, try to perform the migration
        if "user_id" in str(e):
            try:
                perform_migrations()
                # Try again after migration
                new_app = OAuthApp(
                    user_id=user_id,
                    name=name,
                    client_id=secrets.token_hex(16),
                    client_secret=secrets.token_hex(32),
                    redirect_uri=",".join(redirect_uris),
                    website=website,
                )
                db.session.add(new_app)
                db.session.commit()
            except Exception as e2:
                return jsonify({"message": "Error creating application"}), 500
        else:
            return jsonify({"message": "Error creating application"}), 500

    return jsonify({
        "message": "Application created successfully",
        "app": {
            "id": new_app.id,
            "name": new_app.name,
            "client_id": new_app.client_id,
            "client_secret": new_app.client_secret, # Important: only show this once
            "redirect_uris": new_app.redirect_uri.split(','),
            "website": new_app.website,
            "created_at": new_app.created_at.isoformat(),
        }
    }), 201


@app.route("/account/developer/apps/<app_id>", methods=["PUT"])
def update_developer_app(app_id):
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Authorization token is missing"}), 401

    try:
        payload = decode_session_token(token)
        user_id = payload["user_id"]
        
        try:
            # Try to filter by user_id (works if migration has been applied)
            app_to_update = OAuthApp.query.filter_by(id=app_id, user_id=user_id).first()
        except Exception as e:
            # If filtering by user_id fails, the column might not exist yet
            if "user_id" in str(e):
                # Run migrations
                perform_migrations()
                # After migration, try a simpler query without user_id filtering
                app_to_update = OAuthApp.query.filter_by(id=app_id).first()
            else:
                return jsonify({"message": f"Error retrieving app: {str(e)}"}), 500
                
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid or expired token"}), 401

    if not app_to_update:
        return jsonify({"message": "App not found or you don't have permission to edit it"}), 404

    data = request.get_json()
    name = data.get("name")
    short_name = (data.get("short_name") or "").strip()[:30] or None
    redirect_uris = data.get("redirect_uris")
    website = data.get("website")
    signin_url = (data.get("signin_url") or "").strip() or None

    if signin_url:
        parsed_signin = urlparse(signin_url)
        if parsed_signin.scheme not in ("http", "https") or not parsed_signin.netloc:
            return jsonify({"message": "Invalid sign-in URL"}), 400

    if not name or not redirect_uris or not isinstance(redirect_uris, list) or len(redirect_uris) == 0:
        return jsonify({"message": "Application name and at least one redirect URI are required"}), 400
    
    if len(redirect_uris) > 10:
        return jsonify({"message": "You can only have up to 10 redirect URIs"}), 400

    for uri in redirect_uris:
        if not validate_redirect_uri_for_registration(uri):
            return jsonify({"message": f"Invalid redirect URI: {uri}. Redirect URIs must use https (http is only allowed for localhost)"}), 400

    app_to_update.name = name
    app_to_update.short_name = short_name
    app_to_update.redirect_uri = ",".join(redirect_uris)
    app_to_update.website = website
    app_to_update.signin_url = signin_url
    db.session.commit()

    return jsonify({"message": "Application updated successfully"})


@app.route("/account/developer/apps/<app_id>/icon", methods=["POST"])
def upload_developer_app_icon(app_id):
    import struct
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Authorization token is missing"}), 401
    try:
        payload = decode_session_token(token)
        user_id = payload["user_id"]
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid or expired token"}), 401

    oauth_app = OAuthApp.query.filter_by(id=app_id, user_id=user_id).first()
    if not oauth_app:
        return jsonify({"message": "App not found"}), 404

    if "file" not in request.files:
        return jsonify({"message": "No file provided"}), 400
    file = request.files["file"]
    if not file.filename or not file.filename.lower().endswith(".png"):
        return jsonify({"message": "Icon must be a PNG file"}), 400

    raw = file.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        return jsonify({"message": "Icon must be under 2 MB"}), 400
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
        return jsonify({"message": "Invalid PNG image"}), 400

    width, height = struct.unpack(">II", raw[16:24])
    if width == 0 or width != height:
        return jsonify({"message": f"Icon must be 1:1 square (got {width}x{height})"}), 400

    filename = f"app_icon_{uuid.uuid4().hex}.png"
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    with open(os.path.join(app.config["UPLOAD_FOLDER"], filename), "wb") as f:
        f.write(raw)

    oauth_app.icon = filename
    db.session.commit()
    return jsonify({"message": "Icon uploaded successfully", "icon": filename})


def _app_eligible_for_launcher(oauth_app):
    if not oauth_app or oauth_app.banned or not oauth_app.verified:
        return False
    if not oauth_app.icon or not oauth_app.website:
        return False
    try:
        web_host = (urlparse(oauth_app.website).netloc or "").lower()
        if not web_host:
            return False
        redirect_hosts = {
            (urlparse(u.strip()).netloc or "").lower()
            for u in (oauth_app.redirect_uri or "").split(",")
            if u.strip()
        }
        return web_host in redirect_hosts
    except Exception:
        return False


def _serialize_launcher_app(oauth_app, auth=None, base_url=""):
    icon_path = f"/static/uploads/{oauth_app.icon}"
    return {
        "id": oauth_app.id,
        "name": oauth_app.name,
        "short_name": oauth_app.short_name,
        "icon": f"{base_url}{icon_path}" if base_url else icon_path,
        "url": oauth_app.signin_url or oauth_app.website,
        "website": oauth_app.website,
        "signin_url": oauth_app.signin_url,
        "verified": oauth_app.verified,
        "featured": oauth_app.featured,
        "last_used": auth.last_used.isoformat() if (auth and auth.last_used) else None,
        "created_at": auth.created_at.isoformat() if (auth and auth.created_at) else None,
    }


def _add_cors_headers(resp):
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Vary"] = "Origin"
    else:
        resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    return resp


@app.route("/account/launcher-apps", methods=["GET", "OPTIONS"])
@app.route("/oauth/launcher-apps", methods=["GET", "OPTIONS"])
def get_launcher_apps():
    if request.method == "OPTIONS":
        return _add_cors_headers(app.make_response(("", 204)))

    raw_token = request.headers.get("Authorization") or request.cookies.get("session_token")
    if not raw_token:
        return _add_cors_headers(jsonify({"message": "Token is missing"})), 401

    user_id = None
    token = raw_token[7:].strip() if raw_token.startswith("Bearer ") else raw_token.strip()

    # 1. Try OAuth access token (for external apps — verified apps only)
    oauth_auth = OAuthAuthorization.query.filter_by(access_token=token).first()
    if oauth_auth:
        if oauth_auth.is_access_token_expired() or oauth_access_token_expired(oauth_auth):
            return _add_cors_headers(jsonify({"error": "invalid_token", "message": "Access token has expired"})), 401
        caller_app = OAuthApp.query.get(oauth_auth.app_id)
        if not caller_app or caller_app.banned:
            return _add_cors_headers(jsonify({"error": "unauthorized_client", "message": "Application is not authorized"})), 403
        if not caller_app.verified:
            return _add_cors_headers(jsonify({
                "error": "unverified_client",
                "message": "The Apps Launcher API is only available to verified applications"
            })), 403
        user_id = oauth_auth.user_id
    else:
        # 2. Fall back to JoshAtticusID session JWT
        try:
            data = decode_session_token(token)
            user_id = data["user_id"]
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return _add_cors_headers(jsonify({"message": "Invalid token"})), 401

    base_url = request.url_root.rstrip("/") if request.url_root else "https://id.joshattic.us"
    auths = OAuthAuthorization.query.filter_by(user_id=user_id).all()
    linked = [{
        "id": "joshatticus-id",
        "name": "JoshAtticusID",
        "short_name": "ID",
        "icon": f"{base_url}/static/joshatticusid.png",
        "url": f"{base_url}/dashboard",
        "website": base_url,
        "signin_url": f"{base_url}/dashboard",
        "verified": True,
        "featured": False,
        "last_used": None,
        "created_at": None,
    }]
    linked_ids = {"joshatticus-id"}
    for auth in auths:
        oauth_app = OAuthApp.query.get(auth.app_id)
        if _app_eligible_for_launcher(oauth_app) and oauth_app.id not in linked_ids:
            linked.append(_serialize_launcher_app(oauth_app, auth, base_url=base_url))
            linked_ids.add(oauth_app.id)

    featured_apps = OAuthApp.query.filter_by(featured=True, verified=True, banned=False).all()
    featured = [
        _serialize_launcher_app(a, base_url=base_url)
        for a in featured_apps
        if _app_eligible_for_launcher(a) and a.id not in linked_ids
    ]

    return _add_cors_headers(jsonify({"linked": linked, "featured": featured}))


@app.route("/account/developer/apps/<app_id>/regenerate-secret", methods=["POST"])
def regenerate_client_secret(app_id):
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Authorization token is missing"}), 401

    try:
        payload = decode_session_token(token)
        user_id = payload["user_id"]
        
        try:
            # Try to filter by user_id (works if migration has been applied)
            app_to_update = OAuthApp.query.filter_by(id=app_id, user_id=user_id).first()
        except Exception as e:
            # If filtering by user_id fails, the column might not exist yet
            if "user_id" in str(e):
                # Run migrations
                perform_migrations()
                # After migration, try a simpler query without user_id filtering
                app_to_update = OAuthApp.query.filter_by(id=app_id).first()
            else:
                return jsonify({"message": f"Error retrieving app: {str(e)}"}), 500
                
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid or expired token"}), 401

    if not app_to_update:
        return jsonify({"message": "App not found or you don't have permission to edit it"}), 404

    # Generate a new client secret
    new_secret = secrets.token_hex(32)
    app_to_update.client_secret = new_secret
    db.session.commit()

    return jsonify({
        "message": "Client secret regenerated successfully",
        "client_secret": new_secret
    })


@app.route("/account/developer/apps/<app_id>", methods=["DELETE"])
def delete_developer_app(app_id):
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Authorization token is missing"}), 401

    try:
        payload = decode_session_token(token)
        user_id = payload["user_id"]
        
        try:
            # Try to filter by user_id (works if migration has been applied)
            app_to_delete = OAuthApp.query.filter_by(id=app_id, user_id=user_id).first()
        except Exception as e:
            # If filtering by user_id fails, the column might not exist yet
            if "user_id" in str(e):
                # Run migrations
                perform_migrations()
                # After migration, try a simpler query
                app_to_delete = OAuthApp.query.filter_by(id=app_id).first()
            else:
                return jsonify({"message": f"Error retrieving app: {str(e)}"}), 500
                
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid or expired token"}), 401

    if not app_to_delete:
        return jsonify({"message": "App not found or you don't have permission to delete it"}), 404

    # Clean up related authorizations and codes first
    OAuthAuthorization.query.filter_by(app_id=app_to_delete.id).delete()
    OAuthCode.query.filter_by(app_id=app_to_delete.id).delete()
    
    db.session.delete(app_to_delete)
    db.session.commit()

    return jsonify({"message": "Application deleted successfully"})



# Add new route for password check
@app.route('/account/check-password', methods=['POST'])
def check_password():
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'message': 'Token is missing'}), 401

    try:
        data = decode_session_token(token)
        password = request.json.get('password')
        
        if not password:
            return jsonify({'message': 'Password is required'}), 400

        valid, msg = validate_password_strength(password)
        
        return jsonify({
            'is_strong': valid,
            'message': msg
        })
    except jwt.ExpiredSignatureError:
        return jsonify({'message': 'Token has expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid token'}), 401

# Add new route for changing password
@app.route('/account/change-password', methods=['POST'])
def change_password():
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'message': 'Token is missing'}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data['user_id'])
        
        old_password = request.json.get('old_password')
        new_password = request.json.get('new_password')
        
        if not all([old_password, new_password]):
            return jsonify({'message': 'Both old and new passwords are required'}), 400
            
        if not user.check_password(old_password):
            return jsonify({'message': 'Current password is incorrect'}), 401
        
        valid, msg = validate_password_strength(new_password)
        if not valid:
            return jsonify({'message': msg}), 400
            
        user.set_password(new_password)
        Session.query.filter(Session.user_id == user.id, Session.token != token).delete(synchronize_session=False)
        db.session.commit()
        
        return jsonify({'message': 'Password updated successfully'})
    except jwt.ExpiredSignatureError:
        return jsonify({'message': 'Token has expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid token'}), 401
    except Exception:
        return jsonify({'message': 'Error changing password'}), 500

@app.route('/account/accept-legal', methods=['POST'])
def accept_legal():
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'error': 'Unauthorized'}), 401

    session = Session.query.filter_by(token=token).first()
    if not session:
        return jsonify({'error': 'Invalid token'}), 401

    user = User.query.get(session.user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    user.has_accepted_legal = True
    user.has_acknowledged_legal_update = True
    db.session.commit()

    return jsonify({'message': 'Legal terms accepted'}), 200


@app.route('/account/update-profile', methods=['POST'])
def update_profile():
    token = request.headers.get('Authorization')
    if not token:
        return jsonify({'message': 'Token is missing'}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data['user_id'])
        
        if not user:
            return jsonify({'message': 'User not found'}), 404
        
        request_data = request.json
        full_name = request_data.get('full_name')
        dob = request_data.get('dob')
        
        if full_name:
            if len(full_name) > 100:
                return jsonify({'message': 'Name is too long'}), 400
            user.full_name = full_name
        
        if dob:
            try:
                dob_date = datetime.strptime(dob, '%Y-%m-%d').date()
                today = datetime.now().date()
                age = today.year - dob_date.year - ((today.month, today.day) < (dob_date.month, dob_date.day))
                if age < 13:
                    return jsonify({'message': 'You must be at least 13 years old'}), 400
                user.dob = dob_date
            except ValueError:
                return jsonify({'message': 'Invalid date format'}), 400
        
        db.session.commit()
        return jsonify({'message': 'Profile updated successfully'})
        
    except jwt.ExpiredSignatureError:
        return jsonify({'message': 'Token has expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'message': 'Invalid token'}), 401
    except Exception as e:
        db.session.rollback()
        print(f"Error updating profile: {str(e)}")
        return jsonify({'message': 'Error updating profile'}), 500


### Static Routes ###
@app.route("/account/legacy-login", methods=["POST"])
@limiter.limit(LOGIN_IP_LIMIT)
@limiter.limit(LOGIN_EMAIL_LIMIT, key_func=email_rate_limit_key, deduct_when=is_failed_login)
def legacy_login():
    email = request.form.get("email")
    password = request.form.get("password")
    next_url = request.form.get("next") or ""

    # Brute-force protection (same limits as the modern login endpoint)
    ip = client_ip()
    email_rl_key = f"login:email:{(email or '').lower().strip()}"
    ip_rl_key = f"login:ip:{ip}"
    if rate_limit_check(email_rl_key, 5, 300) or rate_limit_check(ip_rl_key, 30, 900):
        return render_legacy_index_page(error="Too many login attempts. Please try again later.", next_url=next_url, email=email), 429

    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        rate_limit_hit(email_rl_key)
        rate_limit_hit(ip_rl_key)
        return render_legacy_index_page(error="Invalid email or password", next_url=next_url, email=email), 401

    if not getattr(user, 'allow_legacy_signin', True):
        return render_legacy_index_page(error="Legacy device sign-ins have been disabled for this account. Please log in using a modern device or enable legacy sign-ins in your security settings.", next_url=next_url, email=email), 403

    current_time = datetime.now(timezone.utc)
    expiration_delta = timedelta(days=30)
    session_id = str(uuid.uuid4())
    token = jwt.encode(
        {"user_id": user.id, "exp": current_time + expiration_delta, "jti": session_id},
        app.config["SECRET_KEY"],
        algorithm="HS256",
    )

    session = Session(
        id=session_id,
        user_id=user.id,
        token=token,
        device_name=request.headers.get("User-Agent", "Legacy Device"),
        location="Unknown Location",
        last_active=current_time,
        created_at=current_time,
    )
    db.session.add(session)

    login_record = LoginHistory(
        user_id=user.id,
        device_name=request.headers.get("User-Agent", "Legacy Device"),
        location="Unknown Location",
        timestamp=current_time,
    )
    db.session.add(login_record)
    db.session.commit()

    resp = redirect(safe_next_path(next_url))
    resp.set_cookie("session_token", token, httponly=True, max_age=86400 * 30, samesite="None", secure=True)
    return resp


@app.route("/", methods=["GET"])
def home():
    user_agent = request.headers.get("User-Agent", "")
    legacy_override = request.args.get("legacy") == "1"
    if is_legacy_browser(user_agent, legacy_override):
        error = request.args.get("error")
        error_msg = None
        if error == "legacy_disabled":
            error_msg = "Legacy device sign-ins are disabled for this account."
        elif error == "login_required":
            error_msg = "Please sign into your JoshAtticusID account to continue."
        elif error == "dashboard_legacy":
            error_msg = "You need to use a modern device to manage your account"
        next_url = request.args.get("next", "")
        return render_legacy_index_page(error=error_msg, next_url=next_url)

    return send_from_directory("static/dist", "index.html")


@app.route("/signup")
def signup():
    return send_from_directory("static/dist", "index.html")


@app.route("/dashboard")
def dashboard():
    user_agent = request.headers.get("User-Agent", "")
    legacy_override = request.args.get("legacy") == "1"
    if is_legacy_browser(user_agent, legacy_override):
        return render_legacy_index_page(error="You need to use a modern device to manage your account")
    return send_from_directory("static/dist", "index.html")


# Admin endpoints
@app.route("/admin")
def admin_panel():
    return send_from_directory("static/dist", "index.html")


@app.route("/admin/apps", methods=["GET"])
def admin_list_all_apps():
    """Admin endpoint to list all OAuth apps with pagination"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        # Get pagination parameters
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 10, type=int)
        
        # Limit per_page to reasonable values
        per_page = min(per_page, 100)
        
        # Query with pagination
        pagination = OAuthApp.query.order_by(OAuthApp.created_at.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        
        apps_list = []
        for oauth_app in pagination.items:
            owner = User.query.get(oauth_app.user_id)
            apps_list.append({
                "id": oauth_app.id,
                "name": oauth_app.name,
                "client_id": oauth_app.client_id,
                "redirect_uri": oauth_app.redirect_uri,
                "website": oauth_app.website,
                "signin_url": oauth_app.signin_url,
                "icon": oauth_app.icon,
                "verified": oauth_app.verified,
                "featured": oauth_app.featured,
                "banned": oauth_app.banned,
                "created_at": oauth_app.created_at.isoformat(),
                "owner_email": owner.email if owner else "Unknown",
                "owner_name": owner.full_name if owner else "Unknown"
            })
        
        return jsonify({
            "apps": apps_list,
            "total": pagination.total,
            "page": pagination.page,
            "per_page": pagination.per_page,
            "pages": pagination.pages,
            "has_next": pagination.has_next,
            "has_prev": pagination.has_prev
        }), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>/feature", methods=["POST"])
def admin_feature_app(app_id):
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401
    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403
        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404
        oauth_app.featured = True
        db.session.commit()
        return jsonify({"message": "App marked as featured"}), 200
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>/unfeature", methods=["POST"])
def admin_unfeature_app(app_id):
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401
    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403
        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404
        oauth_app.featured = False
        db.session.commit()
        return jsonify({"message": "App removed from featured"}), 200
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>/verify", methods=["POST"])
def admin_verify_app(app_id):
    """Admin endpoint to verify an OAuth app"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404

        oauth_app.verified = True
        db.session.commit()
        
        # Send email notification to app owner
        owner = User.query.get(oauth_app.user_id)
        if owner:
            send_app_verified_email(owner.email, oauth_app.name)
        
        return jsonify({"message": "App verified successfully"}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>/unverify", methods=["POST"])
def admin_unverify_app(app_id):
    """Admin endpoint to unverify an OAuth app"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404

        # Get reason from request body
        request_data = request.get_json() or {}
        reason = request_data.get("reason", "No reason provided")

        oauth_app.verified = False
        db.session.commit()
        
        # Send email notification to app owner
        owner = User.query.get(oauth_app.user_id)
        if owner:
            send_app_unverified_email(owner.email, oauth_app.name, reason)
        
        return jsonify({"message": "App unverified successfully"}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>/ban", methods=["POST"])
def admin_ban_app(app_id):
    """Admin endpoint to ban an OAuth app"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404

        # Get reason from request body
        request_data = request.get_json() or {}
        reason = request_data.get("reason", "No reason provided")

        oauth_app.banned = True
        
        # Revoke all authorizations for this app
        authorizations = OAuthAuthorization.query.filter_by(app_id=app_id).all()
        for auth in authorizations:
            db.session.delete(auth)
        
        db.session.commit()
        
        # Send email notification to app owner
        owner = User.query.get(oauth_app.user_id)
        if owner:
            send_app_banned_email(owner.email, oauth_app.name, reason)
        
        return jsonify({"message": "App banned successfully", "revoked_count": len(authorizations)}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>/unban", methods=["POST"])
def admin_unban_app(app_id):
    """Admin endpoint to unban an OAuth app"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404

        oauth_app.banned = False
        db.session.commit()
        
        return jsonify({"message": "App unbanned successfully"}), 200
        db.session.commit()
        
        return jsonify({"message": "App unbanned successfully"}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/apps/<app_id>", methods=["PUT"])
def admin_edit_app(app_id):
    """Admin endpoint to edit any OAuth app"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        oauth_app = OAuthApp.query.get(app_id)
        if not oauth_app:
            return jsonify({"message": "App not found"}), 404

        update_data = request.get_json()
        
        if "name" in update_data:
            oauth_app.name = update_data["name"]
        if "redirect_uri" in update_data:
            new_redirect_uris = [uri.strip() for uri in str(update_data["redirect_uri"]).split(',')]
            invalid_uris = [uri for uri in new_redirect_uris if not validate_redirect_uri_for_registration(uri)]
            if invalid_uris:
                return jsonify({"message": f"Invalid redirect URI: {invalid_uris[0]}. Redirect URIs must use https (http is only allowed for localhost)"}), 400
            oauth_app.redirect_uri = ",".join(new_redirect_uris)
        if "website" in update_data:
            oauth_app.website = update_data["website"]
        
        db.session.commit()
        
        return jsonify({"message": "App updated successfully"}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/admin/send-legal-updates", methods=["POST"])
def admin_send_legal_updates():
    """Admin endpoint to send legal update emails to all users"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"message": "Token is missing"}), 401

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        if not user or not user.is_admin:
            return jsonify({"message": "Unauthorized - Admin access required"}), 403

        request_data = request.get_json()
        update_type = request_data.get("type")
        
        if update_type not in ["terms", "privacy", "both"]:
            return jsonify({"message": "Invalid update type"}), 400

        # In a real production app, this should be a background task (e.g. Celery)
        # For this scale, we'll just iterate
        users = User.query.all()
        count = 0
        
        for recipient in users:
            if recipient.email:
                recipient.has_acknowledged_legal_update = False
                if send_legal_update_email(recipient.email, update_type):
                    count += 1
        
        db.session.commit()
        
        return jsonify({"message": f"Emails sent to {count} users and dashboard notifications updated"}), 200
    except jwt.ExpiredSignatureError:
        return jsonify({"message": "Token has expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"message": "Invalid token"}), 401


@app.route("/account/is-admin", methods=["GET"])
def check_is_admin():
    """Check if the current user is an admin"""
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"is_admin": False}), 200

    try:
        data = decode_session_token(token)
        user = User.query.get(data["user_id"])
        
        return jsonify({"is_admin": user.is_admin if user else False}), 200
    except:
        return jsonify({"is_admin": False}), 200


@app.route("/developer")
def developer_dashboard():
    return send_from_directory("static/dist", "index.html")


@app.route("/developer/docs")
def developer_docs():
    return send_from_directory("static/dist", "index.html")


@app.route("/authorize")
def authorize_oauth_app():
    user_agent = request.headers.get("User-Agent", "")
    legacy_override = request.args.get("legacy") == "1"
    if is_legacy_browser(user_agent, legacy_override):
        query = request.query_string.decode()
        return redirect(f"/oauth/authorize?{query}" if query else "/oauth/authorize")
    return send_from_directory("static/dist", "index.html")


@app.route("/legal")
def legal():
    return send_from_directory("static/dist", "index.html")


@app.route("/privacy")
def privacy():
    return send_from_directory("static/dist", "index.html")


@app.route("/terms")
def terms():
    return send_from_directory("static/dist", "index.html")


# Create the database tables
def init_db():
    with app.app_context():
        db.create_all()
        
        # After creating tables, check if we need to perform migrations
        perform_migrations()

def add_code_attempts_columns():
    """Add the attempts column to one-time code tables (works on SQLite and PostgreSQL)."""
    with app.app_context():
        try:
            inspector = inspect(db.engine)
            for table in ("email_verification", "password_reset"):
                if not inspector.has_table(table):
                    continue
                if any(col["name"] == "attempts" for col in inspector.get_columns(table)):
                    continue
                print(f"Migrating database: Adding attempts column to {table} table...")
                with db.engine.begin() as connection:
                    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"))
                print(f"Migration complete: {table}.attempts added.")
        except Exception as e:
            print(f"Error adding attempts columns: {str(e)}")


def add_app_launcher_columns():
    """Add icon, signin_url, and featured columns to oauth_app."""
    with app.app_context():
        try:
            inspector = inspect(db.engine)
            if not inspector.has_table("oauth_app"):
                return
            existing = {col["name"] for col in inspector.get_columns("oauth_app")}
            ddl_map = {
                "icon": "ALTER TABLE oauth_app ADD COLUMN icon VARCHAR(255)",
                "signin_url": "ALTER TABLE oauth_app ADD COLUMN signin_url VARCHAR(500)",
                "short_name": "ALTER TABLE oauth_app ADD COLUMN short_name VARCHAR(30)",
                "featured": "ALTER TABLE oauth_app ADD COLUMN featured BOOLEAN NOT NULL DEFAULT FALSE",
            }
            for col_name, ddl in ddl_map.items():
                if col_name not in existing:
                    with db.engine.begin() as connection:
                        connection.execute(text(ddl))
                    print(f"Migration complete: oauth_app.{col_name} added.")
        except Exception as e:
            print(f"Error adding app launcher columns: {str(e)}")


def perform_migrations():
    """Check for and apply any needed database migrations."""
    add_code_attempts_columns()
    add_app_launcher_columns()
    with app.app_context():
        try:
            # Use engine.begin() to get a connection and start a single transaction.
            # It automatically commits on success or rolls back on error.
            with db.engine.begin() as connection:
                # --- Migration 1: Add user_id to oauth_app ---
                # The .all() is important to consume the result before the next query
                oauth_app_cols = connection.execute(text("PRAGMA table_info(oauth_app)")).all()
                if not any(col[1] == 'user_id' for col in oauth_app_cols):
                    print("Migrating database: Adding user_id column to oauth_app table...")
                    connection.execute(text("ALTER TABLE oauth_app ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1"))
                    print("Migration complete: oauth_app.user_id added.")

                # --- Migration 2: Add has_accepted_legal to user ---
                user_cols = connection.execute(text("PRAGMA table_info(user)")).all()
                if not any(col[1] == 'has_accepted_legal' for col in user_cols):
                    print("Migrating database: Adding has_accepted_legal column to user table...")
                    connection.execute(text("ALTER TABLE user ADD COLUMN has_accepted_legal BOOLEAN NOT NULL DEFAULT 0"))
                    print("Migration complete: user.has_accepted_legal added.")

                # --- Migration 3: Add email_verified to user ---
                user_cols = connection.execute(text("PRAGMA table_info(user)")).all()
                if not any(col[1] == 'email_verified' for col in user_cols):
                    print("Migrating database: Adding email_verified column to user table...")
                    connection.execute(text("ALTER TABLE user ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT 0"))
                    print("Migration complete: user.email_verified added.")

                # --- Migration 4: Add is_admin to user ---
                user_cols = connection.execute(text("PRAGMA table_info(user)")).all()
                if not any(col[1] == 'is_admin' for col in user_cols):
                    print("Migrating database: Adding is_admin column to user table...")
                    connection.execute(text("ALTER TABLE user ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT 0"))
                    # Make the first user an admin if exists
                    first_user = connection.execute(text("SELECT id FROM user ORDER BY id LIMIT 1")).first()
                    if first_user:
                        connection.execute(text("UPDATE user SET is_admin = 1 WHERE id = :id"), {"id": first_user[0]})
                    print("Migration complete: user.is_admin added.")

                # --- Migration 5: Add banned to oauth_app ---
                oauth_app_cols = connection.execute(text("PRAGMA table_info(oauth_app)")).all()
                if not any(col[1] == 'banned' for col in oauth_app_cols):
                    print("Migrating database: Adding banned column to oauth_app table...")
                    connection.execute(text("ALTER TABLE oauth_app ADD COLUMN banned BOOLEAN NOT NULL DEFAULT 0"))
                    print("Migration complete: oauth_app.banned added.")

                # --- Migration 6: Add allow_legacy_signin to user ---
                user_cols = connection.execute(text("PRAGMA table_info(user)")).all()
                if not any(col[1] == 'allow_legacy_signin' for col in user_cols):
                    print("Migrating database: Adding allow_legacy_signin column to user table...")
                    connection.execute(text("ALTER TABLE user ADD COLUMN allow_legacy_signin BOOLEAN NOT NULL DEFAULT 1"))
                    print("Migration complete: user.allow_legacy_signin added.")

        except Exception as e:
            print(f"Error during database migration: {str(e)}")

        # Dialect-agnostic and in its own transaction so it also runs on non-SQLite databases.
        try:
            with db.engine.begin() as connection:
                # --- Migration 7: Add access_token_expires_at to oauth_authorization ---
                oauth_auth_cols = inspect(connection).get_columns("oauth_authorization")
                if not any(col["name"] == "access_token_expires_at" for col in oauth_auth_cols):
                    print("Migrating database: Adding access_token_expires_at column to oauth_authorization table...")
                    column_type = db.DateTime(timezone=True).compile(dialect=connection.dialect)
                    connection.execute(text(f"ALTER TABLE oauth_authorization ADD COLUMN access_token_expires_at {column_type}"))
                    print("Migration complete: oauth_authorization.access_token_expires_at added.")
        except Exception as e:
            print(f"Error during database migration: {str(e)}")


# Initialize database on app startup (works with both gunicorn and direct run)
try:
    init_db()
    print("[OK] Database initialized successfully")
except Exception as e:
    print(f"[WARNING] Database initialization warning: {str(e)}")


if __name__ == "__main__":
    print("\033[91mYOU ARE RUNNING THE SERVER IN DEBUG MODE! DO NOT USE THIS IN PRODUCTION!\033[0m")
    app.run(debug=True, port=5002)