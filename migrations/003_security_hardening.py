from sqlalchemy import text, inspect

def upgrade(app, db):
    """Security hardening columns: PKCE, access-token expiry, code attempt counters."""
    with app.app_context():
        try:
            inspector = inspect(db.engine)

            def ensure_column(table, column, ddl):
                columns = [col['name'] for col in inspector.get_columns(table)]
                if column not in columns:
                    with db.engine.connect() as conn:
                        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {ddl}"))
                        conn.commit()
                    print(f"Migration successful: Added {table}.{column}.")
                else:
                    print(f"Migration skipped: {table}.{column} already exists.")

            # PKCE support on authorization codes
            ensure_column('oauth_code', 'code_challenge', "code_challenge VARCHAR(128)")
            ensure_column('oauth_code', 'code_challenge_method', "code_challenge_method VARCHAR(10)")

            # Access-token lifetime enforcement
            ensure_column('oauth_authorization', 'expires_at', "expires_at TIMESTAMP")

            # Brute-force counters on 6-digit codes
            ensure_column('email_verification', 'attempts', "attempts INTEGER DEFAULT 0")
            ensure_column('password_reset', 'attempts', "attempts INTEGER DEFAULT 0")
        except Exception as e:
            print(f"Migration failed: {e}")
