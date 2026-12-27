from sqlalchemy import text, inspect


def upgrade(app, db):
    """Add OIDC nonce column to oauth_code."""
    with app.app_context():
        try:
            inspector = inspect(db.engine)
            columns = [col["name"] for col in inspector.get_columns("oauth_code")]
            if "nonce" not in columns:
                with db.engine.connect() as conn:
                    conn.execute(text("ALTER TABLE oauth_code ADD COLUMN nonce VARCHAR(255)"))
                    conn.commit()
                print("Migration successful: Added oauth_code.nonce.")
            else:
                print("Migration skipped: oauth_code.nonce already exists.")
        except Exception as e:
            print(f"Migration failed: {e}")
