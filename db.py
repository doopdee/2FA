"""Database tables and connection. Owner: Waleed.

Tables agreed in the team plan:
  users         id, username, password_hash, totp_secret, totp_enabled,
                last_totp_step, locked_until
  backup_codes  id, user_id, code_hash, used_at
  attempts      id, user_id, kind, success, created_at
  devices       id, user_id, token_hash, last_seen
  login_events  id, user_id, event, ip, created_at
"""
