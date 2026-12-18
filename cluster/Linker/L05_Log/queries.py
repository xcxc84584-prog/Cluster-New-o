"""Separate user-local and administrator access paths."""
from ...audit import projection

def account_logs(db, account):
    return projection(db, actor=account["id"])

def owner_logs(db, run=None):
    return projection(db, run=run)

def admin_logs(db, run=None):
    return projection(db, admin=True, run=run)
