"""GDPR-ready PII Export & Delete Workflow.

Provides endpoints for:
- Exporting all user personal data as JSON/CSV ZIP archive
- Irreversible account deletion with cascading data removal
- Audit trail logging for all privacy-related actions
"""

import csv
import io
import json
import logging
import zipfile
from datetime import datetime

from flask import Blueprint, jsonify, request, send_file
from flask_jwt_extended import get_jwt_identity, jwt_required
from werkzeug.security import check_password_hash

from ..extensions import db, redis_client
from ..models import (
    AdImpression,
    AuditLog,
    Bill,
    Category,
    Expense,
    Reminder,
    RecurringExpense,
    User,
    UserSubscription,
)

bp = Blueprint("privacy", __name__)
logger = logging.getLogger("finmind.privacy")


def _log_audit(user_id, action, details=None):
    """Create an audit log entry for GDPR actions."""
    ip_address = request.remote_addr or "unknown"
    user_agent = request.headers.get("User-Agent", "unknown")
    log = AuditLog(
        user_id=user_id,
        action=f"GDPR:{action}",
    )
    db.session.add(log)
    db.session.commit()
    logger.info(
        "GDPR audit: user_id=%s action=%s ip=%s ua=%s details=%s",
        user_id,
        action,
        ip_address,
        user_agent,
        details,
    )


def _serialize_user(user):
    """Serialize user profile to dict."""
    return {
        "id": user.id,
        "email": user.email,
        "preferred_currency": user.preferred_currency,
        "role": user.role,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def _serialize_expenses(expenses):
    """Serialize expenses to list of dicts."""
    return [
        {
            "id": e.id,
            "amount": str(e.amount),
            "currency": e.currency,
            "expense_type": e.expense_type,
            "notes": e.notes,
            "spent_at": e.spent_at.isoformat() if e.spent_at else None,
            "category_id": e.category_id,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in expenses
    ]


def _serialize_categories(categories):
    """Serialize categories to list of dicts."""
    return [
        {
            "id": c.id,
            "name": c.name,
            "created_at": c.created_at.isoformat() if c.created_at else None,
        }
        for c in categories
    ]


def _serialize_bills(bills):
    """Serialize bills to list of dicts."""
    return [
        {
            "id": b.id,
            "name": b.name,
            "amount": str(b.amount),
            "currency": b.currency,
            "next_due_date": b.next_due_date.isoformat() if b.next_due_date else None,
            "cadence": b.cadence.value if b.cadence else None,
            "autopay_enabled": b.autopay_enabled,
            "active": b.active,
            "created_at": b.created_at.isoformat() if b.created_at else None,
        }
        for b in bills
    ]


def _serialize_reminders(reminders):
    """Serialize reminders to list of dicts."""
    return [
        {
            "id": r.id,
            "message": r.message,
            "send_at": r.send_at.isoformat() if r.send_at else None,
            "sent": r.sent,
            "channel": r.channel,
            "bill_id": r.bill_id,
        }
        for r in reminders
    ]


def _serialize_recurring(recurring):
    """Serialize recurring expenses to list of dicts."""
    return [
        {
            "id": r.id,
            "amount": str(r.amount),
            "currency": r.currency,
            "expense_type": r.expense_type,
            "notes": r.notes,
            "cadence": r.cadence.value if r.cadence else None,
            "start_date": r.start_date.isoformat() if r.start_date else None,
            "end_date": r.end_date.isoformat() if r.end_date else None,
            "active": r.active,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in recurring
    ]


def _dict_list_to_csv(data, fieldnames=None):
    """Convert a list of dicts to CSV string."""
    if not data:
        return ""
    if fieldnames is None:
        fieldnames = list(data[0].keys())
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(data)
    return output.getvalue()


@bp.get("/export")
@jwt_required()
def export_data():
    """Export all user PII as a ZIP archive containing JSON and CSV files.

    Returns a ZIP file with:
    - profile.json: User profile data
    - expenses.json + expenses.csv: All expense records
    - categories.json + categories.csv: All categories
    - bills.json + bills.csv: All bill records
    - reminders.json + reminders.csv: All reminders
    - recurring_expenses.json + recurring_expenses.csv: All recurring expenses
    - metadata.json: Export metadata (timestamp, version)
    """
    uid = int(get_jwt_identity())
    user = db.session.get(User, uid)
    if not user:
        return jsonify(error="user not found"), 404

    _log_audit(uid, "EXPORT_REQUESTED")

    # Gather all user data
    profile = _serialize_user(user)
    expenses = _serialize_expenses(
        Expense.query.filter_by(user_id=uid).all()
    )
    categories = _serialize_categories(
        Category.query.filter_by(user_id=uid).all()
    )
    bills = _serialize_bills(Bill.query.filter_by(user_id=uid).all())
    reminders = _serialize_reminders(
        Reminder.query.filter_by(user_id=uid).all()
    )
    recurring = _serialize_recurring(
        RecurringExpense.query.filter_by(user_id=uid).all()
    )

    # Build ZIP archive in memory
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        # Metadata
        metadata = {
            "export_version": "1.0",
            "exported_at": datetime.utcnow().isoformat(),
            "user_id": uid,
            "format": "GDPR Article 20 - Data Portability",
        }
        zf.writestr("metadata.json", json.dumps(metadata, indent=2))

        # Profile
        zf.writestr("profile.json", json.dumps(profile, indent=2))

        # Expenses
        zf.writestr("expenses.json", json.dumps(expenses, indent=2))
        if expenses:
            zf.writestr("expenses.csv", _dict_list_to_csv(expenses))

        # Categories
        zf.writestr("categories.json", json.dumps(categories, indent=2))
        if categories:
            zf.writestr("categories.csv", _dict_list_to_csv(categories))

        # Bills
        zf.writestr("bills.json", json.dumps(bills, indent=2))
        if bills:
            zf.writestr("bills.csv", _dict_list_to_csv(bills))

        # Reminders
        zf.writestr("reminders.json", json.dumps(reminders, indent=2))
        if reminders:
            zf.writestr("reminders.csv", _dict_list_to_csv(reminders))

        # Recurring expenses
        zf.writestr(
            "recurring_expenses.json", json.dumps(recurring, indent=2)
        )
        if recurring:
            zf.writestr(
                "recurring_expenses.csv", _dict_list_to_csv(recurring)
            )

    zip_buffer.seek(0)

    _log_audit(uid, "EXPORT_COMPLETED")

    return send_file(
        zip_buffer,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"finmind_export_{uid}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.zip",
    )


@bp.post("/delete")
@jwt_required()
def delete_account():
    """Permanently delete user account and all associated data.

    Requires password confirmation in the request body.
    This action is IRREVERSIBLE.

    Request body:
        {
            "password": "current_password",
            "confirm": true
        }
    """
    uid = int(get_jwt_identity())
    user = db.session.get(User, uid)
    if not user:
        return jsonify(error="user not found"), 404

    data = request.get_json() or {}
    password = data.get("password")
    confirm = data.get("confirm", False)

    if not password:
        return jsonify(error="password required for account deletion"), 400

    if not confirm:
        return jsonify(
            error="must set confirm=true to proceed with irreversible deletion"
        ), 400

    if not check_password_hash(user.password_hash, password):
        _log_audit(uid, "DELETE_FAILED_AUTH")
        return jsonify(error="incorrect password"), 403

    _log_audit(uid, "DELETE_INITIATED")

    try:
        # Cascade delete all user data in correct order
        # (respecting foreign key constraints)
        Reminder.query.filter_by(user_id=uid).delete()
        Bill.query.filter_by(user_id=uid).delete()
        Expense.query.filter_by(user_id=uid).delete()
        RecurringExpense.query.filter_by(user_id=uid).delete()
        Category.query.filter_by(user_id=uid).delete()
        AdImpression.query.filter_by(user_id=uid).delete()
        UserSubscription.query.filter_by(user_id=uid).delete()

        # Delete the user record itself
        db.session.delete(user)
        db.session.commit()

        # Invalidate any cached sessions in Redis
        if redis_client:
            try:
                # Clear all auth tokens for this user
                for key in redis_client.scan_iter(f"auth:refresh:*"):
                    val = redis_client.get(key)
                    if val and str(val, "utf-8") == str(uid):
                        redis_client.delete(key)
            except Exception as e:
                logger.warning("Redis cleanup failed: %s", e)

        # Log deletion completion (audit log retained for compliance)
        _log_audit(None, "DELETE_COMPLETED", f"former_user_id={uid}")

        logger.info("Account permanently deleted: user_id=%s", uid)
        return jsonify(
            message="account permanently deleted",
            details="All personal data has been removed. "
            "GDPR audit logs are retained for compliance purposes.",
        ), 200

    except Exception as e:
        db.session.rollback()
        logger.error("Account deletion failed: user_id=%s error=%s", uid, e)
        _log_audit(uid, "DELETE_FAILED", str(e))
        return jsonify(error="deletion failed, please try again"), 500


@bp.get("/audit-log")
@jwt_required()
def get_audit_log():
    """Retrieve GDPR audit trail for the current user.

    Returns all privacy-related actions taken on the account.
    """
    uid = int(get_jwt_identity())
    user = db.session.get(User, uid)
    if not user:
        return jsonify(error="user not found"), 404

    logs = (
        AuditLog.query.filter_by(user_id=uid)
        .filter(AuditLog.action.like("GDPR:%"))
        .order_by(AuditLog.created_at.desc())
        .all()
    )

    return jsonify(
        audit_log=[
            {
                "id": log.id,
                "action": log.action,
                "created_at": log.created_at.isoformat()
                if log.created_at
                else None,
            }
            for log in logs
        ]
    ), 200
