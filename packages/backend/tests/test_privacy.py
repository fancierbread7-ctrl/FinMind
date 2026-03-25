"""Tests for GDPR PII Export & Delete Workflow."""

import io
import json
import zipfile

import pytest


def test_export_requires_auth(client):
    """Export endpoint requires JWT authentication."""
    resp = client.get("/privacy/export")
    assert resp.status_code in (401, 422)


def test_export_returns_zip(client, auth_headers, seed_user):
    """Export endpoint returns a valid ZIP archive."""
    resp = client.get("/privacy/export", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.content_type == "application/zip"

    # Verify ZIP structure
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    names = zf.namelist()
    assert "metadata.json" in names
    assert "profile.json" in names
    assert "expenses.json" in names
    assert "categories.json" in names
    assert "bills.json" in names
    assert "reminders.json" in names
    assert "recurring_expenses.json" in names


def test_export_contains_user_profile(client, auth_headers, seed_user):
    """Export ZIP contains correct user profile data."""
    resp = client.get("/privacy/export", headers=auth_headers)
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    profile = json.loads(zf.read("profile.json"))
    assert profile["email"] == seed_user["email"]
    assert "password" not in json.dumps(profile).lower()
    assert "password_hash" not in json.dumps(profile).lower()


def test_export_metadata_format(client, auth_headers, seed_user):
    """Export metadata includes GDPR compliance info."""
    resp = client.get("/privacy/export", headers=auth_headers)
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    metadata = json.loads(zf.read("metadata.json"))
    assert metadata["export_version"] == "1.0"
    assert "exported_at" in metadata
    assert "GDPR" in metadata["format"]


def test_export_includes_expenses(client, auth_headers, seed_user, seed_expense):
    """Export ZIP includes user expense records."""
    resp = client.get("/privacy/export", headers=auth_headers)
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    expenses = json.loads(zf.read("expenses.json"))
    assert len(expenses) >= 1
    assert "expenses.csv" in zf.namelist()


def test_delete_requires_auth(client):
    """Delete endpoint requires JWT authentication."""
    resp = client.post("/privacy/delete", json={"password": "x", "confirm": True})
    assert resp.status_code in (401, 422)


def test_delete_requires_password(client, auth_headers, seed_user):
    """Delete endpoint requires password confirmation."""
    resp = client.post(
        "/privacy/delete",
        headers=auth_headers,
        json={"confirm": True},
    )
    assert resp.status_code == 400
    assert "password" in resp.get_json()["error"].lower()


def test_delete_requires_confirm(client, auth_headers, seed_user):
    """Delete endpoint requires explicit confirmation flag."""
    resp = client.post(
        "/privacy/delete",
        headers=auth_headers,
        json={"password": seed_user["password"]},
    )
    assert resp.status_code == 400
    assert "confirm" in resp.get_json()["error"].lower()


def test_delete_rejects_wrong_password(client, auth_headers, seed_user):
    """Delete endpoint rejects incorrect password."""
    resp = client.post(
        "/privacy/delete",
        headers=auth_headers,
        json={"password": "wrong_password_123", "confirm": True},
    )
    assert resp.status_code == 403


def test_delete_success(client, auth_headers, seed_user):
    """Delete endpoint permanently removes user and all data."""
    resp = client.post(
        "/privacy/delete",
        headers=auth_headers,
        json={"password": seed_user["password"], "confirm": True},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert "permanently deleted" in data["message"]


def test_delete_cascades_data(client, auth_headers, seed_user, seed_expense):
    """Delete removes all associated user data."""
    # First verify expense exists
    from app.models import Expense
    from app.extensions import db

    uid = seed_user["id"]
    assert Expense.query.filter_by(user_id=uid).count() >= 1

    # Delete account
    resp = client.post(
        "/privacy/delete",
        headers=auth_headers,
        json={"password": seed_user["password"], "confirm": True},
    )
    assert resp.status_code == 200

    # Verify all data removed
    assert Expense.query.filter_by(user_id=uid).count() == 0


def test_audit_log_requires_auth(client):
    """Audit log endpoint requires JWT authentication."""
    resp = client.get("/privacy/audit-log")
    assert resp.status_code in (401, 422)


def test_audit_log_records_export(client, auth_headers, seed_user):
    """Audit log records export actions."""
    # Trigger an export
    client.get("/privacy/export", headers=auth_headers)

    # Check audit log
    resp = client.get("/privacy/audit-log", headers=auth_headers)
    assert resp.status_code == 200
    logs = resp.get_json()["audit_log"]
    actions = [log["action"] for log in logs]
    assert any("EXPORT" in a for a in actions)
