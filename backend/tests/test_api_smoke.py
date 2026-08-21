def test_health(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_login_wrong_password_rejected(client):
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert resp.status_code == 401


def test_unauthenticated_request_rejected(client):
    resp = client.get("/api/findings")
    assert resp.status_code == 401


def test_viewer_cannot_run_assessment(client, viewer_headers):
    """RBAC must be enforced server-side, not just hidden in the UI."""
    resp = client.post("/api/assessment/run", headers=viewer_headers)
    assert resp.status_code == 403


def test_viewer_cannot_change_finding_status(client, viewer_headers, analyst_headers):
    client.post("/api/assessment/run", headers=analyst_headers)
    findings = client.get("/api/findings", headers=viewer_headers).json()
    assert findings
    resp = client.patch(
        f"/api/findings/{findings[0]['id']}/status",
        params={"status_value": "ACCEPTED_RISK"},
        headers=viewer_headers,
    )
    assert resp.status_code == 403


def test_analyst_can_run_assessment_and_view_findings(client, analyst_headers):
    run_resp = client.post("/api/assessment/run", headers=analyst_headers)
    assert run_resp.status_code == 200, run_resp.text
    body = run_resp.json()
    assert body["enumeration"]["principals"] > 0
    assert sum(body["privilege_analysis"].values()) > 0
    assert body["attack_path_analysis"]["paths_found"] >= 0

    findings_resp = client.get("/api/findings", headers=analyst_headers)
    assert findings_resp.status_code == 200
    assert len(findings_resp.json()) > 0


def test_dashboard_summary_reflects_findings(client, analyst_headers):
    client.post("/api/assessment/run", headers=analyst_headers)
    resp = client.get("/api/dashboard/summary", headers=analyst_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["object_counts"]["users"] > 0
    assert 0 <= body["security_score"]["score"] <= 100
    assert body["findings_by_severity"]  # at least one severity bucket populated


def test_only_admin_can_read_audit_log(client, analyst_headers, admin_headers):
    resp = client.get("/api/audit-log", headers=analyst_headers)
    assert resp.status_code == 403
    resp = client.get("/api/audit-log", headers=admin_headers)
    assert resp.status_code == 200


def test_assessment_run_is_audit_logged(client, analyst_headers, admin_headers):
    client.post("/api/assessment/run", headers=analyst_headers)
    log = client.get("/api/audit-log", headers=admin_headers).json()
    actions = {e["action"] for e in log}
    assert "ASSESSMENT_STARTED" in actions
    assert "ASSESSMENT_COMPLETED" in actions
