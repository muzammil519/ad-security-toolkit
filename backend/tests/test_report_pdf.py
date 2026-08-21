from app.adapters.mock_adapter import MockADAdapter
from app.services.enumeration import run_enumeration
from app.services.privilege_analysis import run_privilege_analysis
from app.services.report_pdf import generate_report_pdf


def test_pdf_report_generates_valid_pdf_bytes(db_session):
    run_enumeration(db_session, MockADAdapter())
    run_privilege_analysis(db_session)

    pdf_bytes = generate_report_pdf(db_session, generated_by="test-analyst")

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-")  # valid PDF header
    assert len(pdf_bytes) > 2000  # a real multi-section report, not an empty shell


def test_pdf_report_works_with_zero_findings(db_session):
    """Must not crash when there's nothing to report (e.g. before any scan)."""
    pdf_bytes = generate_report_pdf(db_session, generated_by="test-analyst")
    assert pdf_bytes.startswith(b"%PDF-")


def test_pdf_report_endpoint_requires_analyst_role(client, viewer_headers, analyst_headers):
    resp = client.get("/api/reports/pdf", headers=viewer_headers)
    assert resp.status_code == 403

    client.post("/api/assessment/run", headers=analyst_headers)
    resp = client.get("/api/reports/pdf", headers=analyst_headers)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert resp.content.startswith(b"%PDF-")
