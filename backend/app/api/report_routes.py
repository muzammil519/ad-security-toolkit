from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.users import Role, AppUser
from app.auth.dependencies import require_role
from app.services.report_pdf import generate_report_pdf
from app.services.audit_log import record

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/pdf")
def download_pdf_report(user: AppUser = Depends(require_role(Role.SECURITY_ANALYST)),
                         db: Session = Depends(get_db)):
    """
    Renders the current findings/score/attack-path snapshot as a PDF.
    Does not run a new scan — call POST /api/assessment/run first if you
    want the report to reflect fresh data.
    """
    pdf_bytes = generate_report_pdf(db, generated_by=user.username)
    record(db, user.username, "REPORT_GENERATED", detail=f"{len(pdf_bytes)} bytes")
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=ad_security_assessment_report.pdf"},
    )
