import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import Text, cast, extract, func, or_
from sqlalchemy.orm import Session, load_only

from app.api.admin.schemas import (
    AssignPromoCodeRequest,
    BlacklistEmailRequest,
    CreateAdminRequest,
    CreateSocAnalystRequest,
    GeneratePromoCodeRequest,
    PersonalEmailApprovalRequest,
    ToolUpdateRequest,
    UserScanQuotaRequest,
    VaptBlockRequest,
)
from app.api.admin.service import (
    assign_promo_code_to_user,
    approve_cloud_assessment_access,
    block_email,
    block_vapt_access,
    approve_vapt_access,
    approve_webscan_access,
    revoke_vapt_access,
    revoke_cloud_assessment_access,
    revoke_webscan_access,
    reset_user_scan_usage,
    set_user_scan_limit,
    unblock_vapt_access,
    check_escalation_rules,
    create_personal_email_invitation,
    create_subscription_plan,
    delete_admin,
    delete_promo_code,
    delete_soc_analyst,
    set_soc_analyst_active,
    disable_promo_code,
    delete_subscription_plan,
    generate_promo_code,
    get_audit_logs,
    get_blacklisted_emails,
    get_cve_enrichment,
    get_promo_codes,
    get_scan_summaries,
    get_security_alerts,
    get_soc_dashboard,
    get_subscription_plans,
    get_total_scans,
    get_users_by_org,
    get_vulnerability_aging,
    list_personal_email_invitations,
    provision_admin_account,
    provision_soc_analyst_account,
    revoke_personal_email_invitation,
    unblock_email,
    update_security_alert_status,
    update_subscription_plan,
)
from app.api.admin.semgrep_status import SemgrepVersionCheckError, get_semgrep_version_status
from app.api.admin.prowler_status import ProwlerVersionCheckError, get_prowler_version_status
from app.api.admin.tool_updates import ToolUpdateError, dispatch_tool_update
from app.api.webscan.acunetix import get_scanner_connection_status
from app.api.vapt.report_generator import generate_vapt_report_pdf, generate_vapt_verification_report_pdf, generate_vapt_report_xlsx, generate_vapt_verification_report_xlsx
from app.api.vapt.routes import _region_display_name, _require_open_vapt_cycle, _to_detail, _to_list_item, _uploader_email_map, _verification_download_filename, _vapt_period_filters
from app.api.vapt import schedule_service
from app.core.middleware import (
    require_admin,
    require_admin_or_soc_analyst,
    get_org_approved_regions,
)
from app.core.websocket_manager import ws_manager
from app.db.base import get_db
from app.db.models import CloudSecurityAssessment, Organization, User, VaptImport, VaptRescanSchedule
from app.utils.email import send_vapt_rescan_schedule_email 
from pydantic import BaseModel
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/tools/semgrep")
def semgrep_version_status(
    _current_admin: User = Depends(require_admin),
):
    try:
        return get_semgrep_version_status()
    except SemgrepVersionCheckError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/tools/prowler")
def prowler_version_status(
    _current_admin: User = Depends(require_admin),
):
    try:
        return get_prowler_version_status()
    except ProwlerVersionCheckError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.post("/tools/update")
def start_tool_update(
    req: ToolUpdateRequest,
    _current_admin: User = Depends(require_admin),
):
    get_status = {
        "semgrep": get_semgrep_version_status,
        "prowler": get_prowler_version_status,
    }[req.tool]
    try:
        status = get_status()
    except (SemgrepVersionCheckError, ProwlerVersionCheckError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    if status["update_available"] is not True:
        raise HTTPException(
            status_code=409,
            detail=f"{req.tool.capitalize()} does not have an available update.",
        )

    try:
        return dispatch_tool_update(req.tool, status["latest_version"])
    except ToolUpdateError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/tools/webscan-connection")
def webscan_connection_status(
    _current_admin: User = Depends(require_admin),
):
    return get_scanner_connection_status()


def get_request_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def get_public_ip(request: Request) -> str | None:
    public_ip = request.headers.get("x-public-ip")
    if public_ip:
        return public_ip.strip()

    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()

    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()

    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        return cf_ip.strip()

    return None


@router.post("/generate-promo")
def generate_promo(
    req: GeneratePromoCodeRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    return generate_promo_code(
        db,
        expires_at=req.expires_at,
        current_admin=current_admin,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.get("/promo-codes")
def list_promo_codes(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return get_promo_codes(db)


@router.post("/promo-codes/assign")
def assign_promo(
    req: AssignPromoCodeRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Assign a promo code directly to a user, applying the benefit immediately."""
    return assign_promo_code_to_user(
        promo_code=req.promo_code,
        email=req.email,
        db=db,
        current_admin=current_admin,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.delete("/promo-codes/{code}/delete")
def delete_promo(
    code: str,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Delete a promo code (both used and unused codes can be deleted)"""
    return delete_promo_code(code, db, current_admin=current_admin, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.put("/promo-codes/{code}/disable")
def disable_promo(
    code: str,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Disable a claimed promo code and revoke its privileges"""
    return disable_promo_code(code, db, current_admin=current_admin, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/personal-email/approve")
def approve_personal_email(
    req: PersonalEmailApprovalRequest,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    return create_personal_email_invitation(req.email, current_admin, db, notes=req.notes)


@router.get("/personal-email")
def list_personal_email(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return list_personal_email_invitations(db)


@router.delete("/personal-email/{email}")
def revoke_personal_email(email: str, db: Session = Depends(get_db), _current_admin: User = Depends(require_admin)):
    return revoke_personal_email_invitation(email, db)


@router.get("/users")
def list_users_by_org(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return get_users_by_org(db)


@router.post("/create-admin")
def create_admin(
    req: CreateAdminRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    return provision_admin_account(req.email, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.delete("/admin/{email}")
def delete_admin_account(
    email: str,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Delete an admin account by email. Cannot delete the default admin or yourself."""
    return delete_admin(email, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/create-soc-analyst")
def create_soc_analyst(
    req: CreateSocAnalystRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Provision a SOC analyst account (read-only platform VAPT viewer)."""
    return provision_soc_analyst_account(
        req.email,
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.delete("/soc-analyst/{email}")
def delete_soc_analyst_account(
    email: str,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Delete a SOC analyst account by email."""
    return delete_soc_analyst(
        email,
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.patch("/soc-analyst/{email}/active")
def set_soc_analyst_active_status(
    email: str,
    payload: dict,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    active = payload.get("is_active")
    if not isinstance(active, bool):
        raise HTTPException(status_code=400, detail="is_active must be a boolean")
    return set_soc_analyst_active(
        email,
        active,
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


# ─── Platform-wide VAPT view (admins + SOC analysts, read-only) ──────────────

def _platform_import_or_404(db: Session, import_id: str) -> VaptImport:
    try:
        parsed_uuid = uuid.UUID(import_id)
    except (ValueError, AttributeError):
        raise HTTPException(status_code=404, detail="VAPT import not found.")
    record = db.query(VaptImport).filter(VaptImport.import_id == parsed_uuid).first()
    if not record:
        raise HTTPException(status_code=404, detail="VAPT import not found.")
    return record


def _org_domain_map(db: Session, records: list[VaptImport]) -> dict[str, str | None]:
    """Map org_id → human-readable domain list (org.domain is a JSON array)."""
    org_ids = {r.org_id for r in records if r.org_id}
    if not org_ids:
        return {}
    orgs = db.query(Organization).filter(Organization.org_id.in_(org_ids)).all()
    result: dict[str, str | None] = {}
    for org in orgs:
        value = org.domain
        if isinstance(value, list):
            value = ", ".join(str(d) for d in value if d)
        elif not isinstance(value, str):
            value = str(value) if value is not None else None
        result[org.org_id] = value or None
    return result


class AdminRescanScheduleRequest(BaseModel):
    scheduled_at: str
    scheduled_timezone: str = "Asia/Kolkata"
    hosts: list[str] | None = None
    recurrence: dict | None = None
    note: str | None = None


@router.post("/vapt/imports/{import_id}/rescan-schedule")
async def schedule_vapt_rescan_admin(
    import_id: str,
    body: AdminRescanScheduleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_or_soc_analyst),
):
    record = _platform_import_or_404(db, import_id)

    # SOC scheduling goes through the same gates as client scheduling: the
    # client must have completed its review, SOC must have accepted the
    # remediation, and at least one finding must be pending verification.
    from app.api.vapt.routes import _validate_rescan_prerequisites
    _validate_rescan_prerequisites(record)

    existing_schedule = db.query(VaptRescanSchedule).filter(
        VaptRescanSchedule.import_id == record.import_id,
        VaptRescanSchedule.status.in_(["scheduled", "requested", "approval_pending", "approved", "rejected"]),
    ).first()
    if existing_schedule:
        raise HTTPException(status_code=409, detail="An active verification schedule already exists for this VAPT cycle")

    try:
        scheduled_at = datetime.fromisoformat(body.scheduled_at)
        if scheduled_at.tzinfo is None:
            scheduled_at = scheduled_at.replace(tzinfo=ZoneInfo(body.scheduled_timezone))
        else:
            scheduled_at = scheduled_at.astimezone(ZoneInfo(body.scheduled_timezone))
        scheduled_at = scheduled_at.astimezone(timezone.utc)
    except (TypeError, ValueError, ZoneInfoNotFoundError):
        raise HTTPException(status_code=400, detail="scheduled_at must be an ISO8601 datetime and scheduled_timezone must be a valid IANA timezone")

    if scheduled_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="scheduled_at must be in the future")

    schedule = await schedule_service.create_schedule(
        db,
        record,
        current_user,
        scheduled_at,
        hosts=body.hosts,
        recurrence=body.recurrence,
        note=body.note,
        scheduled_timezone=body.scheduled_timezone,
        date_proposed_by="soc",
    )

    try:
        soc_emails = [u.email for u in db.query(User).filter(User.role == "soc_analyst").all() if u.email]
        requester_email = current_user.email
        recipients = set(soc_emails) | {requester_email}
        for email in recipients:
            try:
                send_vapt_rescan_schedule_email(
                    to_email=email,
                    scheduled_by_email=requester_email,
                    import_id=str(record.import_id),
                    file_name=record.file_name,
                    scheduled_at_iso=scheduled_at.isoformat(),
                    hosts=body.hosts or [],
                    schedule_id=str(schedule.id),
                )
            except Exception:
                pass
    except Exception:
        pass

    try:
        await ws_manager.send(
            record.org_id,
            {
                "event": "vapt_rescan_scheduled",
                "org_id": record.org_id,
                "import_id": str(record.import_id),
                "schedule_id": str(schedule.id),
                "scheduled_at": scheduled_at.isoformat(),
                "hosts": body.hosts or [],
            },
        )
    except Exception:
        pass

    return {"success": True, "schedule_id": str(schedule.id)}


@router.get("/vapt/imports")
def list_all_vapt_imports(
    page: int | None = Query(None, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    org_id: str | None = None,
    year: str | None = None,
    month: int | None = Query(None, ge=1, le=12),
    search: str | None = None,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Return VAPT imports, optionally paged for the SOC report library."""
    base_query = db.query(VaptImport)
    if page is None:
        records = base_query.order_by(VaptImport.created_at.desc()).all()
        emails = _uploader_email_map(db, records)
        org_domains = _org_domain_map(db, records)
        items = []
        for r in records:
            item = _to_list_item(r, uploader_email=emails.get(str(r.uploaded_by)) if r.uploaded_by else None)
            item["org_domain"] = org_domains.get(r.org_id)
            items.append(item)
        return items

    client_rows = (
        db.query(
            VaptImport.org_id,
            func.max(VaptImport.created_at),
            func.count(VaptImport.import_id),
        )
        .group_by(VaptImport.org_id)
        .all()
    )
    client_org_ids = [row[0] for row in client_rows if row[0]]
    orgs = db.query(Organization).filter(Organization.org_id.in_(client_org_ids)).all() if client_org_ids else []
    org_domains_by_id = {}
    for org in orgs:
        value = org.domain
        if isinstance(value, list):
            value = ", ".join(str(domain) for domain in value if domain)
        elif not isinstance(value, str):
            value = str(value) if value is not None else None
        org_domains_by_id[org.org_id] = value or None
    clients = [
        {
            "org_id": row[0],
            "name": org_domains_by_id.get(row[0]) or "Unknown organization",
            "latest": row[1].isoformat() if row[1] else None,
            "count": int(row[2] or 0),
        }
        for row in client_rows
        if row[0]
    ]
    latest_client = max(
        (row for row in client_rows if row[0]),
        key=lambda row: row[1] or datetime.min,
        default=None,
    )
    effective_org_id = (
        None if org_id == "all"
        else org_id or (latest_client[0] if latest_client else None)
    )

    query = (
        db.query(VaptImport)
        .outerjoin(User, VaptImport.uploaded_by == User.user_id)
        .outerjoin(Organization, VaptImport.org_id == Organization.org_id)
    )
    if effective_org_id:
        query = query.filter(VaptImport.org_id == effective_org_id)

    year_query = db.query(extract("year", VaptImport.created_at))
    if effective_org_id:
        year_query = year_query.filter(VaptImport.org_id == effective_org_id)
    available_years = [
        int(row[0])
        for row in year_query.distinct().all()
        if row[0] is not None
    ]
    available_years.sort(reverse=True)
    query, effective_year = _vapt_period_filters(query, available_years, year, month)
    search_text = (search or "").strip()
    if search_text:
        pattern = f"%{search_text}%"
        query = query.filter(
            or_(
                VaptImport.file_name.ilike(pattern),
                User.email.ilike(pattern),
                cast(Organization.domain, Text).ilike(pattern),
                VaptImport.source_tool.ilike(pattern),
            )
        )

    total = query.order_by(None).count()
    total_findings, worst_score = (
        query.with_entities(
            func.coalesce(func.sum(VaptImport.total_findings), 0),
            func.coalesce(func.max(VaptImport.risk_score), 0),
        ).first()
        or (0, 0)
    )
    records = (
        query.order_by(VaptImport.created_at.desc(), VaptImport.import_id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    emails = _uploader_email_map(db, records)
    org_domains = _org_domain_map(db, records)
    items = []
    for r in records:
        item = _to_list_item(r, uploader_email=emails.get(str(r.uploaded_by)) if r.uploaded_by else None)
        item["org_domain"] = org_domains.get(r.org_id)
        items.append(item)
    available_months = []
    if effective_year is not None:
        month_query = db.query(extract("month", VaptImport.created_at)).filter(
            extract("year", VaptImport.created_at) == effective_year
        )
        if effective_org_id:
            month_query = month_query.filter(VaptImport.org_id == effective_org_id)
        available_months = sorted(
            int(row[0]) for row in month_query.distinct().all() if row[0] is not None
        )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "clients": sorted(clients, key=lambda client: client["name"].lower()),
        "effective_org_id": effective_org_id,
        "available_years": available_years,
        "available_months": available_months,
        "effective_year": effective_year,
        "summary": {
            "total_findings": int(total_findings or 0),
            "worst_score": int(worst_score or 0),
        },
    }


@router.get("/vapt/imports/{import_id}")
def get_all_vapt_import(
    import_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Full detail of any VAPT import on the platform."""
    record = _platform_import_or_404(db, import_id)
    emails = _uploader_email_map(db, [record])
    item = _to_detail(record, uploader_email=emails.get(str(record.uploaded_by)) if record.uploaded_by else None)
    item["org_domain"] = _org_domain_map(db, [record]).get(record.org_id)
    return item


@router.delete("/vapt/imports/{import_id}")
def delete_vapt_import_admin(
    import_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Delete any VAPT import from the platform."""
    record = _platform_import_or_404(db, import_id)
    _require_open_vapt_cycle(record)
    db.delete(record)
    db.commit()
    return {"success": True, "import_id": import_id}


@router.get("/vapt/imports/{import_id}/report")
def download_all_vapt_report(
    import_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Download the PDF report for any VAPT import on the platform."""
    record = _platform_import_or_404(db, import_id)
    try:
        pdf_bytes = generate_vapt_report_pdf(record, client_name=_region_display_name(db, record))
    except Exception as exc:  # pragma: no cover - defensive
        raise HTTPException(
            status_code=500,
            detail=f"Failed to generate the PDF report: {exc}",
        )
    safe_name = "".join(c for c in record.file_name if c.isalnum() or c in "._-") or "vapt-report"
    safe_name = safe_name.replace(" ", "-")
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="vapt-report-{safe_name}.pdf"'
        },
    )


@router.get("/vapt/imports/{import_id}/rescan-schedule/{schedule_id}/report")
def download_vapt_verification_report_admin(
    import_id: str,
    schedule_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Download one verification scan report for the platform team."""
    record = _platform_import_or_404(db, import_id)
    schedule = db.query(VaptRescanSchedule).filter(
        VaptRescanSchedule.id == schedule_id,
        VaptRescanSchedule.import_id == record.import_id,
    ).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Verification schedule not found")
    try:
        pdf_bytes = generate_vapt_verification_report_pdf(schedule, record, prepared_for=_region_display_name(db, record))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate the verification PDF report: {exc}")
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{_verification_download_filename(schedule, schedule_id, "pdf")}"'},
    )


@router.get("/vapt/imports/{import_id}/report/excel")
def download_all_vapt_report_excel(
    import_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Download the Excel report for any VAPT import on the platform."""
    record = _platform_import_or_404(db, import_id)
    try:
        xlsx_bytes = generate_vapt_report_xlsx(record)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate the Excel report: {exc}")
    safe_name = "".join(c for c in record.file_name if c.isalnum() or c in "._-") or "vapt-report"
    safe_name = safe_name.replace(" ", "-")
    return StreamingResponse(
        iter([xlsx_bytes]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="vapt-report-{safe_name}.xlsx"'},
    )


@router.get("/vapt/imports/{import_id}/rescan-schedule/{schedule_id}/report/excel")
def download_vapt_verification_report_admin_excel(
    import_id: str,
    schedule_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Download one verification scan report as Excel for the platform team."""
    record = _platform_import_or_404(db, import_id)
    schedule = db.query(VaptRescanSchedule).filter(
        VaptRescanSchedule.id == schedule_id,
        VaptRescanSchedule.import_id == record.import_id,
    ).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Verification schedule not found")
    try:
        xlsx_bytes = generate_vapt_verification_report_xlsx(schedule, record, prepared_for=_region_display_name(db, record))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate verification Excel: {exc}")
    return StreamingResponse(
        iter([xlsx_bytes]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{_verification_download_filename(schedule, schedule_id, "xlsx")}"'},
    )


@router.get("/vapt/organizations")
def list_vapt_organizations(
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Organizations a SOC analyst can publish an uploaded report to."""
    orgs = db.query(Organization).order_by(cast(Organization.domain, Text).asc()).all()
    result = []
    for org in orgs:
        value = org.domain
        if isinstance(value, list):
            value = ", ".join(str(d) for d in value if d)
        elif not isinstance(value, str):
            value = str(value) if value is not None else None
        result.append({
            "org_id": org.org_id,
            "domain": value or None,
            "approved_regions": get_org_approved_regions(db, org.org_id),
        })
    return result


@router.post("/blacklist/block")
def block_user_by_email(
    req: BlacklistEmailRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    email = req.email
    if not email and req.user_id:
        target = db.query(User).filter(User.user_id == req.user_id).first()
        email = target.email if target else None
    if not email:
        raise HTTPException(status_code=400, detail="email or user_id is required")
    return block_email(email, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/blacklist/unblock")
def unblock_user_by_email(
    req: BlacklistEmailRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    email = req.email
    if not email and req.user_id:
        target = db.query(User).filter(User.user_id == req.user_id).first()
        email = target.email if target else None
    if not email:
        raise HTTPException(status_code=400, detail="email or user_id is required")
    return unblock_email(email, db, current_admin=current_admin, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.get("/blacklist")
def list_blacklisted_emails(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return get_blacklisted_emails(db)


@router.post("/vapt/block")
def block_vapt_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Block an individual user from accessing VAPT (reversible)."""
    identifier = req.user_id or req.email
    return block_vapt_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/vapt/approve")
def approve_vapt_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Approve an individual user's VAPT access."""
    identifier = req.user_id or req.email
    return approve_vapt_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/vapt/revoke")
def revoke_vapt_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Revoke an individual user's VAPT approval."""
    identifier = req.user_id or req.email
    return revoke_vapt_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/webscan/approve")
def approve_webscan_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return approve_webscan_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/webscan/revoke")
def revoke_webscan_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return revoke_webscan_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/cloud-assessment/approve")
def approve_cloud_assessment_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return approve_cloud_assessment_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.post("/cloud-assessment/revoke")
def revoke_cloud_assessment_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return revoke_cloud_assessment_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.put("/webscan/quota")
def set_webscan_scan_limit_route(
    req: UserScanQuotaRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return set_user_scan_limit(
        identifier,
        "webscan",
        req.scan_limit,
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.post("/webscan/quota/reset")
def reset_webscan_scan_usage_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return reset_user_scan_usage(
        identifier,
        "webscan",
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.put("/cloud-assessment/quota")
def set_cloud_assessment_scan_limit_route(
    req: UserScanQuotaRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return set_user_scan_limit(
        identifier,
        "cloud_assessment",
        req.scan_limit,
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.post("/cloud-assessment/quota/reset")
def reset_cloud_assessment_scan_usage_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    identifier = req.user_id or req.email
    return reset_user_scan_usage(
        identifier,
        "cloud_assessment",
        current_admin,
        db,
        ip_address=get_request_ip(request),
        public_ip=get_public_ip(request),
    )


@router.post("/vapt/unblock")
def unblock_vapt_access_route(
    req: VaptBlockRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Restore an individual user's VAPT access."""
    identifier = req.user_id or req.email
    return unblock_vapt_access(identifier, current_admin, db, ip_address=get_request_ip(request), public_ip=get_public_ip(request))


@router.get("/scans/summaries")
def list_scan_summaries(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return get_scan_summaries(db)


@router.get("/scans/total")
def get_scans_total(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return get_total_scans(db)


@router.get("/cloud-assessments")
def list_cloud_assessments_for_admin(
    limit: int = Query(default=500, ge=1, le=1000),
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    rows = (
        db.query(CloudSecurityAssessment, User, Organization)
        .options(
            load_only(
                CloudSecurityAssessment.scan_id,
                CloudSecurityAssessment.user_id,
                CloudSecurityAssessment.provider,
                CloudSecurityAssessment.status,
                CloudSecurityAssessment.summary,
                CloudSecurityAssessment.scope,
                CloudSecurityAssessment.created_at,
                CloudSecurityAssessment.completed_at,
            )
        )
        .outerjoin(User, CloudSecurityAssessment.user_id == User.user_id)
        .outerjoin(Organization, User.org_id == Organization.org_id)
        .order_by(CloudSecurityAssessment.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "scan_id": scan.scan_id,
            "client_email": user.email if user else None,
            "organization_domain": organization.domain if organization else None,
            "provider": scan.provider,
            "status": scan.status,
            "account_id": (scan.summary or {}).get("account_id")
            if isinstance(scan.summary, dict)
            else None,
            "scope": scan.scope or {},
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        }
        for scan, user, organization in rows
    ]



@router.get("/subscription/plans")
def list_subscription_plans(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return get_subscription_plans(db)


@router.post("/subscription/plans")
def create_plan(
    req: dict,
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return create_subscription_plan(req, db)


@router.put("/subscription/plans/{plan_id}")
def update_plan(
    plan_id: str,
    req: dict,
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return update_subscription_plan(plan_id, req, db)


@router.delete("/subscription/plans/{plan_id}")
def delete_plan(
    plan_id: str,
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return delete_subscription_plan(plan_id, db)


@router.get("/audit/logs")
def list_audit_logs(
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return {"logs": get_audit_logs(db)}


@router.get("/security/alerts")
def list_security_alerts(
    status: str | None = Query(None),
    severity: str | None = Query(None),
    db: Session = Depends(get_db),
    _current_admin: User = Depends(require_admin),
):
    return {"alerts": get_security_alerts(db, status=status, severity=severity)}


@router.patch("/security/alerts/{alert_id}")
def update_security_alert(
    alert_id: int,
    payload: dict,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin),
):
    """Triage a security alert: acknowledge or resolve it."""
    status = str(payload.get("status") or "").strip().lower()
    return update_security_alert_status(alert_id, status, current_admin, db)


# ─── SOC console (admins + SOC analysts) ─────────────────────────────────────

@router.get("/soc/dashboard")
def soc_dashboard(
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Platform-wide SOC KPIs: severity distribution, remediation aging, leaderboard."""
    return get_soc_dashboard(db)


@router.get("/soc/vulnerability-aging")
def soc_vulnerability_aging(
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Track the same vulnerability (plugin + host) across VAPT cycles."""
    return get_vulnerability_aging(db)


@router.get("/soc/cves")
def soc_cve_enrichment(
    import_id: str,
    db: Session = Depends(get_db),
    _current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Unique CVEs in a VAPT import, enriched from the public CVE API."""
    return get_cve_enrichment(db, import_id)


@router.post("/soc/check-escalations")
def soc_check_escalations(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_or_soc_analyst),
):
    """Manually run the escalation rules (critical/high findings aging)."""
    return {"escalated": check_escalation_rules(db, current_user)}
