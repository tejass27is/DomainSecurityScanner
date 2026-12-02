import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Database, FileText, Globe, Layers, Download, Eye,
  AlertCircle, Server, Activity, FileSpreadsheet, FileDigit,
} from "lucide-react";
import {
  getVaptImports,
  downloadVaptReport,
  getVaptAccessStatus,
  getWebSocketUrl,
} from "../services/api";
import {
  severityMeta,
  riskTone,
  fmtDate,
  FORMAT_BADGE,
  formatLabel,
} from "../utils/vaptReport";
import {
  MONTH_LABELS_SHORT,
} from "../utils/vaptReportFilter";

const FORMAT_ICON = {
  xml: FileText,
  csv: FileSpreadsheet,
  xlsx: FileDigit,
};

function RiskPill({ score }) {
  const meta = riskTone(score);
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-extrabold ${meta.badge}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
      {score}
      <span className="font-semibold opacity-70">/100</span>
    </span>
  );
}

const LIFECYCLE_LABEL = {
  report_published: "Initial report published",
  awaiting_soc_remediation_acceptance: "Remediation review in progress",
  revalidation_required: "Re-validation required",
  revalidation_scheduled: "Re-validation scheduled",
  revalidation_verification_pending: "SOC decision pending",
  closure_pending_client_due_date: "SOC approved closure — due date required",
  closure_pending_soc_due_date: "Client due date pending SOC approval",
  closed: "Cycle closed",
  remediation_required: "Remediation required",
};

function PeriodChip({ active, onClick, children }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded-2xl border px-4 py-2 text-xs font-semibold transition duration-150 ${
        active
          ? "border-transparent bg-gradient-to-r from-purple-600 to-sky-600 text-white shadow-lg shadow-sky-500/10"
          : "border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-950/60 dark:text-slate-300 dark:hover:border-slate-500 dark:hover:bg-slate-900"
      }`}
    >
      {children}
    </button>
  );
}

export default function VaptReports() {
  const navigate = useNavigate();
  const [imports, setImports] = useState([]);
  const [pageInfo, setPageInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  // Default = current year when the org has reports in it, else its newest year;
  // month narrows within the selected year. "all" shows every year.
  const [yearFilter, setYearFilter] = useState(null);
  const [monthFilter, setMonthFilter] = useState(null);
  const [approvedRegionCodes, setApprovedRegionCodes] = useState([]);
  const [checklistUpdates, setChecklistUpdates] = useState([]);
  const [regionFilter, setRegionFilter] = useState(null);
  const [page, setPage] = useState(1);
  const [accessReady, setAccessReady] = useState(false);
  const loadImportsRef = useRef(null);

  const loadImports = useCallback(async () => {
    const token = localStorage.getItem("token");
    if (!token) {
      navigate("/auth", { replace: true });
      return;
    }
    setLoading(true);
    setError("");
    try {
      const data = await getVaptImports(token, {
        page,
        page_size: 25,
        year: yearFilter,
        month: monthFilter,
        region: regionFilter,
      });
      setImports(data?.items || []);
      setPageInfo(data);
    } catch (err) {
      setError(err?.message || "Failed to load imports.");
    } finally {
      setLoading(false);
    }
  }, [navigate, page, yearFilter, monthFilter, regionFilter]);

  useEffect(() => {
    loadImportsRef.current = loadImports;
  }, [loadImports]);

  useEffect(() => {
    const token = localStorage.getItem("token");
    if (!token) {
      navigate("/auth", { replace: true });
      return;
    }

    const checkAccess = async () => {
      try {
        const profile = JSON.parse(localStorage.getItem("user") || "null");
        const isStaff = profile?.role === "admin" || profile?.role === "soc_analyst";
        if (isStaff) {
          setAccessReady(true);
          return;
        }

        const [status] = await Promise.all([
          getVaptAccessStatus(token),
        ]);
        setApprovedRegionCodes(
          status?.approved_region_codes ||
            (status?.approved_regions || []).map((region) =>
              typeof region === "string" ? region : region?.code,
            ).filter(Boolean),
        );

        const requestedUpdates = (status?.pending_regions || []).filter(
          (region) => region.checklist_review_status === "changes_requested",
        );
        setChecklistUpdates(requestedUpdates);

        if (!status?.vapt_access_enabled) {
          const updateRegion = requestedUpdates[0]?.code;
          navigate(
            updateRegion
              ? `/vapt?region_request=1&region_code=${encodeURIComponent(updateRegion)}`
              : "/vapt",
            { replace: true },
          );
          return;
        }

        setAccessReady(true);
      } catch {
        navigate("/vapt", { replace: true });
      }
    };

    checkAccess();
  }, [navigate]);

  useEffect(() => {
    if (accessReady) loadImports();
  }, [accessReady, loadImports]);

  // ── WebSocket listener for rescan events ──
  useEffect(() => {
    if (typeof window === "undefined" || !window.WebSocket) return;
    const token = localStorage.getItem("token");
    if (!token) return;
    let user;
    try {
      user = JSON.parse(localStorage.getItem("user") || "null");
    } catch {
      return;
    }
    const isStaff = user?.role === "admin" || user?.role === "soc_analyst";
    const channel = isStaff ? "platform" : user?.org_id;
    if (!channel) return;

    let cancelled = false;
    const ws = new WebSocket(getWebSocketUrl(channel));
    ws.onmessage = (event) => {
      try {
        const message = JSON.parse(event.data);
        if (["vapt_access_requested", "vapt_region_requested", "vapt_rescan_scheduled", "vapt_rescan_approved", "vapt_rescan_date_requested", "vapt_rescan_completed", "vapt_rescan_rejected", "vapt_rescan_failed", "vapt_rescan_reminder", "report_published", "client_review_completed", "vapt_region_reviewed", "vapt_access_reviewed", "vapt_remediation_reviewed", "vapt_verification_decided", "vapt_verification_followup_requested", "vapt_verification_review_completed", "vapt_closure_pending_client_due_date", "vapt_cycle_closed"].includes(message.event)) {
          if (!cancelled) loadImportsRef.current?.();
        }
      } catch {
        // ignore invalid payload
      }
    };
    return () => {
      cancelled = true;
      ws.close();
    };
  }, []);


  const handleDownload = useCallback(async (importId) => {
    const token = localStorage.getItem("token");
    if (!token) return;
    try {
      await downloadVaptReport(importId, token);
    } catch (err) {
      setError(err?.message || "Failed to download the report.");
    }
  }, []);

  const availableYears = pageInfo?.available_years || [];
  const effectiveYear = yearFilter === "all" ? null : (yearFilter ?? pageInfo?.effective_year ?? null);
  const availableMonths = pageInfo?.available_months || [];
  const availableRegionCodes = [...new Set([
    ...(pageInfo?.available_regions || []),
    ...approvedRegionCodes,
  ])].sort();
  const filteredImports = imports;

  const handleYearClick = (year) => {
    setYearFilter(year);
    setMonthFilter(null);
    setPage(1);
  };

  const totalFindings = pageInfo?.summary?.total_findings || 0;
  const worstScore = pageInfo?.summary?.worst_score || 0;
  const totalPages = Math.max(1, Math.ceil((pageInfo?.total || 0) / (pageInfo?.page_size || 25)));

  return (
    <div className="min-h-screen text-slate-900 dark:text-slate-100">
      <div className="mx-auto max-w-[1400px] px-4 py-8 sm:px-6 lg:px-10">
        {/* ── Page header ── */}
        <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="mb-2 flex items-center gap-2">
              <span className="material-symbols-outlined text-purple-600 dark:text-purple-400">fact_check</span>
              <span className="text-[11px] font-black uppercase tracking-[0.28em] text-purple-700 dark:text-purple-400">
                VAPT Report Import
              </span>
            </div>
            <h1 className="text-3xl font-extrabold tracking-tight sm:text-4xl">Report Library</h1>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500 dark:text-slate-400">
              VAPT assessments published to your organization by your security team. View, solve
              findings and download PDFs.
            </p>
          </div>
          <button type="button" onClick={() => navigate("/vapt?region_request=1")} className="inline-flex items-center gap-2 rounded-xl bg-purple-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-purple-700">
            <Globe size={16} /> Request Region
          </button>
        </div>

        {checklistUpdates.length > 0 && (
          <section className="mb-6 rounded-2xl border border-amber-300 bg-amber-50 p-5 dark:border-amber-800 dark:bg-amber-950/30">
            <h2 className="font-bold text-amber-900 dark:text-amber-200">
              SOC requested checklist updates
            </h2>
            <p className="mt-1 text-sm text-amber-800 dark:text-amber-300">
              Update the flagged checklist item(s) and resubmit them for SOC review. Your other submitted answers will be kept.
            </p>
            <div className="mt-4 flex flex-wrap gap-3">
              {checklistUpdates.map((region) => (
                <button
                  key={region.code}
                  type="button"
                  onClick={() => navigate(`/vapt?region_request=1&region_code=${encodeURIComponent(region.code)}`)}
                  className="rounded-xl bg-amber-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-amber-700"
                >
                  Update {region.name || region.code} checklist
                </button>
              ))}
            </div>
          </section>
        )}

        {/* ── Summary strip ── */}
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="flex items-center gap-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-purple-50 text-purple-600 dark:bg-purple-950/40 dark:text-purple-400">
              <Database size={20} />
            </div>
            <div>
              <p className="text-2xl font-extrabold leading-none">{pageInfo?.total || 0}</p>
              <p className="mt-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">Imports</p>
            </div>
          </div>
          <div className="flex items-center gap-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-sky-50 text-sky-600 dark:bg-sky-950/40 dark:text-sky-400">
              <Layers size={20} />
            </div>
            <div>
              <p className="text-2xl font-extrabold leading-none">{totalFindings}</p>
              <p className="mt-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">Normalized findings</p>
            </div>
          </div>
          <div className="flex items-center gap-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-amber-50 text-amber-600 dark:bg-amber-950/40 dark:text-amber-400">
              <Activity size={20} />
            </div>
            <div>
              <p className="text-2xl font-extrabold leading-none">{worstScore}</p>
              <p className="mt-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">Highest risk score</p>
            </div>
          </div>
        </div>

        {/* ── Region tabs ── */}
        {availableRegionCodes.length > 1 && (
          <div className="mb-6 flex flex-wrap items-center gap-2">
            <span className="mr-1 text-xs font-black uppercase tracking-[0.28em] text-slate-400 dark:text-slate-500">
              Region
            </span>
            <PeriodChip active={!regionFilter} onClick={() => { setRegionFilter(null); setPage(1); }}>All Regions</PeriodChip>
            {availableRegionCodes.map((code) => (
              <PeriodChip key={code} active={regionFilter === code} onClick={() => { setRegionFilter(code); setPage(1); }}>
                {code}
              </PeriodChip>
            ))}
          </div>
        )}

        {error && (
          <div className="mb-6 flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50 px-5 py-4 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400">
            <AlertCircle size={18} className="mt-0.5 shrink-0" />
            <span>{error}</span>
            <button type="button" onClick={() => setError("")} className="ml-auto text-xs font-bold underline">Dismiss</button>
          </div>
        )}

        {/* ── Year / month filter ── */}
        {imports.length > 0 && (
          <div className="mb-6 rounded-[28px] border border-slate-200 bg-gradient-to-r from-slate-50 via-white to-slate-50 p-5 shadow-sm shadow-slate-200/50 transition dark:border-slate-800 dark:bg-slate-950/80 dark:shadow-none">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.28em] text-slate-400 dark:text-slate-500">Filter by period</p>
                <p className="mt-2 max-w-xl text-sm leading-6 text-slate-600 dark:text-slate-400">Pick a year and month to narrow the report library. Active selections are highlighted for easy scanning.</p>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-700 dark:text-slate-300">
                <span>Showing:</span>
                <span className="rounded-full bg-slate-100 px-3 py-1 text-xs uppercase text-slate-700 dark:bg-slate-800 dark:text-slate-200">{yearFilter === "all" ? "All years" : effectiveYear}</span>
                <span className="rounded-full bg-slate-100 px-3 py-1 text-xs uppercase text-slate-700 dark:bg-slate-800 dark:text-slate-200">{monthFilter == null ? "All months" : MONTH_LABELS_SHORT[monthFilter - 1]}</span>
              </div>
            </div>
            <div className="mt-5 grid gap-4 lg:grid-cols-2">
              <div className="rounded-2xl bg-white/90 p-4 shadow-sm dark:bg-slate-950/80">
                <p className="text-xs font-black uppercase tracking-[0.28em] text-slate-400 dark:text-slate-500">Year</p>
                <div className="mt-3 flex flex-wrap gap-2">
                  <PeriodChip active={yearFilter === "all"} onClick={() => handleYearClick("all")}>All</PeriodChip>
                  {availableYears.map((year) => (
                    <PeriodChip
                      key={year}
                      active={yearFilter === year || (yearFilter == null && effectiveYear === year)}
                      onClick={() => handleYearClick(year)}
                    >
                      {year}
                    </PeriodChip>
                  ))}
                </div>
              </div>
              <div className="rounded-2xl bg-white/90 p-4 shadow-sm dark:bg-slate-950/80">
                <p className="text-xs font-black uppercase tracking-[0.28em] text-slate-400 dark:text-slate-500">Month</p>
                <div className="mt-3 flex flex-wrap gap-2">
                  <PeriodChip active={monthFilter == null} onClick={() => { setMonthFilter(null); setPage(1); }}>All</PeriodChip>
                  {availableMonths.map((month) => (
                    <PeriodChip
                      key={month}
                      active={monthFilter === month}
                      onClick={() => { setMonthFilter(month); setPage(1); }}
                    >
                      {MONTH_LABELS_SHORT[month - 1]}
                    </PeriodChip>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {loading ? (
          <div className="flex min-h-[40vh] items-center justify-center">
            <div className="flex flex-col items-center gap-3">
              <span className="material-symbols-outlined animate-spin text-4xl text-purple-600" style={{ animationDuration: "1.6s" }}>
                progress_activity
              </span>
              <p className="text-xs font-bold uppercase tracking-widest text-slate-500">Loading report library…</p>
            </div>
          </div>
        ) : availableYears.length === 0 ? (
          <div className="flex min-h-[50vh] flex-col items-center justify-center rounded-3xl border border-dashed border-slate-300 bg-white/60 p-12 text-center dark:border-slate-700 dark:bg-slate-900/40">
            <div className="mb-5 flex h-16 w-16 items-center justify-center rounded-full bg-slate-100 text-slate-400 dark:bg-slate-800">
              <Database size={28} />
            </div>
            <h2 className="text-xl font-bold text-slate-800 dark:text-slate-200">No published reports yet</h2>
            <p className="mt-2 max-w-sm text-sm leading-6 text-slate-500 dark:text-slate-400">
              Reports uploaded by your security team will appear here with risk scores, findings
              and downloadable PDFs.
            </p>
          </div>
        ) : (pageInfo?.total || 0) === 0 ? (
          <div className="flex min-h-[50vh] flex-col items-center justify-center rounded-3xl border border-dashed border-slate-300 bg-white/60 p-12 text-center dark:border-slate-700 dark:bg-slate-900/40">
            <div className="mb-5 flex h-16 w-16 items-center justify-center rounded-full bg-slate-100 text-slate-400 dark:bg-slate-800">
              <Database size={28} />
            </div>
            <h2 className="text-xl font-bold text-slate-800 dark:text-slate-200">
              No reports in {yearFilter === "all" ? "all years" : effectiveYear}
              {monthFilter != null ? ` / ${MONTH_LABELS_SHORT[monthFilter - 1]}` : ""}
              {regionFilter ? ` · ${regionFilter}` : ""}
            </h2>
            <p className="mt-2 max-w-sm text-sm leading-6 text-slate-500 dark:text-slate-400">
              Pick a different year or month above to see those reports.
            </p>
          </div>
        ) : (
          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-100 bg-slate-50/70 text-left dark:border-slate-800 dark:bg-slate-800/50">
                    {["File", "Format", "Risk", "Severity", "Findings", "Hosts", "Imported", ""].map((h) => (
                      <th key={h} className="px-6 py-3.5 text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {filteredImports.map((item) => {
                    const sev = severityMeta(item.severity);
                    const FormatIcon = FORMAT_ICON[item.file_format] || FileText;
                    return (
                      <tr
                        key={item.import_id}
                        onClick={() => navigate(`/vapt/reports/${item.import_id}`)}
                        className="group cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      >
                        <td className="px-6 py-4">
                          <div className="flex items-center gap-3">
                            <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${FORMAT_BADGE[item.file_format] || FORMAT_BADGE.xml}`}>
                              <FormatIcon size={17} />
                            </div>
                            <div className="min-w-0">
                              <p className="max-w-[280px] truncate font-bold text-slate-800 dark:text-slate-200" title={item.display_name || item.file_name}>
                                {item.display_name || item.file_name}
                              </p>
                              <p className="text-xs text-slate-500 dark:text-slate-400">
                                VAPT Cycle {item.cycle_number || 1} · {LIFECYCLE_LABEL[item.lifecycle_status] || "In progress"} ·{" "}
                                <span className="font-bold text-purple-600 dark:text-purple-400">{item.region || "—"}</span> ·{" "}
                                {formatLabel(item)}
                              </p>
                            </div>
                          </div>
                        </td>
                        <td className="px-6 py-4">
                          <span className={`rounded-md border px-2.5 py-1 text-[11px] font-bold ${FORMAT_BADGE[item.file_format] || FORMAT_BADGE.xml}`}>
                            {formatLabel(item)}
                          </span>
                        </td>
                        <td className="px-6 py-4"><RiskPill score={item.risk_score} /></td>
                        <td className="px-6 py-4">
                          <span className={`inline-flex items-center gap-1.5 text-xs font-bold ${sev.text}`}>
                            <span className={`h-1.5 w-1.5 rounded-full ${sev.dot}`} />
                            {sev.label}
                          </span>
                        </td>
                        <td className="px-6 py-4 font-semibold text-slate-700 dark:text-slate-300">
                          <span className="inline-flex items-center gap-1.5"><Layers size={13} className="text-slate-400" />{item.total_findings}</span>
                        </td>
                        <td className="px-6 py-4 text-slate-600 dark:text-slate-300">
                          <span className="inline-flex items-center gap-1.5"><Server size={13} className="text-slate-400" />{item.unique_hosts}</span>
                        </td>
                        <td className="px-6 py-4 text-xs text-slate-500 dark:text-slate-400">{fmtDate(item.created_at, "Asia/Kolkata")}</td>
                        <td className="px-6 py-4">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              title="View report"
                              onClick={(e) => {
                                e.stopPropagation();
                                navigate(`/vapt/reports/${item.import_id}`);
                              }}
                              className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 text-slate-500 transition hover:border-purple-300 hover:bg-purple-50 hover:text-purple-700 dark:border-slate-700 dark:text-slate-400 dark:hover:border-purple-700 dark:hover:bg-purple-950/30 dark:hover:text-purple-400"
                            >
                              <Eye size={15} />
                            </button>
                            <button
                              type="button"
                              title="Download PDF"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleDownload(item.import_id);
                              }}
                              className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 text-slate-500 transition hover:border-emerald-300 hover:bg-emerald-50 hover:text-emerald-700 dark:border-slate-700 dark:text-slate-400 dark:hover:border-emerald-700 dark:hover:bg-emerald-950/30 dark:hover:text-emerald-400"
                            >
                              <Download size={15} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-slate-100 px-5 py-3 text-sm dark:border-slate-800">
              <span className="text-slate-500 dark:text-slate-400">
                {pageInfo.total === 0 ? "No reports" : `Page ${page} of ${totalPages} · ${pageInfo.total} reports`}
              </span>
              <div className="flex gap-2">
                <button type="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="rounded-lg border border-slate-200 px-3 py-1.5 font-semibold disabled:opacity-40 dark:border-slate-700">Previous</button>
                <button type="button" disabled={page >= totalPages} onClick={() => setPage((value) => value + 1)} className="rounded-lg border border-slate-200 px-3 py-1.5 font-semibold disabled:opacity-40 dark:border-slate-700">Next</button>
              </div>
            </div>
          </div>
        )}
      </div>

    </div>
  );
}
