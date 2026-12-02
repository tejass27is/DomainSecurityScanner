import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Database, FileText, Globe, Layers, Download, Eye, FileUp,
  AlertCircle, Server, Activity, FileSpreadsheet, FileDigit, ShieldCheck,
  Building2,
} from "lucide-react";
import { getAllVaptImports, downloadVaptReportAdmin, getAdminVaptRescanRequests, getWebSocketUrl, approveClientNextVaptDueDate, rejectClientNextVaptDueDate } from "../services/api";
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

export default function SocAnalystVaptReports() {
  const navigate = useNavigate();
  const [currentUser] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem("user") || "null");
    } catch {
      return null;
    }
  });
  const canUpload = currentUser?.role === "soc_analyst";
  const [imports, setImports] = useState([]);
  const [pageInfo, setPageInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [rescanRequests, setRescanRequests] = useState([]);
  const [rescanTotal, setRescanTotal] = useState(0);
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  // Client first, then year (current year by default), then optional month.
  const [clientFilter, setClientFilter] = useState("");
  const [yearFilter, setYearFilter] = useState(null);
  const [monthFilter, setMonthFilter] = useState(null);
  const [page, setPage] = useState(1);
  const [dueDateApprovalLoading, setDueDateApprovalLoading] = useState({});
  const [dueDateRejectionLoading, setDueDateRejectionLoading] = useState({});
  const [dueDateRejectionDraft, setDueDateRejectionDraft] = useState({});

  const wsRef = useRef(null);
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
      const data = await getAllVaptImports(token, {
        page,
        page_size: 25,
        org_id: clientFilter || undefined,
        year: yearFilter,
        month: monthFilter,
        search,
      });
      setImports(data?.items || []);
      setPageInfo(data);
    } catch (err) {
      setError(err?.message || "Failed to load VAPT reports.");
    } finally {
      setLoading(false);
    }
  }, [navigate, page, clientFilter, yearFilter, monthFilter, search]);

  const refreshRescanRequests = useCallback(async () => {
    try {
      const token = localStorage.getItem("token");
      if (!token) return;
      const data = await getAdminVaptRescanRequests(token, { page: 1, page_size: 10 });
      setRescanRequests(data?.items || []);
      setRescanTotal(data?.total || 0);
    } catch {
      // ignore; keep current rescan state until next successful refresh
    }
  }, []);

  useEffect(() => {
    loadImportsRef.current = loadImports;
  }, [loadImports]);

  useEffect(() => {
    const timeout = setTimeout(() => {
      setSearch(searchInput);
      setPage(1);
    }, 250);
    return () => clearTimeout(timeout);
  }, [searchInput]);

  useEffect(() => {
    loadImports();
  }, [loadImports]);

  useEffect(() => {
    refreshRescanRequests();

    if (typeof window !== "undefined" && window.WebSocket) {
      const ws = new WebSocket(getWebSocketUrl("platform"));
      wsRef.current = ws;

      ws.onmessage = (event) => {
        try {
          const message = JSON.parse(event.data);
          if (["vapt_rescan_scheduled", "vapt_rescan_approved", "vapt_rescan_date_requested", "client_review_completed", "vapt_rescan_completed", "vapt_rescan_failed", "vapt_rescan_reminder"].includes(message.event)) {
            refreshRescanRequests();
          }
          if (["report_published", "client_review_completed", "vapt_due_date_proposed", "vapt_due_date_rejected", "vapt_cycle_closed"].includes(message.event)) {
            loadImportsRef.current?.();
          }
        } catch {
          // ignore invalid websocket payload
        }
      };

      ws.onclose = () => {
        wsRef.current = null;
      };
      ws.onerror = () => {
        // ignore socket errors; fallback remains API refresh
      };

      return () => {
        wsRef.current?.close();
      };
    }
  }, [refreshRescanRequests]);

  const handleDownload = useCallback(async (importId) => {
    const token = localStorage.getItem("token");
    if (!token) return;
    try {
      await downloadVaptReportAdmin(importId, token);
    } catch (err) {
      setError(err?.message || "Failed to download the report.");
    }
  }, []);

  const handleApproveDueDate = useCallback(async (importId) => {
    const token = localStorage.getItem("token");
    if (!token) return;
    setDueDateApprovalLoading((prev) => ({ ...prev, [importId]: true }));
    try {
      await approveClientNextVaptDueDate(importId, token);
      await loadImports();
    } catch (err) {
      setError(err?.message || "Failed to approve the client due date.");
    } finally {
      setDueDateApprovalLoading((prev) => ({ ...prev, [importId]: false }));
    }
  }, [loadImports]);

  const handleRejectDueDate = useCallback(async (importId) => {
    const reason = dueDateRejectionDraft[importId]?.reason?.trim();
    if (!reason) {
      setError("Enter a reason before rejecting the client's due date.");
      return;
    }
    const token = localStorage.getItem("token");
    if (!token) return;
    setDueDateRejectionLoading((prev) => ({ ...prev, [importId]: true }));
    try {
      await rejectClientNextVaptDueDate(importId, reason, token);
      setDueDateRejectionDraft((prev) => {
        const next = { ...prev };
        delete next[importId];
        return next;
      });
      await loadImports();
    } catch (err) {
      setError(err?.message || "Failed to reject the client due date.");
    } finally {
      setDueDateRejectionLoading((prev) => ({ ...prev, [importId]: false }));
    }
  }, [dueDateRejectionDraft, loadImports]);

  // Distinct clients (organizations) with report counts; newest activity tracked.
  const clientOptions = pageInfo?.clients || [];

  const nextRescan = useMemo(() => {
    if (!rescanRequests || rescanRequests.length === 0) return null;
    return rescanRequests[0];
  }, [rescanRequests]);

  // Default client = the one with the most recently uploaded report.
  const effectiveClientId = clientFilter || pageInfo?.effective_org_id || "";
  const effectiveClient = clientOptions.find((client) => client.org_id === effectiveClientId);
  const availableYears = pageInfo?.available_years || [];
  const effectiveYear = yearFilter ?? pageInfo?.effective_year ?? null;
  const availableMonths = pageInfo?.available_months || [];

  const query = search.trim().toLowerCase();
  const filteredImports = imports;

  const handleClientChange = (value) => {
    setClientFilter(value);
    setYearFilter(null);
    setMonthFilter(null);
    setPage(1);
  };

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
        <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="mb-2 flex items-center gap-2">
              <span className="material-symbols-outlined text-purple-600 dark:text-purple-400">fact_check</span>
              <span className="text-[11px] font-black uppercase tracking-[0.28em] text-purple-700 dark:text-purple-400">
                SOC Analyst
              </span>
            </div>
            <h1 className="text-3xl font-extrabold tracking-tight sm:text-4xl">VAPT Report Library</h1>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500 dark:text-slate-400">
              Upload completed assessments, publish them to client organizations, and browse every
              VAPT report on the platform.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canUpload && (
              <button
                type="button"
                onClick={() => navigate("/admin/vapt-upload")}
                className="inline-flex items-center gap-2 rounded-xl bg-purple-600 px-4 py-2.5 text-sm font-bold text-white shadow-md shadow-purple-600/20 transition hover:bg-purple-700 active:scale-95"
              >
                <FileUp size={15} /> Upload Report
              </button>
            )}
            <span className="inline-flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs font-bold text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400">
              <ShieldCheck size={15} />
              Read-only
            </span>
          </div>
        </div>

        {/* ── Compact stats + pending rescan banner ── */}
        <div className="mb-6 flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-2 rounded-xl border border-purple-200 bg-purple-50 px-3.5 py-2 text-xs font-bold text-purple-700 dark:border-purple-900 dark:bg-purple-950/30 dark:text-purple-300">
            <Database size={14} />
            {pageInfo?.total || 0} report{pageInfo?.total === 1 ? "" : "s"}
          </span>
          <span className="inline-flex items-center gap-2 rounded-xl border border-sky-200 bg-sky-50 px-3.5 py-2 text-xs font-bold text-sky-700 dark:border-sky-900 dark:bg-sky-950/30 dark:text-sky-300">
            <Layers size={14} />
            {totalFindings} findings
          </span>
          <span className="inline-flex items-center gap-2 rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2 text-xs font-bold text-amber-700 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-300">
            <Activity size={14} />
            highest risk {worstScore}/100
          </span>
          <span className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-bold text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
            <FileText size={14} />
            {rescanTotal} pending rescan{rescanTotal === 1 ? "" : "s"}
            {rescanTotal > 0 && (
              <button
                type="button"
                onClick={() => navigate('/admin/rescan-requests')}
                className="ml-1 font-extrabold text-purple-600 hover:underline dark:text-purple-400"
              >
                Open →
              </button>
            )}
          </span>
        </div>
        {nextRescan && (
          <div className="mb-6 flex flex-col gap-3 rounded-2xl border border-sky-200 bg-sky-50 px-5 py-4 dark:border-sky-900 dark:bg-sky-950/30 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <p className="text-[10px] font-black uppercase tracking-[0.22em] text-sky-700 dark:text-sky-300">Next rescan</p>
              <p className="mt-1 truncate text-sm font-bold text-slate-900 dark:text-slate-100">{nextRescan.file_name || nextRescan.import_id}</p>
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">
                Scheduled for <span className="font-semibold">{fmtDate(nextRescan.scheduled_at)}</span>
                {nextRescan.note ? <span className="text-slate-500 dark:text-slate-400"> · {nextRescan.note}</span> : null}
              </p>
            </div>
            <button onClick={() => navigate('/admin/rescan-requests')} className="inline-flex shrink-0 items-center rounded-xl border border-sky-300 bg-white px-4 py-2 text-xs font-semibold text-sky-700 transition hover:bg-sky-50 dark:border-sky-800 dark:bg-slate-900 dark:text-sky-300 dark:hover:bg-slate-800">
              View requests
            </button>
          </div>
        )}

        {/* ── Filter + search toolbar ── */}
        {imports.length > 0 && (
          <div className="mb-6 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2">
                <Building2 size={15} className="shrink-0 text-purple-600 dark:text-purple-400" />
                <label htmlFor="soc-client-filter" className="text-[11px] font-black uppercase tracking-wider text-slate-400">
                  Client
                </label>
              </div>
              <select
                id="soc-client-filter"
                value={effectiveClientId}
                onChange={(e) => handleClientChange(e.target.value)}
                className="min-w-[220px] rounded-xl border border-slate-200 bg-white px-3 py-2 text-sm font-semibold text-slate-800 shadow-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
              >
                {clientOptions.map((c) => (
                  <option key={c.org_id} value={c.org_id}>
                    {c.name} · {c.count} report{c.count === 1 ? "" : "s"}
                  </option>
                ))}
              </select>

              {effectiveClient && availableYears.length > 0 && (
                <>
                  <span className="hidden h-5 w-px bg-slate-200 dark:bg-slate-700 sm:block" />
                  <div className="flex flex-wrap items-center gap-1.5">
                    {availableYears.map((year) => (
                      <PeriodChip
                        key={year}
                        active={effectiveYear === year}
                        onClick={() => handleYearClick(year)}
                      >
                        {year}
                      </PeriodChip>
                    ))}
                  </div>
                  <span className="hidden h-5 w-px bg-slate-200 dark:bg-slate-700 sm:block" />
                  <div className="flex flex-wrap items-center gap-1.5">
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
                </>
              )}

              <div className="relative ml-auto w-full sm:w-72">
                <SearchIcon />
                <input
                  type="text"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Search file, user…"
                  className="w-full rounded-xl border border-slate-200 bg-white py-2 pl-9 pr-3 text-sm text-slate-800 shadow-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
                />
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="mb-6 flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50 px-5 py-4 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400">
            <AlertCircle size={18} className="mt-0.5 shrink-0" />
            <span>{error}</span>
            <button type="button" onClick={() => setError("")} className="ml-auto text-xs font-bold underline">Dismiss</button>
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
        ) : (pageInfo?.total || 0) === 0 ? (
          <div className="flex min-h-[50vh] flex-col items-center justify-center rounded-3xl border border-dashed border-slate-300 bg-white/60 p-12 text-center dark:border-slate-700 dark:bg-slate-900/40">
            <div className="mb-5 flex h-16 w-16 items-center justify-center rounded-full bg-slate-100 text-slate-400 dark:bg-slate-800">
              <Database size={28} />
            </div>
            <h2 className="text-xl font-bold text-slate-800 dark:text-slate-200">
              {query
                ? "No matching reports"
                : `No reports for ${effectiveClient?.name || "this client"} in ${effectiveYear}`
                }
            </h2>
            <p className="mt-2 max-w-sm text-sm leading-6 text-slate-500 dark:text-slate-400">
              {query
                ? "Try a different file or user name."
                : "Pick another year above or choose a different client to see their reports."}
            </p>
          </div>
        ) : (
          <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-100 bg-slate-50/70 text-left dark:border-slate-800 dark:bg-slate-800/50">
                    {["File", "Format", "Risk", "Severity", "Findings", "Hosts", "Uploaded By", "Organization", "Status", "Imported", ""].map((h) => (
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
                        onClick={() => navigate(`/admin/vapt-reports/${item.import_id}`)}
                        className="group cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40"
                      >
                        <td className="px-6 py-4">
                          <div className="flex items-center gap-3">
                            <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${FORMAT_BADGE[item.file_format] || FORMAT_BADGE.xml}`}>
                              <FormatIcon size={17} />
                            </div>
                            <div className="min-w-0">
                              <p className="max-w-[260px] truncate font-bold text-slate-800 dark:text-slate-200" title={item.file_name}>
                                {item.file_name}
                              </p>
                              <p className="text-xs text-slate-500 dark:text-slate-400">
                                VAPT Cycle {item.cycle_number || 1} · {LIFECYCLE_LABEL[item.lifecycle_status] || "In progress"}
                              </p>
                              {item.lifecycle_status === "closure_pending_soc_due_date" && item.next_vapt_due_at && (
                                <p className="mt-1 text-xs font-semibold text-amber-600 dark:text-amber-400">
                                  Client-proposed next VAPT: {fmtDate(item.next_vapt_due_at, "Asia/Kolkata")} IST · awaiting approval
                                </p>
                              )}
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
                        <td className="px-6 py-4">
                          {item.uploaded_by_email ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-300">
                              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-indigo-50 text-[10px] font-black text-indigo-600 uppercase dark:bg-indigo-950/40 dark:text-indigo-400">
                                {item.uploaded_by_email.slice(0, 2)}
                              </span>
                              {item.uploaded_by_email}
                            </span>
                          ) : (
                            <span className="text-xs text-slate-400">—</span>
                          )}
                        </td>
                        <td className="px-6 py-4">
                          <span className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
                            <Globe size={13} className="text-slate-400" />
                            {item.org_domain || "—"}
                          </span>
                        </td>
                        <td className="px-6 py-4">
                          <span className={`inline-flex items-center rounded-full px-3 py-1 text-[11px] font-semibold ${
                            item.status === "client_completed"
                              ? "bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300"
                              : "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                          }`}>
                            {item.status ? item.status.replace("_", " ") : "published"}
                          </span>
                        </td>
                        <td className="px-6 py-4 text-xs text-slate-500 dark:text-slate-400">{fmtDate(item.created_at, "Asia/Kolkata")}</td>
                        <td className="px-6 py-4">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              title="View report"
                              onClick={(e) => {
                                e.stopPropagation();
                                navigate(`/admin/vapt-reports/${item.import_id}`);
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
                            {item.lifecycle_status === "closure_pending_soc_due_date" && (
                              <div className="flex flex-col items-end gap-2">
                                <button
                                  type="button"
                                  onClick={(event) => {
                                    event.stopPropagation();
                                    handleApproveDueDate(item.import_id);
                                  }}
                                  disabled={dueDateApprovalLoading[item.import_id] || dueDateRejectionLoading[item.import_id]}
                                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-bold text-white shadow-sm transition hover:-translate-y-0.5 hover:bg-emerald-700 hover:shadow-md active:translate-y-0 active:scale-[0.97] disabled:cursor-wait disabled:opacity-60"
                                >
                                  {dueDateApprovalLoading[item.import_id] ? "Approving…" : "Approve due date"}
                                </button>
                                {!dueDateRejectionDraft[item.import_id]?.open ? (
                                  <button
                                    type="button"
                                    onClick={(event) => {
                                      event.stopPropagation();
                                      setDueDateRejectionDraft((prev) => ({
                                        ...prev,
                                        [item.import_id]: { ...prev[item.import_id], open: true },
                                      }));
                                    }}
                                    className="text-xs font-semibold text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                                    disabled={dueDateApprovalLoading[item.import_id] || dueDateRejectionLoading[item.import_id]}
                                  >
                                    Reject with reason
                                  </button>
                                ) : (
                                  <div className="w-64 space-y-2" onClick={(event) => event.stopPropagation()}>
                                    <textarea
                                      value={dueDateRejectionDraft[item.import_id]?.reason || ""}
                                      onChange={(event) => setDueDateRejectionDraft((prev) => ({
                                        ...prev,
                                        [item.import_id]: { ...prev[item.import_id], reason: event.target.value },
                                      }))}
                                      placeholder="Explain why a different date is needed"
                                      rows={2}
                                      className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-800 outline-none focus:border-red-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                                    />
                                    <div className="flex justify-end gap-2">
                                      <button
                                        type="button"
                                        onClick={() => setDueDateRejectionDraft((prev) => {
                                          const next = { ...prev };
                                          delete next[item.import_id];
                                          return next;
                                        })}
                                        className="rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-semibold text-slate-600 dark:border-slate-700 dark:text-slate-300"
                                      >
                                        Cancel
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => handleRejectDueDate(item.import_id)}
                                        disabled={dueDateRejectionLoading[item.import_id] || !dueDateRejectionDraft[item.import_id]?.reason?.trim()}
                                        className="rounded-lg bg-red-600 px-2.5 py-1.5 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
                                      >
                                        {dueDateRejectionLoading[item.import_id] ? "Rejecting…" : "Reject date"}
                                      </button>
                                    </div>
                                  </div>
                                )}
                              </div>
                            )}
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
                Page {page} of {totalPages} · {pageInfo.total} reports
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

function SearchIcon() {
  return (
    <svg
      className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
      fill="none"
      viewBox="0 0 24 24"
      stroke="currentColor"
      strokeWidth={2}
    >
      <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M17 10.5a6.5 6.5 0 11-13 0 6.5 6.5 0 0113 0z" />
    </svg>
  );
}
