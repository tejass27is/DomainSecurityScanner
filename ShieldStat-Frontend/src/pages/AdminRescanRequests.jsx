import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Clock, FileText, Globe, User, Loader2 } from "lucide-react";
import { getAdminVaptRescanRequests, postAdminApproveReschedule, postAdminRequestNewDate, postAdminVerificationDecision } from "../services/api";
import ConfirmModal from "../components/ConfirmModal";
import { minimumDateTimeLocal, SOC_TIMEZONE, wallClockInstant } from "../utils/timezone";

export default function AdminRescanRequests() {
  const [rows, setRows] = useState([]);
  const [pageInfo, setPageInfo] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [proposedMap, setProposedMap] = useState({});
  const [datePickerOpen, setDatePickerOpen] = useState({});
  const [actionLoading, setActionLoading] = useState({});
  const [toast, setToast] = useState(null);
  const [confirmModal, setConfirmModal] = useState({ open: false, scheduleId: null, action: null });

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const token = localStorage.getItem("token");
      const data = await getAdminVaptRescanRequests(token, { page, page_size: 25 });
      setRows(data?.items || []);
      setPageInfo(data);
    } catch (err) {
      setError(err?.message || "Failed to load requests");
    } finally {
      setLoading(false);
    }
  }, [page]);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    if (!toast?.text) return;
    const id = setTimeout(() => setToast(null), 4500);
    return () => clearTimeout(id);
  }, [toast]);

  const handleApprove = (id) => {
    setConfirmModal({ open: true, scheduleId: id, action: "approve" });
  };

  const confirmAction = async () => {
    const { scheduleId, action } = confirmModal;
    setActionLoading((p) => ({ ...p, [scheduleId]: true }));
    try {
      const token = localStorage.getItem("token");
      if (action === "approve") {
        await postAdminApproveReschedule(scheduleId, token);
        setToast({ text: "Rescan approved; SOC can upload the manual verification result", type: "success" });
      } else if (action === "request-date") {
        const proposed = proposedMap[scheduleId];
        if (!proposed) {
          setToast({ text: "Select a proposed date/time first", type: "error" });
          setConfirmModal({ open: false, scheduleId: null, action: null });
          return;
        }
        const proposedInstant = wallClockInstant(proposed, SOC_TIMEZONE);
        if (!proposedInstant || proposedInstant.getTime() <= Date.now()) {
          setToast({ text: "Choose a future date and time first", type: "error" });
          setConfirmModal({ open: false, scheduleId: null, action: null });
          return;
        }
        await postAdminRequestNewDate(scheduleId, { proposed_at: proposed, proposed_timezone: "Asia/Kolkata" }, token);
        setToast({ text: "New date proposed to the user", type: "success" });
      }
      await load();
    } catch (err) {
      setToast({ text: err?.message || "Action failed", type: "error" });
    } finally {
      setActionLoading((p) => ({ ...p, [scheduleId]: false }));
      setConfirmModal({ open: false, scheduleId: null, action: null });
    }
  };

  const handleRequestDate = (id) => {
    const proposed = proposedMap[id];
    if (!proposed) {
      setToast({ text: "Select a proposed date/time first", type: "error" });
      return;
    }
    const proposedInstant = wallClockInstant(proposed, SOC_TIMEZONE);
    if (!proposedInstant || proposedInstant.getTime() <= Date.now()) {
      setToast({ text: "Choose a future date and time first", type: "error" });
      return;
    }
    setConfirmModal({ open: true, scheduleId: id, action: "request-date" });
  };

  const handleDecision = async (id, outcome) => {
    setActionLoading((p) => ({ ...p, [id]: true }));
    try {
      const token = localStorage.getItem("token");
      // The client chooses the next VAPT due date after SOC approves closure —
      // the backend transitions to closure_pending_client_due_date and ignores
      // any due date passed from the SOC side.
      await postAdminVerificationDecision(id, outcome, "", token);
      setToast({ text: outcome === "closed" ? "Closure approved — the client will choose the next VAPT due date" : "VAPT reopened for remediation", type: "success" });
      await load();
    } catch (err) {
      setToast({ text: err?.message || "Decision could not be saved", type: "error" });
    } finally {
      setActionLoading((p) => ({ ...p, [id]: false }));
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-10">
        <ConfirmModal
          open={confirmModal.open}
          onClose={() => setConfirmModal({ open: false, scheduleId: null, action: null })}
          onConfirm={confirmAction}
          title={confirmModal.action === "approve" ? "Approve Rescan" : "Propose New Date"}
          message={
            confirmModal.action === "approve"
              ? "Approve this rescan request? The SOC team will perform the retest manually and upload the verification result."
              : `Propose ${proposedMap[confirmModal.scheduleId] ? new Date(proposedMap[confirmModal.scheduleId]).toLocaleString("en-GB", { timeZone: "Asia/Kolkata", hour12: true }) : "this date"} to the user? They can accept, reject, or counter-propose.`
          }
          confirmLabel={confirmModal.action === "approve" ? "Approve" : "Propose Date"}
          variant={confirmModal.action === "approve" ? "primary" : "primary"}
          loading={actionLoading[confirmModal.scheduleId]}
        />

        {toast?.text && (
          <div
            role="status"
            className={`fixed right-4 top-4 z-[100] max-w-sm rounded-xl border px-4 py-3 text-sm font-medium shadow-lg ${
              toast.type === "error"
                ? "border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400"
                : "border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400"
            }`}
          >
            {toast.text}
          </div>
        )}

        {/* Header */}
        <div className="mb-8">
          <div className="mb-2 flex items-center gap-2">
            <span className="material-symbols-outlined text-purple-600 dark:text-purple-400">schedule</span>
            <span className="text-xs font-black uppercase tracking-[0.28em] text-purple-700 dark:text-purple-400">
              Rescan Management
            </span>
          </div>
          <h1 className="text-4xl font-extrabold tracking-tight">VAPT Rescan Requests</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-600 dark:text-slate-400">
            Review and approve or reschedule verification scan requests from client organizations.
          </p>
        </div>

        {error && (
          <div className="mb-6 flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50 px-5 py-4 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400">
            <span className="material-symbols-outlined mt-0.5 shrink-0">error</span>
            <span>{error}</span>
          </div>
        )}

        {loading ? (
          <div className="flex min-h-[40vh] items-center justify-center">
            <div className="flex flex-col items-center gap-3">
              <Loader2 size={32} className="animate-spin text-purple-600" />
              <p className="text-xs font-bold uppercase tracking-widest text-slate-500">Loading requests…</p>
            </div>
          </div>
        ) : (pageInfo?.total || 0) === 0 ? (
          <div className="rounded-2xl border border-slate-200 bg-white p-12 text-center shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <span className="material-symbols-outlined mb-4 text-4xl text-slate-400">inbox</span>
            <p className="text-base font-semibold text-slate-900 dark:text-slate-100">No pending rescan requests</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">All verification scan requests have been reviewed.</p>
          </div>
        ) : (
          <div className="grid gap-4">
            {rows.map((r) => (
              <div key={r.id} className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
                <div className="flex flex-col gap-4 p-6 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex-1">
                    <div className="flex flex-wrap items-center gap-2 mb-2">
                      <h3 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                        {r.file_name || r.import_id}
                      </h3>
                      <span className={`rounded-full border px-2.5 py-1 text-xs font-bold ${
                        r.status === "failed"
                          ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400"
                          : r.status === "expired"
                          ? "border-slate-200 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400"
                          : ["completed", "completed_with_errors", "failed"].includes(r.status)
                          ? "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400"
                          : r.status === "scheduled" || r.status === "approval_pending"
                          ? "border-sky-200 bg-sky-50 text-sky-700 dark:border-sky-900 dark:bg-sky-950/40 dark:text-sky-400"
                          : r.status === "rejected"
                          ? "border-red-200 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400"
                          : "border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-400"
                      }`}>
                        {r.status === "expired" ? "Expired — choose a new date" : r.status === "failed" ? "Failed" : r.status === "completed_with_errors" ? "Completed with errors" : r.status === "completed" ? "Completed" : r.status === "approved" ? "Approved — verification ready" : r.status === "scheduled" || r.status === "approval_pending" ? "Awaiting SOC approval" : r.date_proposal_status === "rejected" ? "Client rejected — SOC action needed" : r.date_proposed_by === "client" ? "Client counter-proposed — SOC review" : "Awaiting client decision"}
                      </span>
                      {r.error_message && (
                        <span className="text-xs text-red-600 dark:text-red-400">{r.error_message}</span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-4 text-sm text-slate-600 dark:text-slate-400">
                      <span className="inline-flex items-center gap-1.5"><Globe size={14} />{r.org_domain || r.org_id}</span>
                      <span className="inline-flex items-center gap-1.5"><User size={14} />{r.requested_by || "—"}</span>
                      <span className="inline-flex items-center gap-1.5"><Clock size={14} />{r.scheduled_at ? new Date(r.scheduled_at).toLocaleString("en-GB", { timeZone: "Asia/Kolkata" }) : "—"}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-3">
                    <div className="flex flex-wrap gap-2">
                      {["completed", "completed_with_errors", "failed"].includes(r.status) && r.verification_outcome === "pending" ? (
                        <>
                          <button
                            onClick={() => handleDecision(r.id, "closed")}
                            disabled={actionLoading[r.id]}
                            className="inline-flex items-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm font-semibold text-emerald-700 transition hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400"
                          >
                            <CheckCircle2 size={14} /> Close VAPT
                          </button>
                          <button
                            onClick={() => handleDecision(r.id, "reopened")}
                            disabled={actionLoading[r.id]}
                            className="inline-flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm font-semibold text-amber-700 transition hover:bg-amber-100 disabled:opacity-50 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-400"
                          >
                            <Clock size={14} /> Reopen remediation
                          </button>
                        </>
                      ) : r.status === "approved" ? (
                        <a
                          href={`/admin/vapt-upload?verification_schedule=${encodeURIComponent(r.id)}`}
                          className="inline-flex items-center gap-2 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm font-semibold text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400"
                        >
                          <CheckCircle2 size={14} /> Upload manual verification
                        </a>
                      ) : (r.status === "scheduled" || r.status === "requested" || r.status === "approval_pending" || r.status === "rejected") ? (
                        <>
                          {(r.status === "scheduled" || (r.status === "requested" && r.date_proposed_by === "client" && r.date_proposal_status === "pending")) && (
                            <button
                              onClick={() => handleApprove(r.id)}
                              disabled={actionLoading[r.id]}
                              className="inline-flex items-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm font-semibold text-emerald-700 transition hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400 dark:hover:bg-emerald-950/60"
                            >
                              {actionLoading[r.id] ? <Loader2 size={14} className="animate-spin" /> : <CheckCircle2 size={14} />}
                              Approve
                            </button>
                          )}
                          {r.date_proposal_status === "rejected" && (
                            <p className="text-xs font-semibold text-red-600 dark:text-red-400">Client rejected this date — propose another date below.</p>
                          )}
                          {r.status === "requested" && r.date_proposed_by === "soc" && r.date_proposal_status === "pending" && (
                            <p className="text-xs font-semibold text-amber-600 dark:text-amber-400">Waiting for the client to accept or counter-propose.</p>
                          )}
                          {(r.status === "scheduled" || r.status === "rejected" || (r.status === "requested" && (r.date_proposed_by === "client" || r.date_proposal_status === "rejected"))) && (
                            <>
                              <button
                                type="button"
                                onClick={() => setDatePickerOpen((prev) => ({ ...prev, [r.id]: !prev[r.id] }))}
                                className="inline-flex items-center gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm font-semibold text-amber-700 transition hover:bg-amber-100 disabled:opacity-50 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-400 dark:hover:bg-amber-950/60"
                              >
                                <Clock size={14} />
                                {datePickerOpen[r.id] ? "Cancel" : "Propose new date"}
                              </button>
                              {datePickerOpen[r.id] && (
                            <div className="mt-3 flex w-full flex-col gap-2 rounded-xl border border-amber-200 bg-amber-50 p-3 dark:border-amber-900 dark:bg-amber-950/30">
                              <input
                                type="datetime-local"
                                min={minimumDateTimeLocal(SOC_TIMEZONE)}
                                onFocus={(e) => { e.currentTarget.min = minimumDateTimeLocal(SOC_TIMEZONE); }}
                                value={proposedMap[r.id] || ""}
                                onChange={(e) => setProposedMap((m) => ({ ...m, [r.id]: e.target.value }))}
                                className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
                              />
                              <button
                                type="button"
                                onClick={() => handleRequestDate(r.id)}
                                disabled={actionLoading[r.id] || !proposedMap[r.id]}
                                className="inline-flex items-center justify-center gap-2 rounded-lg bg-amber-600 px-3 py-2 text-sm font-semibold text-white transition hover:bg-amber-700 disabled:opacity-50"
                              >
                                Send new date
                              </button>
                            </div>
                              )}
                            </>
                          )}
                        </>
                      ) : null}
                    </div>
                  </div>
                </div>
              </div>
            ))}
            <div className="flex items-center justify-between border-t border-slate-200 px-5 py-3 text-sm dark:border-slate-800">
              <span className="text-slate-500 dark:text-slate-400">
                Page {page} of {Math.max(1, Math.ceil((pageInfo?.total || 0) / (pageInfo?.page_size || 25)))} · {pageInfo?.total || 0} requests
              </span>
              <div className="flex gap-2">
                <button type="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="rounded-lg border border-slate-200 px-3 py-1.5 font-semibold disabled:opacity-40 dark:border-slate-700">Previous</button>
                <button type="button" disabled={page >= Math.ceil((pageInfo?.total || 0) / (pageInfo?.page_size || 25))} onClick={() => setPage((value) => value + 1)} className="rounded-lg border border-slate-200 px-3 py-1.5 font-semibold disabled:opacity-40 dark:border-slate-700">Next</button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
