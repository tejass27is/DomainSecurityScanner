import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft, Download, Search, AlertCircle, Loader2,
  Globe, Layers, Info, FileText, Lock, Activity,
  ShieldAlert, FilterX, Database, Clock, CheckCircle2,
} from "lucide-react";
import { getVaptImport, getVaptImportAdmin, updateVaptFindingStatus, submitVaptImport, deleteVaptImport, deleteVaptImportAdmin, getVaptAccessStatus, getWebSocketUrl, postAdminRemediationReview, requestRescanDateChange, updateVerificationFindingStatus, submitVerificationReview } from "../services/api";
import { downloadVaptClosureBundle, downloadVaptReportExcel, downloadVaptReportAdminExcel, postAdminCloseWithoutVerification, postClientNextVaptDueDate, approveClientNextVaptDueDate, rejectClientNextVaptDueDate } from "../services/api";
import { getVaptRescanSchedules, postAdminApproveReschedule, postAdminRequestNewDate, postAdminVerificationDecision, acceptRescanDate, rejectRescanDate } from "../services/api";
import RescanModal from "../components/RescanModal";
import { browserTimezone, minimumDateTimeLocal, wallClockInstant } from "../utils/timezone";
import {
  SEVERITY_META,
  SEVERITY_ORDER,
  severityMeta,
  riskTone,
  fmtDate,
  fmtCvss,
  formatLabel,
} from "../utils/vaptReport";
import {
  getEffectiveFindingStatus,
  getVaptFindingStatusCounts,
} from "../utils/vaptFindingStatus";

// ─── Finding workflow status labels/badges (read-only mode) ──────────────────

const STATUS_LABEL = {
  pending: "Pending",
  scheduled: "Scheduled",
  requested: "Proposed by SOC",
  solved: "Solved",
  ignore: "Ignored",
  false_positive: "False positive",
  submitted: "Submitted",
  client_completed: "Client Completed",
  failed: "Failed",
  expired: "Expired — choose a new date",
  completed_with_errors: "Completed with errors",
  approved: "Approved",
  rescheduled: "New date requested",
};

const STATUS_BADGE = {
  pending: "bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/40 dark:text-amber-400 dark:border-amber-900",
  scheduled: "bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700",
  requested: "bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-950/40 dark:text-sky-400 dark:border-sky-900",
  solved: "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-400 dark:border-emerald-900",
  ignore: "bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700",
  false_positive: "bg-purple-50 text-purple-700 border-purple-200 dark:bg-purple-950/40 dark:text-purple-400 dark:border-purple-900",
  client_completed: "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-400 dark:border-emerald-900",
  failed: "bg-red-50 text-red-700 border-red-200 dark:bg-red-950/40 dark:text-red-400 dark:border-red-900",
  expired: "bg-slate-100 text-slate-600 border-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:border-slate-700",
  completed_with_errors: "bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/40 dark:text-amber-400 dark:border-amber-900",
  approved: "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-400 dark:border-emerald-900",
  rescheduled: "bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-950/40 dark:text-sky-400 dark:border-sky-900",
};

function formatFindingDecision(status) {
  const normalized = String(status || "").trim().toLowerCase();
  return STATUS_LABEL[normalized] || normalized.replaceAll("_", " ") || "—";
}

function requiresFindingTriage(finding) {
  const severity = String(finding.severity_label || finding.severity || "").trim().toLowerCase();
  return ["critical", "high", "medium"].includes(severity);
}

function isLowOrInformationalFinding(finding) {
  if (!finding) return false;
  const severity = String(finding.severity_label || finding.severity || "").trim().toLowerCase();
  return ["low", "info", "informational"].includes(severity);
}

function hasOpenSocReviewFlag(finding) {
  return Array.isArray(finding.soc_review_flags)
    && finding.soc_review_flags.some((flag) => !flag.responded_at);
}

function verificationFindingDraftKey(finding) {
  return `${finding._reviewCollection}:${finding._reviewIndex}:${finding.id}`;
}

const LIFECYCLE_LABEL = {
  report_published: "Initial report published",
  awaiting_soc_remediation_acceptance: "Remediation review in progress",
  revalidation_required: "Client remediation complete — re-validation required",
  revalidation_scheduled: "Re-validation scheduled",
  revalidation_verification_pending: "Verification complete — SOC decision required",
  closure_pending_client_due_date: "SOC approved closure — due date required",
  closure_pending_soc_due_date: "Client due date pending SOC approval",
  closed: "VAPT cycle closed",
  remediation_required: "Remediation required",
};

function getClosureBlockReason(record, schedule) {
  if (!record) return "";
  const blocking = new Set(["critical", "high", "medium"]);
  if (schedule?.result_data) {
    const result = schedule.result_data;
    const reviewFindings = [
      ...(result.remaining_findings || []),
      ...(result.new_findings || []),
    ];
    const actionableFindings = reviewFindings.filter((finding) =>
      blocking.has(String(finding.severity_label || finding.severity || "").toLowerCase()),
    );
    if (actionableFindings.length && result.client_review_status !== "client_completed") {
      return "The client must submit decisions for all actionable verification findings before closure.";
    }
    const pending = actionableFindings.filter((finding) => (finding.status || "pending") === "pending");
    if (pending.length) {
      const examples = pending.slice(0, 3).map((finding) =>
        finding.title || finding.plugin_id || finding.id || "Untitled finding",
      );
      const more = pending.length > examples.length ? `, and ${pending.length - examples.length} more` : "";
      return `Cannot close — ${pending.length} actionable verification finding(s) are still pending: ${examples.join("; ")}${more}.`;
    }
    if (
      result.soc_followup_pending
      || reviewFindings.some(hasOpenSocReviewFlag)
    ) {
      return "The client must respond to every SOC follow-up flag before closure.";
    }
    const unverifiedHostCount = (result.unverified_findings || []).reduce(
      (total, finding) => total + (finding.affected_hosts || []).length,
      0,
    ) + (result.remaining_findings || []).reduce(
      (total, finding) => total + (finding.unverified_hosts || []).length,
      0,
    );
    if (unverifiedHostCount) {
      return `Cannot close — verification did not cover ${unverifiedHostCount} affected asset(s). Scan those assets first.`;
    }
    return "";
  }
  const blockers = (record.findings || []).filter((finding) => {
    const severity = String(finding.severity_label || finding.severity || "").toLowerCase();
    const status = String(finding.status || "pending").toLowerCase();
    const unresolved = !["solved", "ignore", "false_positive"].includes(status);
    return unresolved && blocking.has(severity);
  });
  if (!blockers.length) return "";
  const severities = [...new Set(blockers.map((finding) => String(finding.severity_label || finding.severity).toLowerCase()))];
  const examples = blockers.slice(0, 3).map((finding) => {
    const title = finding.title || finding.plugin_id || finding.id || "Untitled finding";
    const status = String(finding.status || "pending").replaceAll("_", " ");
    return `${title} (${status})`;
  });
  const more = blockers.length > examples.length ? `, and ${blockers.length - examples.length} more` : "";
  return `Cannot close — unresolved ${severities.join(", ")} findings remain: ${examples.join("; ")}${more}.`;
}

// ─── Animated risk gauge ──────────────────────────────────────────────────────

function RiskGauge({ score }) {
  const [progress, setProgress] = useState(0);
  const meta = riskTone(score);
  const radius = 62;
  const circumference = 2 * Math.PI * radius;

  useEffect(() => {
    const t = setTimeout(() => setProgress(score), 150);
    return () => clearTimeout(t);
  }, [score]);

  const offset = circumference * (1 - progress / 100);

  return (
    <div className="relative flex h-44 w-44 items-center justify-center">
      <svg viewBox="0 0 160 160" className="h-44 w-44 -rotate-90">
        <circle cx="80" cy="80" r={radius} fill="none" strokeWidth="12" className="stroke-slate-100 dark:stroke-slate-800" />
        <circle
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          strokeWidth="12"
          strokeLinecap="round"
          stroke={meta.gauge}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 1.1s cubic-bezier(0.22, 1, 0.36, 1)" }}
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="text-4xl font-extrabold tracking-tight text-slate-900 dark:text-slate-100">
          {progress}
        </span>
        <span className="text-[10px] font-bold uppercase tracking-widest text-slate-400">Risk index</span>

      </div>
    </div>
  );
}

// ─── Small components ────────────────────────────────────────────────────────

function SeverityBadge({ severity }) {
  const meta = severityMeta(severity);
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold ${meta.badge}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
      {meta.label}
    </span>
  );
}

function CategoryChip({ category, active, onClick }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded-full border px-3 py-1.5 text-xs font-semibold transition active:scale-95 ${
        active
          ? "border-purple-600 bg-purple-600 text-white shadow-sm"
          : "border-slate-200 bg-white text-slate-600 hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-purple-700 dark:hover:text-purple-400"
      }`}
    >
      {category}
    </button>
  );
}

function ExpandableText({ text = "", maxLength = 160 }) {
  const [expanded, setExpanded] = useState(false);
  const trimmed = (text || "").trim();
  if (!trimmed) {
    return <span className="text-slate-400">—</span>;
  }

  const shouldTruncate = trimmed.length > maxLength;
  const displayText = !shouldTruncate || expanded
    ? trimmed
    : `${trimmed.slice(0, maxLength).trimEnd()}…`;

  return (
    <div className="space-y-2">
      <p className="whitespace-pre-wrap break-words text-[12px] text-slate-600 dark:text-slate-300">{displayText}</p>
      {shouldTruncate && (
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="text-[11px] font-semibold text-purple-600 underline-offset-2 transition hover:text-purple-700 dark:text-purple-300 dark:hover:text-purple-200"
        >
          {expanded ? "Show less" : "Read more"}
        </button>
      )}
    </div>
  );
}

function FindingTableRow({
  finding,
  draft,
  onDraftChange,
  readOnly = false,
  allowSocFlag = false,
  socReviewFlagDraft,
  onSocReviewFlagDraftChange,
}) {
  const [status, setStatus] = useState(draft?.status ?? finding.status ?? "pending");
  const [comment, setComment] = useState(draft?.comment ?? finding.comment ?? "");
  const requiresTriage = requiresFindingTriage(finding);
  const socReviewFlags = Array.isArray(finding.soc_review_flags) ? finding.soc_review_flags : [];
  const cves = (finding.cves || []).filter(Boolean);
  const references = (finding.references || []).filter((r) =>
    r.startsWith("http://") || r.startsWith("https://"),
  );
  const hosts = (finding.affected_hosts || []).filter(Boolean);
  const assets = finding.affected_assets?.length
    ? finding.affected_assets
    : hosts.map((host) => ({
        host,
        mac_address: finding.mac_address || "",
        hostname: finding.hostname || "",
        operating_system: finding.operating_system || finding.os || "",
      }));
  const protocols = finding.protocols?.length ? finding.protocols : [finding.protocol].filter(Boolean);
  const ports = finding.ports?.length ? finding.ports : [finding.port].filter((port) => port != null);
  const evidence = (finding.evidence || "").trim();
  const assetNames = [...new Map(
    (assets || []).map((asset) => {
      const label = asset.host || asset.hostname || "Unknown asset";
      return [String(label).trim() || "Unknown asset", label];
    })
  ).values()];

  useEffect(() => {
    if (readOnly) return;
    onDraftChange?.(finding.id, {
      status,
      comment,
      originalStatus: finding.status || "pending",
      originalComment: finding.comment || "",
    });
  }, [finding.id, finding.status, finding.comment, onDraftChange, status, comment, readOnly]);

  return (
    <tr className="border-t border-slate-200 align-top text-sm text-slate-700 dark:border-slate-800 dark:text-slate-300">
      <td className="sticky left-0 z-10 min-w-[220px] bg-white px-3 py-3 dark:bg-slate-900">
        <div className="font-semibold text-slate-900 dark:text-slate-100">{finding.title || "Untitled finding"}</div>
        <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{finding.category || "Application"}</div>
      </td>
      <td className="min-w-[140px] px-3 py-3">
        <div className="flex flex-wrap gap-1.5">
          {cves.length > 0 ? cves.map((cve) => (
            <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer noopener" className="rounded-md border border-purple-200 bg-purple-50 px-2 py-1 font-mono text-[11px] font-semibold text-purple-700 dark:border-purple-900 dark:bg-purple-950/40 dark:text-purple-400">
              {cve}
            </a>
          )) : <span className="text-slate-400">—</span>}
        </div>
      </td>
      <td className="min-w-[110px] px-3 py-3">
        <div className="font-mono text-[12px]">{finding.cvss_score != null ? fmtCvss(finding.cvss_score) : "—"}</div>
      </td>
      <td className="min-w-[120px] px-3 py-3">
        <SeverityBadge severity={finding.severity_label} />
      </td>
      <td className="min-w-[300px] px-3 py-3 align-top">
        <div className="space-y-3">
          {readOnly ? (
            <div className="space-y-2">
              <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold ${STATUS_BADGE[status] || STATUS_BADGE.pending}`}>
                <span className={`h-1.5 w-1.5 rounded-full ${status === "solved" ? "bg-emerald-500" : status === "ignore" || status === "false_positive" ? "bg-purple-500" : "bg-amber-500"}`} />
                {!requiresTriage && status === "pending"
                  ? "No action taken (optional)"
                  : !requiresTriage && status === "solved"
                    ? "Client-reported solved"
                    : STATUS_LABEL[status] || status}
              </span>
              <p className="whitespace-pre-wrap text-[12px] text-slate-600 dark:text-slate-300">{comment || "—"}</p>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-col gap-2">
                <select
                  value={status}
                  onChange={(e) => setStatus(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
                >
                  <option value="pending">{requiresTriage ? "Pending" : "No action (optional)"}</option>
                  <option value="solved">Solved</option>
                  <option value="ignore">Ignore</option>
                  <option value="false_positive">False positive</option>
                </select>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  {status === "ignore" || status === "false_positive"
                    ? "A comment is required when ignoring or marking a finding false positive."
                    : "Add a note for this finding if you want; it is optional."}
                </p>
              </div>
              <div className="space-y-2">
                <textarea
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  rows={3}
                  placeholder={status === "ignore" || status === "false_positive"
                    ? "Comment required"
                    : "Add a note about this finding (optional)"}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
                />
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  {status === "ignore" || status === "false_positive"
                    ? "A comment is required for Ignore or False positive."
                    : "A remark is optional unless you choose Ignore or False positive."}
                </p>
              </div>
            </div>
          )}
          {socReviewFlags.map((flag, index) => (
            <div
              key={`${flag.flagged_at || "soc-flag"}-${index}`}
              className="rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-[11px] dark:border-amber-900 dark:bg-amber-950/30"
            >
              <p className="font-bold text-amber-800 dark:text-amber-200">
                {flag.responded_at ? "SOC follow-up (answered)" : "SOC requests follow-up"}
              </p>
              <p className="mt-1 whitespace-pre-wrap text-amber-800 dark:text-amber-200">{flag.note}</p>
              {flag.client_status_at_flag && (
                <p className="mt-1 text-slate-600 dark:text-slate-300">
                  Original client decision: {formatFindingDecision(flag.client_status_at_flag)}
                  {flag.client_comment_at_flag ? ` — ${flag.client_comment_at_flag}` : ""}
                </p>
              )}
              {flag.responded_at && (
                <p className="mt-1 whitespace-pre-wrap text-slate-600 dark:text-slate-300">
                  Client response: {formatFindingDecision(flag.response_status)}
                  {flag.response_comment ? ` — ${flag.response_comment}` : ""}
                </p>
              )}
            </div>
          ))}
          {allowSocFlag && ["ignore", "false_positive"].includes(status) && (
            <div className="space-y-2 rounded-lg border border-amber-200 bg-amber-50/70 p-3 dark:border-amber-900 dark:bg-amber-950/20">
              <label className="flex items-center gap-2 text-xs font-semibold text-amber-900 dark:text-amber-200">
                <input
                  type="checkbox"
                  checked={Boolean(socReviewFlagDraft?.enabled)}
                  onChange={(event) => onSocReviewFlagDraftChange?.(finding.id, {
                    enabled: event.target.checked,
                    note: socReviewFlagDraft?.note || "",
                  })}
                />
                Flag this decision for client follow-up
              </label>
              {socReviewFlagDraft?.enabled && (
                <textarea
                  value={socReviewFlagDraft.note || ""}
                  onChange={(event) => onSocReviewFlagDraftChange?.(finding.id, {
                    enabled: true,
                    note: event.target.value,
                  })}
                  rows={2}
                  maxLength={2000}
                  placeholder="Explain what the client should clarify or change (required)"
                  className="w-full rounded-lg border border-amber-300 bg-white px-2.5 py-2 text-xs text-slate-900 outline-none focus:border-amber-500 focus:ring-2 focus:ring-amber-200 dark:border-amber-800 dark:bg-slate-950 dark:text-slate-100"
                />
              )}
            </div>
          )}
        </div>
      </td>
      <td className="min-w-[180px] px-3 py-3">
        <div className="space-y-1 text-[12px]">
          <div className="font-semibold">
            {finding.host_count || assets.length || hosts.length || (finding.host ? 1 : 0)} affected asset(s)
          </div>
          {assetNames.map((assetName, index) => (
            <div key={`${assetName}-${index}`}>
              {assetName}
            </div>
          ))}
          {!assetNames.length && <div>{finding.host || "—"}</div>}
        </div>
      </td>
      <td className="min-w-[120px] px-3 py-3 text-[12px]">{assets.flatMap((asset) => String(asset.mac_address || "").split(",")).map((mac) => mac.trim()).filter(Boolean).filter((mac, index, all) => all.findIndex((value) => value.toLowerCase() === mac.toLowerCase()) === index).join(", ") || finding.mac_address || "—"}</td>
      <td className="min-w-[140px] px-3 py-3 text-[12px]">{assets.map((asset) => asset.hostname).filter(Boolean).filter((name, index, all) => all.indexOf(name) === index).join(", ") || finding.hostname || finding.host || "—"}</td>
      <td className="min-w-[160px] px-3 py-3 text-[12px]">{assets.map((asset) => asset.operating_system).filter(Boolean).filter((os, index, all) => all.indexOf(os) === index).join(", ") || finding.operating_system || finding.os || "—"}</td>
      <td className="min-w-[90px] px-3 py-3 text-[12px]">{protocols.join(", ") || "—"}</td>
      <td className="min-w-[80px] px-3 py-3 text-[12px]">{ports.join(", ") || "—"}</td>
      <td className="min-w-[240px] px-3 py-3">
        <ExpandableText text={finding.description || finding.synopsis || "No description available."} maxLength={140} />
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={finding.synopsis || ""} maxLength={120} />
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={finding.description || ""} maxLength={120} />
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={finding.solution || ""} maxLength={120} />
      </td>
      <td className="min-w-[180px] px-3 py-3">
        <div className="space-y-1">
          {references.length > 0 ? references.map((r) => (
            <a key={r} href={r} target="_blank" rel="noreferrer noopener" className="block break-all text-[11px] text-purple-600 underline-offset-2 hover:underline dark:text-purple-400">{r}</a>
          )) : <span className="text-[12px] text-slate-400">—</span>}
        </div>
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={evidence || ""} maxLength={120} />
      </td>
    </tr>
  );
}

function Section({ icon, title, children }) {
  return (
    <div className="mb-4 last:mb-0">
      <p className="mb-2 flex items-center gap-1.5 text-[11px] font-black uppercase tracking-wider text-slate-400">
        {icon} {title}
      </p>
      <p className="text-sm leading-6 text-slate-600 dark:text-slate-300">{children}</p>
    </div>
  );
}

// ─── Rescan requests panel (platform / admin view) ────────────────────────────

function RescanRequestsPanel({
  schedules,
  loading,
  closureBlockReason,
  onApprove,
  onDecision,
  onToggleNewDate,
  onUpdateDraft,
  onSubmitNewDate,
  drafts,
  actionLoading,
  actionError,
}) {
  if (loading) {
    return (
      <div className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 text-sm text-slate-500 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        Loading rescan requests…
      </div>
    );
  }
  if (!schedules || schedules.length === 0) return null;

  return (
    <div className="mb-6 rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-800">
        <p className="text-xs font-black uppercase tracking-wider text-slate-400">Rescan requests</p>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] border-collapse text-left text-sm">
          <thead className="text-[11px] font-black uppercase tracking-wider text-slate-500 dark:text-slate-400">
            <tr>
              <th className="px-4 py-3">Requested date</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Note</th>
              <th className="px-4 py-3">Actions</th>
            </tr>
          </thead>
          <tbody>
            {schedules.map((s) => {
              const draft = drafts[s.id] || {};
              const isInitialRequest = s.status === "scheduled";
              const clientCounterPending = s.status === "requested" && s.date_proposed_by === "client" && s.date_proposal_status === "pending";
              const clientRejected = s.status === "requested" && s.date_proposal_status === "rejected";
              const isActionable = isInitialRequest || clientCounterPending || clientRejected;
              const canApprove = isInitialRequest || clientCounterPending;
              return (
                <tr key={s.id} className="border-t border-slate-100 align-top dark:border-slate-800">
                  <td className="px-4 py-3 font-mono text-[12px]">{fmtDate(s.scheduled_at || s.requested_date || s.proposed_date)}</td>
                  <td className="px-4 py-3">
                    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold ${STATUS_BADGE[s.status] || STATUS_BADGE.pending}`}>
                      {s.status === "requested"
                        ? clientRejected ? "Client rejected — SOC action needed" : clientCounterPending ? "Client counter-proposed — SOC review" : "Awaiting client decision"
                        : STATUS_LABEL[s.status] || s.status || "Pending"}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-[12px] text-slate-600 dark:text-slate-300">{s.note || "—"}</td>
                  <td className="px-4 py-3">
                    {["completed", "completed_with_errors", "failed"].includes(s.status) && s.verification_outcome === "pending" ? (
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => onDecision(s.id, "closed")}
                          disabled={actionLoading[s.id] || Boolean(closureBlockReason)}
                          title={closureBlockReason || "Close VAPT cycle"}
                          className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-60"
                        >
                          Close VAPT
                        </button>
                        <button
                          type="button"
                          onClick={() => onDecision(s.id, "reopened")}
                          disabled={actionLoading[s.id]}
                          className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-700 transition hover:bg-amber-100 disabled:opacity-60 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-400"
                        >
                          {s.result_data?.client_review_status === "client_completed"
                            ? "Request another verification"
                            : "Return for client review"}
                        </button>
                        {closureBlockReason && (
                          <p className="mt-2 text-xs font-semibold text-red-600 dark:text-red-400">{closureBlockReason}</p>
                        )}
                      </div>
                    ) : isActionable ? (
                      <div className="space-y-3">
                        <div className="flex flex-wrap gap-2">
                          {canApprove && <button
                            type="button"
                            onClick={() => onApprove(s.id)}
                            disabled={actionLoading[s.id]}
                            className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-60"
                          >
                            {actionLoading[s.id] ? "Working…" : "Approve"}
                          </button>}
                          <button
                            type="button"
                            onClick={() => onToggleNewDate(s.id)}
                            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-600 transition hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:text-slate-300"
                          >
                            {clientRejected ? "Propose replacement date" : "Propose another date"}
                          </button>
                        </div>
                        {draft.open && (
                          <div className="grid gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-800/60">
                            <div className="grid gap-2 sm:grid-cols-[160px_1fr]">
                              <label className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">Proposed date</label>
                              <input
                                type="datetime-local"
                                min={minimumDateTimeLocal(browserTimezone())}
                                onFocus={(e) => { e.currentTarget.min = minimumDateTimeLocal(browserTimezone()); }}
                                value={draft.date || ""}
                                onChange={(e) => onUpdateDraft(s.id, "date", e.target.value)}
                                className="w-full rounded-md border border-slate-200 bg-white px-2 py-1.5 text-xs outline-none focus:border-purple-400 dark:border-slate-600 dark:bg-slate-900"
                              />
                            </div>
                            <div className="grid gap-2 sm:grid-cols-[160px_1fr]">
                              <label className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">Note</label>
                              <input
                                type="text"
                                placeholder="Optional explanation"
                                value={draft.note || ""}
                                onChange={(e) => onUpdateDraft(s.id, "note", e.target.value)}
                                className="w-full rounded-md border border-slate-200 bg-white px-2 py-1.5 text-xs outline-none focus:border-purple-400 dark:border-slate-600 dark:bg-slate-900"
                              />
                            </div>
                            <button
                              type="button"
                              onClick={() => onSubmitNewDate(s.id)}
                              disabled={!draft.date || actionLoading[s.id]}
                              className="w-full rounded-md bg-purple-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-purple-700 disabled:opacity-60 sm:w-auto"
                            >
                              Submit
                            </button>
                          </div>
                        )}
                        {actionError[s.id] && (
                          <p className="text-xs text-red-600 dark:text-red-400">{actionError[s.id]}</p>
                        )}
                      </div>
                    ) : s.status === "requested" && s.date_proposed_by === "soc" && s.date_proposal_status === "pending" ? (
                      <span className="text-xs font-medium text-amber-700 dark:text-amber-400">
                        Waiting for the client to accept, reject, or counter-propose.
                      </span>
                    ) : (
                      <span className="text-xs text-slate-400">No action needed</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RescanTimeline({ schedules, record }) {
  if (!schedules || schedules.length === 0) return null;
  const icons = { scheduled: Clock, approved: CheckCircle2, completed: CheckCircle2, requested: Clock, cancelled: AlertCircle, failed: AlertCircle, expired: AlertCircle };
  return (
    <div className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <p className="mb-4 text-xs font-black uppercase tracking-wider text-slate-400">Scan Timeline</p>
      <div className="relative ml-3 border-l-2 border-slate-200 pl-6 dark:border-slate-700">
        {/* Original scan (Scan 0) */}
        {record && (
          <div className="relative mb-6 last:mb-0">
            <div className="absolute -left-[31px] flex h-6 w-6 items-center justify-center rounded-full bg-purple-100 text-purple-600 ring-4 ring-white dark:bg-purple-950/40 dark:text-purple-400 dark:ring-slate-900">
              <FileText size={12} />
            </div>
            <div>
              <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                Original scan — <span className="font-mono text-xs">{fmtDate(record.created_at)}</span>
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {record.file_name} · {record.total_findings} findings · Risk {record.risk_score}/100
              </p>
            </div>
          </div>
        )}
        {schedules.map((s, i) => {
          const Icon = icons[s.status] || Clock;
          const isActive = ["scheduled", "approved", "requested"].includes(s.status);
          const isDone = ["completed", "completed_with_errors", "failed"].includes(s.status);
          const isFailed = s.status === "failed";
          const colorClass = isFailed ? "bg-red-100 text-red-600 dark:bg-red-950/40 dark:text-red-400"
            : isDone ? "bg-emerald-100 text-emerald-600 dark:bg-emerald-950/40 dark:text-emerald-400"
            : isActive ? "bg-sky-100 text-sky-600 dark:bg-sky-950/40 dark:text-sky-400"
            : "bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400";
          return (
            <div key={s.id} className="relative mb-6 last:mb-0">
              <div className={`absolute -left-[31px] flex h-6 w-6 items-center justify-center rounded-full ${colorClass} ring-4 ring-white dark:ring-slate-900`}>
                <Icon size={12} />
              </div>
              <div>
                <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                  Verification {i + 1} — <span className="font-mono text-xs">{fmtDate(s.scheduled_at)}</span>
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {STATUS_LABEL[s.status] || s.status}
                  {s.note ? ` · ${s.note}` : ""}
                </p>
                {s.error_message && (
                  <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                    Error: {s.error_message}
                  </p>
                )}
                {s.being_retested && s.being_retested.length > 0 && (
                  <p className="mt-1 text-[11px] text-sky-600 dark:text-sky-400">
                    Re-testing {s.being_retested.length} finding(s)
                  </p>
                )}
                {["completed", "completed_with_errors", "failed"].includes(s.status) && (
                  <p className={`mt-2 text-xs font-bold ${s.verification_outcome === "closed" ? "text-emerald-600 dark:text-emerald-400" : s.verification_outcome === "reopened" ? "text-amber-600 dark:text-amber-400" : "text-slate-500 dark:text-slate-400"}`}>
                    {s.status === "failed" ? "Verification upload failed — SOC review required" : s.status === "completed_with_errors" ? "Completed with remaining findings — SOC review required" : s.verification_outcome === "closed" ? "VAPT cycle closed" : s.verification_outcome === "reopened" ? "Another verification required" : "Awaiting SOC verification decision"}
                  </p>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function NotificationPanel({ record, schedules, isPlatformView }) {
  const items = [];
  if (record?.status === "client_completed") {
    const solvedCount = (record.findings || []).filter(f => (f.status || "") === "solved").length;
    const total = (record.findings || []).length;
    items.push({
      key: "completed",
      icon: CheckCircle2,
      title: "Client review completed",
      description: isPlatformView
        ? `Organization completed their review. ${solvedCount} of ${total} findings confirmed resolved. SOC has been notified.`
        : `You completed the report review. ${solvedCount} of ${total} findings confirmed resolved. SOC has been notified.`,
    });
  } else {
    items.push({
      key: "submitted",
      icon: Activity,
      title: "Report submitted",
      description: isPlatformView
        ? "This report was submitted by the organization and is awaiting SOC review."
        : "Your report has been submitted to SOC for verification and next scan planning.",
    });
    items.push({
      key: "draft",
      icon: Info,
      title: "Draft report",
      description: "This report is still in draft state and has not been submitted to SOC yet.",
    });
  }

  if (schedules?.length > 0) {
    const next = schedules[0];
    const status = (next.status || "scheduled").toLowerCase();
    if (status === "failed") {
      items.push({
        key: "failed",
        icon: AlertCircle,
        title: "Verification scan failed",
        description: `The scheduled scan failed. SOC has been notified. ${next.error_message ? `Error: ${next.error_message}` : ""}`,
      });
    } else if (status === "requested") {
      items.push({
        key: "requested",
        icon: Clock,
        title: next.date_proposal_status === "rejected"
          ? "Client rejected the proposed date"
          : next.date_proposed_by === "client"
            ? "Client counter-proposed a date"
            : "SOC proposed a new date",
        description: next.date_proposal_status === "rejected"
          ? `SOC needs to propose another scan date. ${next.note ? `Note: ${next.note}` : ""}`
          : next.date_proposed_by === "client"
            ? `The client proposed ${fmtDate(next.scheduled_at)}. SOC review is pending. ${next.note ? `Note: ${next.note}` : ""}`
            : `SOC proposed ${fmtDate(next.scheduled_at)}. The client can accept, reject, or counter-propose. ${next.note ? `Note: ${next.note}` : ""}`,
      });
    } else if (status === "approved") {
      items.push({
        key: "approved",
        icon: CheckCircle2,
        title: "Scan approved",
        description: `SOC approved the next scan for ${fmtDate(next.scheduled_at)}. ${next.note ? `Note: ${next.note}` : ""}`,
      });
    } else if (["completed", "completed_with_errors", "failed"].includes(status)) {
      items.push({
        key: "completed-scan",
        icon: CheckCircle2,
        title: status === "completed_with_errors" ? "Verification completed with target errors" : "Verification scan completed",
        description: next.message || (status === "completed_with_errors" ? "Some targets failed. SOC review is required before closing this cycle." : `Verification scan completed for ${fmtDate(next.scheduled_at)}.`),
      });
    } else {
      items.push({
        key: "scheduled",
        icon: Clock,
        title: "Next scan scheduled",
        description: `A verification scan is scheduled for ${fmtDate(next.scheduled_at)}. ${next.note ? `Note: ${next.note}` : ""}`,
      });
    }
  }

  return (
    <div className="mb-4 rounded-2xl border border-slate-200 bg-slate-50 p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <div className="mb-4 flex items-center justify-between gap-3">
        <div>
          <p className="text-xs font-black uppercase tracking-[0.28em] text-slate-400">Activity log</p>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">Recent report events for both user and SOC workflows.</p>
        </div>
        <span className="rounded-full bg-slate-100 px-3 py-1 text-[11px] font-semibold uppercase tracking-[0.2em] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
          {isPlatformView ? "SOC view" : "User view"}
        </span>
      </div>
      <div className="space-y-3">
        {items.map((item) => (
          <div key={item.key} className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-950">
            <div className="flex items-start gap-3">
              <item.icon className="mt-0.5 h-5 w-5 text-slate-500 dark:text-slate-400" />
              <div>
                <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{item.title}</p>
                <p className="mt-1 text-sm leading-6 text-slate-600 dark:text-slate-400">{item.description}</p>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── Report view switcher tabs ───────────────────────────────────────────────

function ReportSwitcherTabs({ selectedReport, onSelect, initialCount, verificationSchedules }) {
  const tabs = [
    { key: "initial", label: "Initial Report", count: initialCount },
    ...verificationSchedules.map((s, i) => {
      const result = s.result_data || {};
      const fixed = (result.fixed_findings || []).length;
      const remaining = (result.remaining_findings || []).length;
      return {
        key: s.id,
        label: `Verification ${i + 1}`,
        count: fixed + remaining,
        status: s.status,
        fixed,
        remaining,
      };
    }),
  ];

  return (
    <div className="mb-6 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <p className="mb-3 text-xs font-black uppercase tracking-[0.25em] text-slate-400">
        Report view
      </p>
      <div className="flex flex-wrap gap-2">
        {tabs.map((tab) => {
          const active = selectedReport === tab.key;
          const isVerification = tab.key !== "initial";
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => onSelect(tab.key)}
              className={`inline-flex items-center gap-2 rounded-xl border px-4 py-2.5 text-sm font-semibold transition active:scale-[0.98] ${
                active
                  ? "border-purple-600 bg-purple-600 text-white shadow-sm"
                  : "border-slate-200 bg-white text-slate-600 hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-purple-700 dark:hover:text-purple-400"
              }`}
            >
              {isVerification && (
                <FileText size={14} className={active ? "text-purple-200" : "text-slate-400"} />
              )}
              {tab.label}
              {isVerification ? (
                <span className={`ml-1 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                  active ? "bg-purple-500 text-white" : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"
                }`}>
                  {tab.fixed}✓ {tab.remaining}✗
                </span>
              ) : (
                <span className={`ml-1 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                  active ? "bg-purple-500 text-white" : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"
                }`}>
                  {tab.count} findings
                </span>
              )}
            </button>
          );
        })}
      </div>
    </div>
  );
}

// ─── Full finding-table for a single verification schedule ────────────────────
// Renders all verification findings in the same table layout as the initial
// report, with an additional Status column showing fixed / unresolved / pending.

function VerificationReportTable({
  schedule,
  record,
  isPlatformView,
  onRequestFollowUp,
  onReviewSubmitted,
  actionLoading = false,
  actionError = "",
}) {
  const [drafts, setDrafts] = useState({});
  const [socReviewFlagDrafts, setSocReviewFlagDrafts] = useState({});
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const result = schedule.result_data || {};
  const verificationFileNames = Array.isArray(result.verification_file_names)
    ? result.verification_file_names
    : [];
  const hasUploadedResults = Boolean(result.uploaded_at || result.findings?.length || result.normalized_summary);
  const fixed = (result.fixed_findings || []).map((f) => ({ ...f, _verificationStatus: "fixed" }));
  const remaining = (result.remaining_findings || []).map((f, index) => ({
    ...f,
    _verificationStatus: "unresolved",
    _reviewCollection: "remaining_findings",
    _reviewIndex: index,
  }));
  const newFindings = (result.new_findings || []).map((f, index) => ({
    ...f,
    _verificationStatus: "new",
    _reviewCollection: "new_findings",
    _reviewIndex: index,
  }));
  const unverified = (result.unverified_findings || []).map((f) => ({ ...f, _verificationStatus: "unverified" }));
  const allFindings = [...fixed, ...remaining, ...newFindings, ...unverified];
  const scheduleIndex = record?._scheduleIndex ?? 0;
  const reviewComplete = result.client_review_status === "client_completed";
  const reviewNeedsFollowup = result.soc_followup_pending === true
    || result.client_review_status === "changes_requested";
  const reviewFindings = [...remaining, ...newFindings];
  const hasReviewFindings = reviewFindings.length > 0;
  const canEditClientReview = !isPlatformView
    && ["completed", "completed_with_errors", "failed"].includes(schedule.status)
    && schedule.verification_outcome !== "closed";
  const hasSelectedSocFlags = Object.values(socReviewFlagDrafts).some((draft) => draft.enabled);
  const hasInvalidSocFlags = Object.values(socReviewFlagDrafts).some(
    (draft) => draft.enabled && !String(draft.note || "").trim(),
  );

  const updateDraft = (findingId, field, value) => setDrafts((prev) => ({ ...prev, [findingId]: { ...prev[findingId], [field]: value } }));
  const updateSocReviewFlagDraft = (findingId, draft) => setSocReviewFlagDrafts((previous) => {
    const key = String(findingId);
    if (!draft.enabled) {
      const next = { ...previous };
      delete next[key];
      return next;
    }
    return { ...previous, [key]: draft };
  });
  const saveReview = async () => {
    setSaving(true);
    setMessage("");
    try {
      const pendingFindings = reviewFindings.filter((finding) => {
        const draft = drafts[verificationFindingDraftKey(finding)] || {};
        const status = draft.status ?? finding.client_decision ?? finding.status ?? "pending";
        return requiresFindingTriage(finding) && status === "pending";
      });
      if (pendingFindings.length) {
        setMessage(`All actionable verification findings must be triaged before submitting. ${pendingFindings.length} still pending.`);
        return;
      }

      const invalidFindings = reviewFindings.filter((finding) => {
        const draft = drafts[verificationFindingDraftKey(finding)] || {};
        const status = draft.status ?? finding.client_decision ?? finding.status ?? "pending";
        const comment = draft.comment ?? finding.comment ?? "";
        return (status === "ignore" || status === "false_positive") && !comment.trim();
      });
      if (invalidFindings.length) {
        setMessage("Add a comment to every Ignore or False positive decision before submitting.");
        return;
      }

      for (const finding of reviewFindings) {
        const draftKey = verificationFindingDraftKey(finding);
        if (!Object.prototype.hasOwnProperty.call(drafts, draftKey)) continue;
        const draft = { ...finding, ...drafts[draftKey] };
        const status = draft.status || "pending";
        const comment = (draft.comment || "").trim();
        await updateVerificationFindingStatus(record.import_id, schedule.id, finding.id, {
          status,
          comment,
          collection: finding._reviewCollection,
          finding_index: finding._reviewIndex,
        }, localStorage.getItem("token"));
      }
      const response = await submitVerificationReview(record.import_id, schedule.id, localStorage.getItem("token"));
      onReviewSubmitted?.(schedule.id, response);
      setDrafts({});
      setMessage("Verification review submitted to SOC.");
    } catch (err) {
      setMessage(err?.message || "Triage every actionable verification finding before submitting.");
    } finally {
      setSaving(false);
    }
  };

  const requestClientFollowUp = async () => {
    const flags = Object.entries(socReviewFlagDrafts)
      .filter(([, draft]) => draft.enabled)
      .map(([findingId, draft]) => ({
        finding_id: draft.finding_id || findingId,
        collection: draft.collection,
        finding_index: draft.finding_index,
        note: (draft.note || "").trim(),
      }));
    if (!flags.length || flags.some((flag) => !flag.note)) {
      setMessage("Select at least one finding with a submitted decision and add a reason for every flag.");
      return;
    }
    const success = await onRequestFollowUp?.(schedule.id, flags);
    if (success) {
      setSocReviewFlagDrafts({});
      setMessage("Follow-up request sent to the client.");
    }
  };

  if (allFindings.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-white/60 p-12 text-center dark:border-slate-700 dark:bg-slate-900/40">
        <FileText size={26} className="mb-3 text-slate-400" />
        <p className="text-sm font-semibold text-slate-600 dark:text-slate-300">No findings in this verification report</p>
      </div>
    );
  }

  const statusCounts = {
    all: allFindings.length,
    fixed: fixed.length,
    unresolved: remaining.length,
  };

  return (
    <div className="space-y-4">
      {/* Verification header bar */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-[11px] font-black uppercase tracking-[0.25em] text-emerald-700 dark:text-emerald-400">Verification report</p>
            <h2 className="mt-1 text-lg font-extrabold text-slate-900 dark:text-slate-100">
              Verification {scheduleIndex + 1}
            </h2>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Uploaded {fmtDate(result.uploaded_at || schedule.scheduled_at)}
              {verificationFileNames.length > 1
                ? ` · ${verificationFileNames.length} files combined`
                : result.verification_file_name ? ` · ${result.verification_file_name}` : ""}
              {schedule.note ? ` · ${schedule.note}` : ""}
            </p>
            {verificationFileNames.length > 1 && (
              <p className="mt-1 break-all text-xs text-slate-500 dark:text-slate-400">
                Files: {verificationFileNames.join(", ")}
              </p>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full border px-3 py-1.5 text-xs font-bold ${
              schedule.status === "completed" ? "border-emerald-200 bg-emerald-50 text-emerald-700" :
              schedule.status === "failed" ? "border-red-200 bg-red-50 text-red-700" :
              "border-amber-200 bg-amber-50 text-amber-700"
            }`}>
              {schedule.status === "completed" && newFindings.length === 0 ? "All fixes confirmed" :
               schedule.status === "completed" ? "Verification complete; new findings listed" :
               schedule.status === "failed" && hasUploadedResults ? "Verification complete; no fixes confirmed" :
               schedule.status === "failed" ? "Upload failed" :
               "Completed with errors"}
            </span>
          </div>
        </div>
        {/* Summary row */}
        <div className="mt-4 grid gap-3 sm:grid-cols-5">
          <div className="rounded-lg bg-emerald-50 p-3 dark:bg-emerald-950/30">
            <p className="text-2xl font-extrabold text-emerald-700 dark:text-emerald-400">{statusCounts.fixed}</p>
            <p className="mt-1 text-[10px] font-bold uppercase tracking-wider text-emerald-700/80 dark:text-emerald-400/80">Confirmed fixed</p>
          </div>
          <div className="rounded-lg bg-red-50 p-3 dark:bg-red-950/30">
            <p className="text-2xl font-extrabold text-red-700 dark:text-red-400">{statusCounts.unresolved}</p>
            <p className="mt-1 text-[10px] font-bold uppercase tracking-wider text-red-700/80 dark:text-red-400/80">Still unresolved</p>
          </div>
          <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-800">
            <p className="text-2xl font-extrabold text-slate-700 dark:text-slate-200">{statusCounts.all}</p>
            <p className="mt-1 text-[10px] font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">Verification findings</p>
          </div>
          <div className="rounded-lg bg-amber-50 p-3 dark:bg-amber-950/30">
            <p className="text-2xl font-extrabold text-amber-700 dark:text-amber-400">{newFindings.length}</p>
            <p className="mt-1 text-[10px] font-bold uppercase tracking-wider text-amber-700/80 dark:text-amber-400/80">New findings</p>
          </div>
          <div className="rounded-lg bg-slate-100 p-3 dark:bg-slate-800">
            <p className="text-2xl font-extrabold text-slate-700 dark:text-slate-200">{unverified.length}</p>
            <p className="mt-1 text-[10px] font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400">Not verified</p>
          </div>
        </div>
        {(newFindings.length > 0 || unverified.length > 0 || reviewNeedsFollowup) && (
          <p className="mt-4 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs leading-5 text-amber-900 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-200">
            {newFindings.length > 0 && "New findings were not part of the original report. Critical, High, and Medium findings need a client decision before submitting this review; Low and Informational findings are shown for visibility. "}
            {unverified.length > 0 && "Some affected assets were outside the scheduled scan scope. They are not considered fixed, and SOC must verify them before closing the cycle."}
            {reviewNeedsFollowup && "SOC requested follow-up on specific decisions. Update the flagged findings and resubmit this verification review."}
          </p>
        )}
      </div>

      {/* Full finding table — same structure as initial report */}
      <div className="rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <div className="max-h-[70vh] overflow-auto rounded-t-2xl [scrollbar-gutter:stable]">
          <table className="w-full min-w-[1700px] border-collapse text-left">
            <thead className="text-[11px] font-black uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <tr>
                <th className="sticky top-0 left-0 z-30 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Name</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">CVE</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">CVSS Base Score</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Risk</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Verification Result</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Host</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">MAC Address</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Hostname</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Operating System</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Protocol</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Port</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Description</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Synopsis</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Solution</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">See Also</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Plugin Output</th>
                <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Remark</th>
              </tr>
            </thead>
            <tbody>
              {[
                { label: "Confirmed fixed", findings: fixed },
                { label: "Still unresolved", findings: remaining },
                { label: "New findings from this scan", findings: newFindings },
                { label: "Affected assets not included in this scan", findings: unverified },
              ].filter((group) => group.findings.length > 0).flatMap((group) => [
                <tr key={`${group.label}-heading`}>
                  <th colSpan={17} className="sticky left-0 z-10 bg-slate-100 px-3 py-2 text-left text-xs font-black uppercase tracking-wider text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                    {group.label} · {group.findings.length}
                  </th>
                </tr>,
                ...group.findings.map((f, idx) => (
                  <VerificationFindingRow
                    key={`${group.label}:${f.id || f.plugin_id || "finding"}:${idx}`}
                    finding={f}
                    draft={drafts[verificationFindingDraftKey(f)]}
                    onDraftChange={
                      canEditClientReview
                      && ["unresolved", "new"].includes(f._verificationStatus)
                      && (!reviewNeedsFollowup || hasOpenSocReviewFlag(f))
                        ? updateDraft
                        : undefined
                    }
                    allowSocFlag={
                      isPlatformView
                      && ["unresolved", "new"].includes(f._verificationStatus)
                      && reviewComplete
                      && schedule.verification_outcome === "pending"
                    }
                    socReviewFlagDraft={socReviewFlagDrafts[verificationFindingDraftKey(f)]}
                    onSocReviewFlagDraftChange={updateSocReviewFlagDraft}
                  />
                )),
              ])}
            </tbody>
          </table>
        </div>
        <div className="rounded-b-2xl border-t border-slate-200 bg-slate-50 px-4 py-4 dark:border-slate-800 dark:bg-slate-950/70">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-sm text-slate-500 dark:text-slate-400">
              {statusCounts.fixed} confirmed fixed · {statusCounts.unresolved} still unresolved · {newFindings.length} new · {unverified.length} not verified
            </p>
            {canEditClientReview
              && hasReviewFindings
              && (!reviewComplete || Object.keys(drafts).length > 0) && (
              <div className="flex items-center gap-3">
                {message && <p className="text-xs font-semibold text-sky-800 dark:text-sky-200">{message}</p>}
                <button
                  type="button"
                  onClick={saveReview}
                  disabled={saving}
                  className="rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-700 disabled:opacity-50"
                >
                  {saving
                    ? "Submitting..."
                    : reviewComplete
                      ? "Resubmit verification review to SOC"
                      : "Submit verification review to SOC"}
                </button>
              </div>
            )}
            {isPlatformView && reviewComplete && schedule.verification_outcome === "pending" && (
              <div className="flex flex-col items-end gap-2">
                {actionError && <p className="text-xs font-semibold text-red-600 dark:text-red-400">{actionError}</p>}
                {message && <p className="text-xs font-semibold text-sky-800 dark:text-sky-200">{message}</p>}
                <button
                  type="button"
                  onClick={requestClientFollowUp}
                  disabled={actionLoading || !hasSelectedSocFlags || hasInvalidSocFlags}
                  className="rounded-xl bg-amber-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-amber-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {actionLoading ? "Sending…" : "Request client follow-up"}
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// Read-only finding row for verification report tables.
function VerificationFindingRow({
  finding,
  draft,
  onDraftChange,
  allowSocFlag = false,
  socReviewFlagDraft,
  onSocReviewFlagDraftChange,
}) {
  const cves = (finding.cves || []).filter(Boolean);
  const references = (finding.references || []).filter((r) => r.startsWith("http://") || r.startsWith("https://"));
  const hosts = (finding.affected_hosts || []).filter(Boolean);
  const evidence = (finding.evidence || "").trim();
  const isFixed = finding._verificationStatus === "fixed";
  const isUnverified = finding._verificationStatus === "unverified";
  const status = draft?.status || finding.client_decision || finding.status || "pending";
  const comment = draft?.comment ?? finding.comment ?? "";
  const socReviewFlags = Array.isArray(finding.soc_review_flags) ? finding.soc_review_flags : [];
  const hostsFixed = finding.verified_fixed_hosts || [];
  const hostsUnverified = finding.unverified_hosts || [];
  const assets = finding.affected_assets?.length
    ? finding.affected_assets
    : hosts.map((host) => ({
        host,
        mac_address: finding.mac_address || "",
        hostname: finding.hostname || "",
        operating_system: finding.operating_system || finding.os || "",
      }));
  const protocols = finding.protocols?.length ? finding.protocols : [finding.protocol].filter(Boolean);
  const ports = finding.ports?.length ? finding.ports : [finding.port].filter((port) => port != null);
  const hostCount = finding.host_count || assets.length || hosts.length || (finding.host ? 1 : 0);
  const assetNames = [...new Map(
    (assets || []).map((asset) => {
      const label = asset.host || asset.hostname || "Unknown asset";
      return [String(label).trim() || "Unknown asset", label];
    })
  ).values()];

  return (
    <tr className="border-t border-slate-200 align-top text-sm text-slate-700 dark:border-slate-800 dark:text-slate-300">
      <td className="sticky left-0 z-10 min-w-[220px] bg-white px-3 py-3 dark:bg-slate-900">
        <div className="font-semibold text-slate-900 dark:text-slate-100">{finding.title || "Untitled finding"}</div>
        <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{finding.category || "Application"}</div>
      </td>
      <td className="min-w-[140px] px-3 py-3">
        <div className="flex flex-wrap gap-1.5">
          {cves.length > 0 ? cves.map((cve) => (
            <a key={cve} href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer noopener" className="rounded-md border border-purple-200 bg-purple-50 px-2 py-1 font-mono text-[11px] font-semibold text-purple-700 dark:border-purple-900 dark:bg-purple-950/40 dark:text-purple-400">
              {cve}
            </a>
          )) : <span className="text-slate-400">—</span>}
        </div>
      </td>
      <td className="min-w-[110px] px-3 py-3">
        <div className="font-mono text-[12px]">{finding.cvss_score != null ? fmtCvss(finding.cvss_score) : "—"}</div>
      </td>
      <td className="min-w-[120px] px-3 py-3">
        <SeverityBadge severity={finding.severity_label} />
      </td>
      <td className="min-w-[200px] px-3 py-3">
        <div className="space-y-2">
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold ${
            isFixed
              ? "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-400"
              : isUnverified
                ? "border-slate-200 bg-slate-100 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              : finding._verificationStatus === "new"
                ? "border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-400"
                : "border-red-200 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400"
          }`}>
            <span className={`h-1.5 w-1.5 rounded-full ${
              isFixed ? "bg-emerald-500" : isUnverified ? "bg-slate-500" : finding._verificationStatus === "new" ? "bg-amber-500" : "bg-red-500"
            }`} />
            {isFixed ? "Fixed" : isUnverified ? "Not verified" : finding._verificationStatus === "new" ? "New finding" : "Unresolved"}
          </span>
          {finding._verificationStatus !== "new" && finding.original_host_count > 0 && (
            <p className="text-[11px] leading-4 text-slate-600 dark:text-slate-300">
              {isFixed
                ? `Confirmed fixed on ${hostsFixed.length || hostCount} of ${finding.original_host_count} affected assets.`
                : `${hostsFixed.length} of ${finding.original_host_count} affected assets confirmed fixed${hostsUnverified.length ? `; ${hostsUnverified.length} not included in this scan` : ""}.`}
            </p>
          )}
          {!isFixed && isLowOrInformationalFinding(finding) && status === "solved" && (
            <p className="text-[11px] leading-4 text-emerald-700 dark:text-emerald-400">
              Client-reported solved; this does not replace the verification result.
            </p>
          )}
          {onDraftChange && !isFixed && (
            <div className="space-y-2">
              <select
                value={status}
                onChange={(e) => onDraftChange(verificationFindingDraftKey(finding), "status", e.target.value)}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
              >
              <option value="pending">{requiresFindingTriage(finding) ? "Pending" : "No action (optional)"}</option>
                <option value="solved">Solved</option>
                <option value="ignore">Ignore</option>
                <option value="false_positive">False positive</option>
              </select>
              <input
                value={comment}
                onChange={(e) => onDraftChange(verificationFindingDraftKey(finding), "comment", e.target.value)}
              placeholder={status === "ignore" || status === "false_positive"
                ? "Comment required for Ignore / False positive"
                : "Add a note (optional)"}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
              />
            </div>
          )}
          <p className="text-[11px] text-slate-600 dark:text-slate-300">
            <span className="font-semibold">
              Client decision{onDraftChange && draft?.status ? " (not submitted)" : ""}:
            </span>{" "}
            {formatFindingDecision(status)}
          </p>
          {!onDraftChange && comment && (
            <p className="whitespace-pre-wrap text-[11px] text-slate-600 dark:text-slate-300">
              <span className="font-semibold">Client remark:</span> {comment}
            </p>
          )}
          {socReviewFlags.map((flag, index) => (
            <div
              key={`${flag.flagged_at || "soc-flag"}-${index}`}
              className="rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-[11px] dark:border-amber-900 dark:bg-amber-950/30"
            >
              <p className="font-bold text-amber-800 dark:text-amber-200">
                {flag.responded_at ? "SOC follow-up (answered)" : "SOC requests follow-up"}
              </p>
              <p className="mt-1 whitespace-pre-wrap text-amber-800 dark:text-amber-200">{flag.note}</p>
              {flag.client_status_at_flag && (
                <p className="mt-1 text-slate-600 dark:text-slate-300">
                  Original client decision: {formatFindingDecision(flag.client_status_at_flag)}
                  {flag.client_comment_at_flag ? ` — ${flag.client_comment_at_flag}` : ""}
                </p>
              )}
              {flag.responded_at && (
                <p className="mt-1 whitespace-pre-wrap text-slate-600 dark:text-slate-300">
                  Client response: {formatFindingDecision(flag.response_status)}
                  {flag.response_comment ? ` — ${flag.response_comment}` : ""}
                </p>
              )}
            </div>
          ))}
          {allowSocFlag && ["ignore", "false_positive"].includes(status) && (
            <div className="space-y-2 rounded-lg border border-amber-200 bg-amber-50/70 p-3 dark:border-amber-900 dark:bg-amber-950/20">
              <label className="flex items-center gap-2 text-xs font-semibold text-amber-900 dark:text-amber-200">
                <input
                  type="checkbox"
                  checked={Boolean(socReviewFlagDraft?.enabled)}
                  onChange={(event) => onSocReviewFlagDraftChange?.(verificationFindingDraftKey(finding), {
                    enabled: event.target.checked,
                    note: socReviewFlagDraft?.note || "",
                    finding_id: finding.id,
                    collection: finding._reviewCollection,
                    finding_index: finding._reviewIndex,
                  })}
                />
                Flag this decision for client follow-up
              </label>
              {socReviewFlagDraft?.enabled && (
                <textarea
                  value={socReviewFlagDraft.note || ""}
                  onChange={(event) => onSocReviewFlagDraftChange?.(verificationFindingDraftKey(finding), {
                    enabled: true,
                    note: event.target.value,
                    finding_id: finding.id,
                    collection: finding._reviewCollection,
                    finding_index: finding._reviewIndex,
                  })}
                  rows={2}
                  maxLength={2000}
                  placeholder="Explain what the client should clarify or change (required)"
                  className="w-full rounded-lg border border-amber-300 bg-white px-2.5 py-2 text-xs text-slate-900 outline-none focus:border-amber-500 focus:ring-2 focus:ring-amber-200 dark:border-amber-800 dark:bg-slate-950 dark:text-slate-100"
                />
              )}
            </div>
          )}
        </div>
      </td>
      <td className="min-w-[180px] px-3 py-3">
        <div className="space-y-1 text-[12px]">
          <div className="font-semibold">{hostCount} affected asset(s)</div>
          {assetNames.map((assetName, index) => (
            <div key={`${assetName}-${index}`}>
              {assetName}
            </div>
          ))}
          {!assetNames.length && <div>{finding.host || "—"}</div>}
          {hostsUnverified.length > 0 && (
            <div className="text-slate-500 dark:text-slate-400" title={hostsUnverified.join(", ")}>
              Not scanned: {hostsUnverified.length} asset(s)
            </div>
          )}
        </div>
      </td>
      <td className="min-w-[120px] px-3 py-3 text-[12px]">{assets.flatMap((asset) => String(asset.mac_address || "").split(",")).map((mac) => mac.trim()).filter(Boolean).filter((mac, index, all) => all.findIndex((value) => value.toLowerCase() === mac.toLowerCase()) === index).join(", ") || finding.mac_address || "—"}</td>
      <td className="min-w-[140px] px-3 py-3 text-[12px]">{assets.map((asset) => asset.hostname).filter(Boolean).filter((name, index, all) => all.indexOf(name) === index).join(", ") || finding.hostname || finding.host || "—"}</td>
      <td className="min-w-[160px] px-3 py-3 text-[12px]">{assets.map((asset) => asset.operating_system).filter(Boolean).filter((os, index, all) => all.indexOf(os) === index).join(", ") || finding.operating_system || finding.os || "—"}</td>
      <td className="min-w-[90px] px-3 py-3 text-[12px]">{protocols.join(", ") || "—"}</td>
      <td className="min-w-[80px] px-3 py-3 text-[12px]">{ports.join(", ") || "—"}</td>
      <td className="min-w-[240px] px-3 py-3">
        <ExpandableText text={finding.description || finding.synopsis || "No description available."} maxLength={140} />
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={finding.synopsis || ""} maxLength={120} />
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={finding.description || ""} maxLength={120} />
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={finding.solution || ""} maxLength={120} />
      </td>
      <td className="min-w-[180px] px-3 py-3">
        <div className="space-y-1">
          {references.length > 0 ? references.map((r) => (
            <a key={r} href={r} target="_blank" rel="noreferrer noopener" className="block break-all text-[11px] text-purple-600 underline-offset-2 hover:underline dark:text-purple-400">{r}</a>
          )) : <span className="text-[12px] text-slate-400">—</span>}
        </div>
      </td>
      <td className="min-w-[220px] px-3 py-3 text-[12px] leading-5 text-slate-600 dark:text-slate-300">
        <ExpandableText text={evidence || ""} maxLength={120} />
      </td>
    </tr>
  );
}

// ─── Page ────────────────────────────────────────────────────────────────────

export default function VaptReport() {
  const { importId } = useParams();
  const navigate = useNavigate();
  const location = useLocation();
  // Platform-wide library views (admin/SOC routes) are read-only and use the
  // /admin/vapt/imports API; org-scoped views can edit their own findings.
  const isPlatformView = location.pathname.startsWith("/admin/vapt-reports");
  const libraryPath = isPlatformView ? "/admin/vapt-reports" : "/vapt/reports";
  const [record, setRecord] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [reportRefreshError, setReportRefreshError] = useState("");
  const [search, setSearch] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [sevFilter, setSevFilter] = useState(null);
  const [statusFilter, setStatusFilter] = useState(null);
  const [catFilter, setCatFilter] = useState(null);
  const [findingsPage, setFindingsPage] = useState(1);
  const [draftChanges, setDraftChanges] = useState({});
  const [bulkSaving, setBulkSaving] = useState(false);
  const [bulkSaveError, setBulkSaveError] = useState("");
  const [submitStatus, setSubmitStatus] = useState("");
  const [submitError, setSubmitError] = useState("");
  const [toast, setToast] = useState(null);
  const [showRescanModal, setShowRescanModal] = useState(false);
  const [rescanSchedules, setRescanSchedules] = useState([]);
  const [rescanLoading, setRescanLoading] = useState(false);
  const [dueDateApprovalLoading, setDueDateApprovalLoading] = useState(false);
  const [dueDateRejectionLoading, setDueDateRejectionLoading] = useState(false);
  const [dueDateRejectionOpen, setDueDateRejectionOpen] = useState(false);
  const [dueDateRejectionReason, setDueDateRejectionReason] = useState("");
  // Rescan request row actions (platform/admin view)
  const [rescanActionLoading, setRescanActionLoading] = useState({});
  const [rescanActionError, setRescanActionError] = useState({});
  const [remediationReviewLoading, setRemediationReviewLoading] = useState(false);
  const [socReviewFlagDrafts, setSocReviewFlagDrafts] = useState({});
  const [newDateDraft, setNewDateDraft] = useState({}); // { [scheduleId]: { date, note, open } }
  // Report view switcher: "initial" or a schedule id string
  const [selectedReport, setSelectedReport] = useState("initial");


  const refreshRescanSchedules = useCallback(async () => {
    const token = localStorage.getItem("token");
    if (!token) return;

    try {
      setRescanLoading(true);
      const schedules = await getVaptRescanSchedules(importId, token);
      setRescanSchedules(Array.isArray(schedules) ? schedules : []);
    } catch {
      // ignore; separate admin UI surfaces errors
    } finally {
      setRescanLoading(false);
    }
  }, [importId]);

  const refreshReport = useCallback(async () => {
    const token = localStorage.getItem("token");
    if (!token) return;
    try {
      const loadFn = isPlatformView ? getVaptImportAdmin : getVaptImport;
      const data = await loadFn(importId, token);
      if (data) {
        setRecord(data);
        setReportRefreshError("");
      }
    } catch (err) {
      setReportRefreshError(err?.message || "Could not refresh the report status.");
    }
  }, [importId, isPlatformView]);

  useEffect(() => {
    const token = localStorage.getItem("token");
    if (!token) {
      navigate("/auth", { replace: true });
      return;
    }
    let cancelled = false;
    (async () => {
      setLoading(true);
      setError("");
      try {
        const profile = JSON.parse(localStorage.getItem("user") || "null");
        const isStaff = profile?.role === "admin" || profile?.role === "soc_analyst";
        const loadReport = () => isPlatformView
          ? getVaptImportAdmin(importId, token)
          : getVaptImport(importId, token);
        if (!isPlatformView && !isStaff) {
          const [status, reportResult] = await Promise.all([
            getVaptAccessStatus(token),
            loadReport().then(
              (data) => ({ data }),
              (error) => ({ error }),
            ),
          ]);
          if (!status?.vapt_access_enabled) {
            if (!cancelled) navigate("/vapt", { replace: true });
            return;
          }
          if (reportResult.error) throw reportResult.error;
          if (!cancelled) setRecord(reportResult.data);
        } else {
          const data = await loadReport();
          if (!cancelled) setRecord(data);
        }

        if (!cancelled) {
          void refreshRescanSchedules();
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Failed to load the report.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [importId, isPlatformView, navigate, refreshRescanSchedules]);

  const waitingForSocReview = !isPlatformView
    && record?.status === "client_completed"
    && record?.remediation_review_status === "pending_soc_review";

  useEffect(() => {
    if (!waitingForSocReview) return undefined;
    let active = true;
    const refresh = async () => {
      const token = localStorage.getItem("token");
      if (!token) return;
      try {
        const data = await getVaptImport(importId, token);
        if (active && data) {
          setRecord(data);
          setReportRefreshError("");
        }
      } catch (err) {
        if (active) {
          setReportRefreshError(err?.message || "Could not refresh the report status.");
        }
      }
    };
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") refresh();
    };
    const intervalId = window.setInterval(refresh, 15000);
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      active = false;
      window.clearInterval(intervalId);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [importId, waitingForSocReview]);


  // ── WebSocket listener for rescan + report events ──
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
    const channel = isPlatformView ? "platform" : user?.org_id;
    if (!channel) return;

    const ws = new WebSocket(getWebSocketUrl(channel));
    ws.onmessage = (event) => {
      try {
        const message = JSON.parse(event.data);
        if (["vapt_rescan_scheduled", "vapt_rescan_approved", "vapt_rescan_date_requested", "vapt_rescan_completed", "vapt_rescan_rejected", "vapt_rescan_failed", "vapt_rescan_reminder", "report_published", "client_review_completed", "vapt_verification_decided", "vapt_verification_followup_requested", "vapt_verification_review_completed", "vapt_remediation_reviewed", "vapt_closure_pending_client_due_date", "vapt_due_date_proposed", "vapt_due_date_rejected", "vapt_cycle_closed"].includes(message.event)) {
          refreshRescanSchedules();
          if (["report_published", "client_review_completed", "vapt_rescan_completed", "vapt_rescan_failed", "vapt_verification_decided", "vapt_verification_followup_requested", "vapt_verification_review_completed", "vapt_remediation_reviewed", "vapt_closure_pending_client_due_date", "vapt_due_date_proposed", "vapt_due_date_rejected", "vapt_cycle_closed"].includes(message.event)) {
            refreshReport();
          }
          // User-facing toasts
          if (!isPlatformView) {
            if (message.event === "vapt_closure_pending_client_due_date") {
              setToast({ text: "SOC approved closure. Choose the next VAPT due date to finish closing the cycle.", type: "info" });
            } else if (message.event === "vapt_due_date_rejected") {
              setToast({ text: "SOC requested a different next VAPT date. Review the reason and submit a new date.", type: "info" });
            } else if (message.event === "vapt_cycle_closed") {
              setToast({ text: "VAPT cycle closed", type: "success" });
            } else if (message.event === "vapt_verification_followup_requested") {
              setToast({ text: "SOC requested follow-up on verification findings. Review the flagged decisions and resubmit.", type: "info" });
            } else if (message.event === "report_published") {
              setToast({ text: message.file_name ? `New report published: ${message.file_name}` : "New report published", type: "success" });
            } else if (message.event === "vapt_rescan_reminder") {
              setToast({ text: message.message || "Reminder: your verification scan is scheduled for tomorrow", type: "info" });
            } else if (message.event === "vapt_rescan_completed") {
              setToast({ text: message.message || "Verification scan completed", type: "success" });
            } else if (message.event === "vapt_rescan_failed") {
              setToast({ text: "Verification scan failed — SOC has been notified", type: "error" });
            } else if (message.event === "vapt_rescan_approved") {
              setToast({ text: "Your verification scan has been approved", type: "success" });
            } else if (message.event === "vapt_rescan_date_requested") {
              setToast({ text: "SOC proposed a new scan date — review below", type: "info" });
            }
          }
        }
      } catch {
        // ignore invalid payload
      }
    };
    return () => { ws.close(); };
  }, [refreshRescanSchedules, refreshReport, importId, isPlatformView]);

  const handleDraftChange = useCallback((findingId, changes) => {
    const key = String(findingId);
    setDraftChanges((prev) => {
      const original = record?.findings?.find((f) => String(f.id) === key) || {};
      const baseStatus = original.status || "pending";
      const baseComment = original.comment || "";
      const next = {
        status: changes.status ?? baseStatus,
        comment: changes.comment ?? baseComment,
      };
      if (next.status === baseStatus && next.comment === baseComment) {
        const copy = { ...prev };
        delete copy[key];
        return copy;
      }
      return {
        ...prev,
        [key]: next,
      };
    });
  }, [record?.findings]);

  const handleSaveAll = useCallback(async () => {
    if (!record) return true;
    const entries = Object.entries(draftChanges);
    if (entries.length === 0) return true;

    setBulkSaving(true);
    setBulkSaveError("");
    try {
      const token = localStorage.getItem("token");
      if (!token) throw new Error("Authentication required.");
      let updatedRecord = record;
      for (const [findingId, draft] of entries) {
        const key = String(findingId);
        const normalizedStatus = draft.status === "solve" ? "solved" : draft.status;
        const trimmedComment = (draft.comment || "").trim();
        await updateVaptFindingStatus(updatedRecord.import_id, findingId, { status: normalizedStatus, comment: trimmedComment }, token)
          .then((response) => {
            updatedRecord = {
              ...updatedRecord,
              findings: (updatedRecord.findings || []).map((finding) => (
                String(finding.id) === key ? { ...finding, ...response.finding } : finding
              )),
            };
          });
      }
      setRecord(updatedRecord);
      setDraftChanges({});
      return true;
    } catch (err) {
      setBulkSaveError(err?.message || "Failed to save changes.");
      return false;
    } finally {
      setBulkSaving(false);
    }
  }, [draftChanges, record]);

  // ── Rescan request row actions ──
  const handleApproveReschedule = useCallback(async (scheduleId) => {
    const token = localStorage.getItem("token");
    if (!token) return;
    setRescanActionLoading((p) => ({ ...p, [scheduleId]: true }));
    setRescanActionError((p) => ({ ...p, [scheduleId]: "" }));
    try {
      await postAdminApproveReschedule(scheduleId, token);
      setRescanSchedules((prev) =>
        prev.map((s) =>
          String(s.id) === String(scheduleId)
            ? { ...s, status: "approved" }
            : s
        )
      );
      setToast({ text: "Rescan approved", type: "success" });
    } catch (err) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: err?.message || "Failed to approve." }));
    } finally {
      setRescanActionLoading((p) => ({ ...p, [scheduleId]: false }));
    }
  }, []);

  const handleVerificationDecision = useCallback(async (scheduleId, outcome, flags = []) => {
    const token = localStorage.getItem("token");
    if (!token) return false;
    setRescanActionLoading((p) => ({ ...p, [scheduleId]: true }));
    setRescanActionError((p) => ({ ...p, [scheduleId]: "" }));
    try {
      const result = await postAdminVerificationDecision(scheduleId, outcome, "", token, undefined, flags);
      setRescanSchedules((prev) => prev.map((s) => (
        String(s.id) === String(scheduleId)
          ? {
              ...s,
              ...(result.outcome === "changes_requested" ? {} : { verification_outcome: result.outcome }),
              ...(result.result_data ? { result_data: result.result_data } : {}),
            }
          : s
      )));
      if (result.lifecycle_status) {
        setRecord((prev) => prev ? { ...prev, lifecycle_status: result.lifecycle_status } : prev);
      }
      setToast({
        text: outcome === "closed"
          ? "VAPT cycle closed"
          : outcome === "changes_requested"
            ? "Verification follow-up sent to the client"
            : "Another verification is required; the client can book the next retest after submitting their review.",
        type: outcome === "closed" ? "success" : "info",
      });
      return true;
    } catch (err) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: err?.message || "Failed to record verification decision." }));
      return false;
    } finally {
      setRescanActionLoading((p) => ({ ...p, [scheduleId]: false }));
    }
  }, []);

  const handleVerificationReviewSubmitted = useCallback((scheduleId, result) => {
    setRescanSchedules((previous) => previous.map((schedule) => (
      String(schedule.id) === String(scheduleId)
        ? {
            ...schedule,
            result_data: result.result_data || {
              ...schedule.result_data,
              client_review_status: result.client_review_status,
            },
          }
        : schedule
    )));
  }, []);

  const handleRemediationReview = useCallback(async (decision) => {
    const token = localStorage.getItem("token");
    if (!token || !record) return;
    const flags = decision === "changes_requested"
      ? Object.entries(socReviewFlagDrafts)
        .filter(([, draft]) => draft.enabled)
        .map(([findingId, draft]) => ({ finding_id: findingId, note: (draft.note || "").trim() }))
      : [];
    if (decision === "changes_requested" && (!flags.length || flags.some((flag) => !flag.note))) {
      setToast({ text: "Select at least one finding and add a reason for every SOC flag.", type: "error" });
      return;
    }
    setRemediationReviewLoading(true);
    try {
      const result = await postAdminRemediationReview(record.import_id, decision, token, flags);
      setRecord((prev) => prev ? {
        ...prev,
        remediation_review_status: decision,
        lifecycle_status: result.lifecycle_status,
        findings: result.findings || prev.findings,
      } : prev);
      setSocReviewFlagDrafts({});
      setToast({
        text: decision === "approved"
          ? "Remediation accepted; client may schedule verification"
          : decision === "changes_requested"
            ? "SOC flags sent to the client for follow-up"
            : "Remediation rejected; client must continue fixing findings",
        type: decision === "approved" ? "success" : decision === "changes_requested" ? "info" : "error",
      });
    } catch (err) {
      setToast({ text: err?.message || "Failed to review remediation", type: "error" });
    } finally {
      setRemediationReviewLoading(false);
    }
  }, [record, socReviewFlagDrafts]);

  const handleSocReviewFlagDraftChange = useCallback((findingId, draft) => {
    const key = String(findingId);
    setSocReviewFlagDrafts((previous) => {
      if (!draft.enabled) {
        const next = { ...previous };
        delete next[key];
        return next;
      }
      return { ...previous, [key]: draft };
    });
  }, []);

  const handleDirectClosure = useCallback(async () => {
    if (!record) return;
    try {
      const token = localStorage.getItem("token");
      const result = await postAdminCloseWithoutVerification(record.import_id, "No findings required verification.", token);
      setRecord((prev) => prev ? { ...prev, lifecycle_status: result.lifecycle_status, next_vapt_due_at: result.next_vapt_due_at } : prev);
      setToast({ text: "SOC approved closure. The client must choose the next VAPT due date.", type: "success" });
    } catch (err) {
      setToast({ text: err?.message || "Failed to close the VAPT cycle", type: "error" });
    }
  }, [record]);

  const [clientDueDate, setClientDueDate] = useState("");
  const handleClientDueDate = useCallback(async () => {
    if (!record || !clientDueDate) return;
    const dueDateInstant = wallClockInstant(clientDueDate, browserTimezone());
    if (!dueDateInstant || dueDateInstant.getTime() <= Date.now()) {
      setToast({ text: "Choose a future next VAPT due date and time.", type: "error" });
      return;
    }
    try {
      const result = await postClientNextVaptDueDate(record.import_id, dueDateInstant.toISOString(), localStorage.getItem("token"));
      setRecord((prev) => {
        if (!prev) return prev;
        const summary = { ...(prev.summary || {}) };
        delete summary.next_vapt_due_date_rejection_reason;
        return { ...prev, lifecycle_status: result.lifecycle_status, next_vapt_due_at: result.next_vapt_due_at, summary };
      });
      setClientDueDate("");
      setToast({ text: "Next VAPT due date submitted for SOC approval", type: "success" });
    } catch (err) {
      setToast({ text: err?.message || "Failed to save the next VAPT due date", type: "error" });
    }
  }, [clientDueDate, record]);

  const handleApproveClientDueDate = useCallback(async () => {
    if (!record) return;
    setDueDateApprovalLoading(true);
    try {
      const result = await approveClientNextVaptDueDate(record.import_id, localStorage.getItem("token"));
      setRecord((prev) => prev ? {
        ...prev,
        lifecycle_status: result.lifecycle_status,
        next_vapt_due_at: result.next_vapt_due_at,
      } : prev);
      setToast({ text: "Client's next VAPT date approved", type: "success" });
    } catch (err) {
      setToast({ text: err?.message || "Failed to approve the client's next VAPT date", type: "error" });
    } finally {
      setDueDateApprovalLoading(false);
    }
  }, [record]);

  const handleRejectClientDueDate = useCallback(async () => {
    if (!record || !dueDateRejectionReason.trim()) return;
    setDueDateRejectionLoading(true);
    try {
      const result = await rejectClientNextVaptDueDate(
        record.import_id,
        dueDateRejectionReason.trim(),
        localStorage.getItem("token"),
      );
      setRecord((prev) => prev ? {
        ...prev,
        lifecycle_status: result.lifecycle_status,
        next_vapt_due_at: null,
        summary: {
          ...(prev.summary || {}),
          next_vapt_due_date_rejection_reason: result.reason,
        },
      } : prev);
      setDueDateRejectionOpen(false);
      setDueDateRejectionReason("");
      setToast({ text: "Client must submit a different next VAPT due date", type: "success" });
    } catch (err) {
      setToast({ text: err?.message || "Failed to reject the client's next VAPT due date", type: "error" });
    } finally {
      setDueDateRejectionLoading(false);
    }
  }, [dueDateRejectionReason, record]);

  const toggleNewDateForm = useCallback((scheduleId) => {
    setNewDateDraft((prev) => ({
      ...prev,
      [scheduleId]: { date: "", note: "", ...prev[scheduleId], open: !prev[scheduleId]?.open },
    }));
  }, []);

  const updateNewDateDraft = useCallback((scheduleId, field, value) => {
    setNewDateDraft((prev) => ({
      ...prev,
      [scheduleId]: { ...prev[scheduleId], [field]: value },
    }));
  }, []);

  const handleRequestNewDate = useCallback(async (scheduleId) => {
    const token = localStorage.getItem("token");
    const draft = newDateDraft[scheduleId];
    if (!token || !draft?.date) return;
    const proposedInstant = wallClockInstant(draft.date, browserTimezone());
    if (!proposedInstant || proposedInstant.getTime() <= Date.now()) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: "Choose a future date and time." }));
      return;
    }
    setRescanActionLoading((p) => ({ ...p, [scheduleId]: true }));
    setRescanActionError((p) => ({ ...p, [scheduleId]: "" }));
    try {
      const proposedAt = proposedInstant.toISOString();
      const updated = await postAdminRequestNewDate(scheduleId, { proposed_at: proposedAt, note: draft.note || "" }, token);
      setRescanSchedules((prev) =>
        prev.map((s) =>
          String(s.id) === String(scheduleId)
            ? {
              ...s,
              status: "requested",
              date_proposed_by: updated.date_proposed_by,
              date_proposal_status: updated.date_proposal_status,
              scheduled_at: updated.proposed_at,
              note: updated.note || s.note,
            }
            : s
        )
      );
      setNewDateDraft((prev) => ({ ...prev, [scheduleId]: { date: "", note: "", open: false } }));
      setToast({ text: "New date requested", type: "success" });
    } catch (err) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: err?.message || "Failed to request new date." }));
    } finally {
      setRescanActionLoading((p) => ({ ...p, [scheduleId]: false }));
    }
  }, [newDateDraft]);

  const handleClientRequestNewDate = useCallback(async (scheduleId) => {
    const token = localStorage.getItem("token");
    const draft = newDateDraft[scheduleId];
    if (!token || !draft?.date || !record?.import_id) return;
    const proposedInstant = wallClockInstant(draft.date, browserTimezone());
    if (!proposedInstant || proposedInstant.getTime() <= Date.now()) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: "Choose a future date and time." }));
      return;
    }
    setRescanActionLoading((p) => ({ ...p, [scheduleId]: true }));
    setRescanActionError((p) => ({ ...p, [scheduleId]: "" }));
    try {
      const proposedAt = proposedInstant.toISOString();
      const updated = await requestRescanDateChange(record.import_id, scheduleId, { proposed_at: proposedAt, note: draft.note || "" }, token);
      setRescanSchedules((prev) =>
        prev.map((s) =>
          String(s.id) === String(scheduleId)
            ? {
              ...s,
              status: "requested",
              date_proposed_by: updated.date_proposed_by,
              date_proposal_status: updated.date_proposal_status,
              scheduled_at: updated.proposed_at,
              note: updated.note || s.note,
            }
            : s
        )
      );
      setNewDateDraft((prev) => ({ ...prev, [scheduleId]: { date: "", note: "", open: false } }));
      setToast({ text: "New date proposed to SOC", type: "success" });
    } catch (err) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: err?.message || "Failed to propose new date." }));
    } finally {
      setRescanActionLoading((p) => ({ ...p, [scheduleId]: false }));
    }
  }, [newDateDraft, record]);

  // ── User accept/reject proposed dates ──
  const handleAcceptDate = useCallback(async (scheduleId) => {
    const token = localStorage.getItem("token");
    if (!token) return;
    setRescanActionLoading((p) => ({ ...p, [scheduleId]: true }));
    setRescanActionError((p) => ({ ...p, [scheduleId]: "" }));
    try {
      await acceptRescanDate(record?.import_id, scheduleId, token);
      setRescanSchedules((prev) =>
        prev.map((s) =>
          String(s.id) === String(scheduleId)
            ? { ...s, status: "approved" }
            : s
        )
      );
      setToast({ text: "Date accepted — SOC can upload the manual verification when the retest is complete", type: "success" });
    } catch (err) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: err?.message || "Failed to accept." }));
    } finally {
      setRescanActionLoading((p) => ({ ...p, [scheduleId]: false }));
    }
  }, [record]);

  const handleRejectDate = useCallback(async (scheduleId) => {
    const token = localStorage.getItem("token");
    if (!token) return;
    setRescanActionLoading((p) => ({ ...p, [scheduleId]: true }));
    setRescanActionError((p) => ({ ...p, [scheduleId]: "" }));
    try {
      const updated = await rejectRescanDate(record?.import_id, scheduleId, token);
      setRescanSchedules((prev) =>
        prev.map((s) => String(s.id) === String(scheduleId)
          ? { ...s, date_proposal_status: updated.date_proposal_status }
          : s)
      );
      setToast({ text: "Date rejected — SOC can propose another time", type: "success" });
    } catch (err) {
      setRescanActionError((p) => ({ ...p, [scheduleId]: err?.message || "Failed to reject." }));
    } finally {
      setRescanActionLoading((p) => ({ ...p, [scheduleId]: false }));
    }
  }, [record]);



  const categories = useMemo(() => {
    if (!record) return [];
    return Object.entries(record.category_distribution || {})
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);
  }, [record]);

  const statusCounts = useMemo(
    () => getVaptFindingStatusCounts(record?.findings || [], draftChanges),
    [record, draftChanges],
  );

  const filteredFindings = useMemo(() => {
    if (!record) return [];
    const q = search.trim().toLowerCase();
    const ipValue = ipFilter.trim().toLowerCase();
    return (record.findings || []).filter((f) => {
      if (sevFilter && (f.severity_label || "").toLowerCase() !== sevFilter) return false;
      if (catFilter && (f.category || "").toLowerCase() !== catFilter.toLowerCase()) return false;
      if (statusFilter && getEffectiveFindingStatus(f, draftChanges) !== statusFilter) return false;
      if (ipValue) {
        const hosts = (f.affected_hosts || []).join(" ").toLowerCase();
        const hostField = (f.host || "").toLowerCase();
        if (!hosts.includes(ipValue) && !hostField.includes(ipValue)) return false;
      }
      if (!q) return true;
      const hay = [
        f.title, f.description, f.solution, f.evidence,
        (f.affected_hosts || []).join(" "),
        (f.affected_assets || []).map((asset) => [
          asset.host, asset.mac_address, asset.hostname, asset.operating_system,
        ].join(" ")).join(" "),
        (f.cves || []).join(" "),
        (f.protocols || []).join(" "),
        (f.ports || []).join(" "),
        f.category,
      ].join(" ").toLowerCase();
      return hay.includes(q);
    });
  }, [record, search, ipFilter, sevFilter, statusFilter, catFilter, draftChanges]);

  const findingsPerPage = 25;
  const findingsPageCount = Math.max(1, Math.ceil(filteredFindings.length / findingsPerPage));
  const visibleFindingsPage = Math.min(findingsPage, findingsPageCount);
  const visibleFindings = filteredFindings.slice(
    (visibleFindingsPage - 1) * findingsPerPage,
    visibleFindingsPage * findingsPerPage,
  );

  useEffect(() => {
    setFindingsPage(1);
  }, [search, ipFilter, sevFilter, statusFilter, catFilter]);

  const hasInvalidDraft = useMemo(() => Object.values(draftChanges).some((draft) => {
    const status = (draft.status || "").toLowerCase();
    return (status === "ignore" || status === "false_positive") && !(draft.comment || "").trim();
  }) || (record?.findings || []).some((finding) => {
    const draft = draftChanges[String(finding.id)];
    const status = (draft?.status ?? finding.status ?? "pending").toLowerCase();
    const comment = draft?.comment ?? finding.comment ?? "";
    return (status === "ignore" || status === "false_positive") && !comment.trim();
  }), [draftChanges, record]);

  const hasPendingFindings = useMemo(() => {
    if (!record) return false;
    return (record.findings || []).some((finding) => {
      const draft = draftChanges[String(finding.id)];
      const status = (draft?.status ?? finding.status ?? "pending").toLowerCase();
      return requiresFindingTriage(finding) && status === "pending";
    });
  }, [record, draftChanges]);
  const canSubmitClientReview = !isPlatformView && (
    record?.status !== "client_completed"
    || ["changes_requested", "rejected"].includes(record?.remediation_review_status)
  );
  const hasOpenSocReviewFlags = (record?.findings || []).some((finding) =>
    hasOpenSocReviewFlag(finding),
  );
  const hasSelectedSocFlags = Object.values(socReviewFlagDrafts).some((draft) => draft.enabled);
  const hasInvalidSocFlags = Object.values(socReviewFlagDrafts).some(
    (draft) => draft.enabled && !String(draft.note || "").trim(),
  );

  const handleSubmitReport = useCallback(async () => {
    if (!record) return;
    if (hasInvalidDraft) {
      setSubmitError("Please add required comments for Ignore / False positive before submitting.");
      return;
    }
    if (hasPendingFindings) {
      setSubmitError("Critical, High, and Medium findings must be marked Solved, Ignore, or False positive before submitting.");
      return;
    }

    setSubmitStatus("loading");
    setSubmitError("");
    try {
      const token = localStorage.getItem("token");
      if (!token) throw new Error("Authentication required.");
      const saved = await handleSaveAll();
      if (!saved) throw new Error("Unable to save status updates before submitting.");
      await submitVaptImport(record.import_id, token);
      setSubmitStatus("completed");
      setRecord((prev) => prev ? {
        ...prev,
        status: "client_completed",
        remediation_review_status: "pending_soc_review",
        lifecycle_status: "awaiting_soc_remediation_acceptance",
      } : prev);
      setToast({
        text: record.remediation_review_status === "changes_requested"
          ? "Your updates were resubmitted to SOC for review."
          : "Report submitted successfully, contact SOC team for next scan.",
        type: "success",
      });
    } catch (err) {
      setSubmitError(err?.message || "Failed to submit report.");
      setSubmitStatus("");
    }
  }, [record, handleSaveAll, hasInvalidDraft, hasPendingFindings]);

  useEffect(() => {
    if (!toast?.text) return;
    const id = setTimeout(() => setToast(null), 4500);
    return () => clearTimeout(id);
  }, [toast]);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center text-slate-900 dark:text-slate-100">
        <div className="flex flex-col items-center gap-3">
            <span className="material-symbols-outlined animate-spin text-4xl text-purple-600" style={{ animationDuration: "1.6s" }}>
              progress_activity
            </span>
            <p className="text-xs font-bold uppercase tracking-widest text-slate-500">Loading report…</p>
          </div>
        </div>
    );
  }

  if (error || !record) {
    return (
      <div className="flex min-h-screen items-center justify-center p-6 text-slate-900 dark:text-slate-100">
        <div className="w-full max-w-md rounded-2xl border border-red-200 bg-white p-8 text-center shadow-sm dark:border-red-900 dark:bg-slate-900">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-full bg-red-50 text-red-500 dark:bg-red-950/40 dark:text-red-400">
            <AlertCircle size={26} />
          </div>
          <h2 className="text-lg font-bold">Report unavailable</h2>
          <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">{error || "This import could not be found."}</p>
          <Link to={libraryPath} className="mt-5 inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2.5 text-sm font-semibold text-slate-600 transition hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800">
            <ArrowLeft size={15} /> Back to library
          </Link>
        </div>
      </div>
    );
  }

  const dist = record.severity_distribution || {};
  const summary = record.summary || {};
  const totalReal = record.total_findings ?? 0;
  const riskMeta = riskTone(record.risk_score);
  const closureSchedule = rescanSchedules.find((schedule) => ["completed", "completed_with_errors", "failed"].includes(schedule.status));
  const closureBlockReason = getClosureBlockReason(record, closureSchedule);
  const verificationReopened = rescanSchedules[0]?.verification_outcome === "reopened";

  return (
    <div className="min-h-screen text-slate-900 dark:text-slate-100">
      <div className="mx-auto max-w-[1400px] px-4 py-8 sm:px-6 lg:px-10">
        {reportRefreshError && (
          <div role="alert" className="mb-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-200">
            {reportRefreshError} The report will be checked again automatically.
          </div>
        )}
        {toast?.text && (
          <div
            role="status"
            className={`fixed right-4 top-4 z-[100] max-w-sm rounded-xl border px-4 py-3 text-sm font-medium shadow-lg ${
              toast.type === "error"
                ? "border-red-200 bg-red-50 text-red-800"
                : "border-emerald-200 bg-emerald-50 text-emerald-800"
            }`}
          >
            {toast.text}
          </div>
        )}

        {/* ── Header ──
             Split into two independent rows: (1) identity + page-level actions,
             (2) stat cards. Prevents the title block and the action buttons
             from fighting for space / overlapping on narrow screens. */}
        <div className="mb-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex min-w-0 items-start gap-3">
              <Link
                to={libraryPath}
                className="flex h-10 w-10 flex-shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-white text-slate-500 shadow-sm transition hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400 dark:hover:border-purple-700 dark:hover:text-purple-400"
                title="Back to library"
              >
                <ArrowLeft size={18} />
              </Link>
              <div className="min-w-0">
                <div className="mb-1 flex flex-wrap items-center gap-2">
                  <span className="text-[11px] font-black uppercase tracking-[0.28em] text-purple-700 dark:text-purple-400">
                    VAPT Report
                  </span>
                  <span className="rounded-md border border-slate-200 px-2.5 py-1 text-[10px] font-bold text-slate-500 dark:border-slate-700 dark:text-slate-400">
                    {formatLabel(record)}
                  </span>
                  {record.status === "client_completed" && (
                    <span className="rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-[11px] font-semibold text-emerald-700 dark:border-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300">
                      Client Completed
                    </span>
                  )}

                </div>
                <h1
                  className="max-w-[70vw] truncate text-2xl font-extrabold tracking-tight sm:max-w-xl sm:text-3xl"
                  title={record.file_name}
                >
                  {record.file_name}
                </h1>
              </div>
            </div>

            {/* Page-level actions — grouped on the right, wraps under the
                title on narrow screens instead of overlapping it. */}
            <div className="flex flex-shrink-0 flex-wrap items-center gap-2">
              {!isPlatformView && (
                <button type="button" onClick={() => downloadVaptClosureBundle(record.import_id, localStorage.getItem("token")).catch((err) => setToast({ text: err?.message || "Failed to download closure bundle", type: "error" }))} className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-sm font-semibold text-slate-600 shadow-sm hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
                  <Download size={15} /> Closure bundle
                </button>
              )}
              <button
                type="button"
                onClick={async () => {
                  try {
                    const token = localStorage.getItem("token");
                    if (isPlatformView) {
                      await downloadVaptReportAdminExcel(record.import_id, token);
                    } else {
                      await downloadVaptReportExcel(record.import_id, token);
                    }
                  } catch (err) {
                    setToast({ text: err?.message || "Failed to download Excel report", type: "error" });
                  }
                }}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-sm font-semibold text-slate-600 shadow-sm hover:border-emerald-300 hover:text-emerald-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-emerald-700 dark:hover:text-emerald-400"
              >
                <Download size={15} /> Export to Excel
              </button>
              {record.lifecycle_status === "revalidation_required" && !isPlatformView && !rescanSchedules.some(s => ["scheduled", "approved", "requested"].includes(s.status)) && (
                <button
                  type="button"
                  onClick={() => setShowRescanModal(true)}
                  className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-sm font-semibold text-slate-600 shadow-sm transition hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-purple-700 dark:hover:text-purple-400"
                >
                  Schedule verification scan
                </button>
              )}
              {isPlatformView && record.lifecycle_status !== "closed" && record.status === "client_completed" && record.remediation_review_status === "approved" && !rescanSchedules.some(s => ["scheduled", "approved", "requested"].includes(s.status)) && (
                <button
                  type="button"
                  onClick={() => setShowRescanModal(true)}
                  className="rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-sm font-semibold text-slate-600 shadow-sm transition hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-purple-700 dark:hover:text-purple-400"
                >
                  Schedule verification scan
                </button>
              )}
              {isPlatformView && (
                <button
                  type="button"
                  onClick={async () => {
                    if (!confirm("Delete this import permanently? This cannot be undone.")) return;
                    try {
                      const token = localStorage.getItem("token");
                      const deleteFn = isPlatformView ? deleteVaptImportAdmin : deleteVaptImport;
                      await deleteFn(record.import_id, token);
                      setToast({ text: "Import deleted", type: "success" });
                      navigate(libraryPath);
                    } catch (err) {
                      setToast({ text: err?.message || "Failed to delete import", type: "error" });
                    }
                  }}
                  className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2 text-sm font-semibold text-red-700 shadow-sm transition hover:bg-red-100 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300"
                >
                  Delete import
                </button>
              )}
            </div>
          </div>

          <NotificationPanel record={record} schedules={rescanSchedules} isPlatformView={isPlatformView} />

          {isPlatformView && Array.isArray(summary.source_files) && summary.source_files.length > 0 && (
            <section className="mb-6 rounded-2xl border border-sky-200 bg-sky-50/70 p-5 dark:border-sky-900 dark:bg-sky-950/20">
              <h2 className="text-sm font-bold text-sky-900 dark:text-sky-200">
                One combined report from {summary.source_files.length} scanner file{summary.source_files.length === 1 ? "" : "s"}
              </h2>
              <p className="mt-1 text-xs text-sky-800/80 dark:text-sky-300/80">
                Findings from all uploaded files are included below. Host IPs from the scanner exports remain attached to their findings.
              </p>
              <ul className="mt-3 flex flex-wrap gap-2">
                {summary.source_files.map((fileName) => (
                  <li key={fileName} className="max-w-full truncate rounded-lg border border-sky-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 dark:border-sky-900 dark:bg-slate-900 dark:text-slate-300" title={fileName}>
                    {fileName}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <div className="rounded-2xl border border-slate-200 bg-white px-5 py-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <p className="text-xs font-black uppercase tracking-[0.24em] text-slate-400">VAPT cycle {record.cycle_number || 1}</p>
            <p className="mt-1 text-sm font-semibold text-slate-800 dark:text-slate-200">
              {LIFECYCLE_LABEL[record.lifecycle_status] || "VAPT cycle in progress"}
            </p>
            {!isPlatformView && record.remediation_review_status === "approved" && record.lifecycle_status === "revalidation_required" && (
              <p className="mt-2 text-sm font-semibold text-emerald-700 dark:text-emerald-400">
                {verificationReopened
                  ? "SOC requested another verification. Your review is submitted; choose a future date and time to book the next retest."
                  : "SOC accepted your remediation. Choose a future date and time to schedule the verification scan."}
              </p>
            )}
            {!isPlatformView && verificationReopened && record.lifecycle_status === "remediation_required" && (
              <p className="mt-2 text-sm font-semibold text-amber-700 dark:text-amber-400">
                Review the findings that remain in the verification report and submit your decisions. Then you can book another retest; the initial SOC remediation approval will not need to be repeated.
              </p>
            )}
            {!isPlatformView && record.remediation_review_status === "rejected" && record.lifecycle_status === "remediation_required" && (
              <p className="mt-2 text-sm font-semibold text-amber-700 dark:text-amber-400">
                SOC requested more remediation before a verification scan can be scheduled.
              </p>
            )}
            {!isPlatformView && record.remediation_review_status === "changes_requested" && (
              <p className="mt-2 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-200">
                SOC flagged specific Ignore / False positive decisions. Review the reasons in the findings, update each flagged decision or its note, save, then resubmit to SOC.
              </p>
            )}
            {record.next_vapt_due_at && record.lifecycle_status === "closed" && (
              <p className="mt-2 text-sm text-emerald-700 dark:text-emerald-400">
                Next VAPT assessment: <strong>{fmtDate(record.next_vapt_due_at)}</strong>
              </p>
            )}
            {!isPlatformView && record.lifecycle_status === "closure_pending_client_due_date" && (
              <div className="mt-3 rounded-xl border border-sky-200 bg-sky-50 p-4 dark:border-sky-900 dark:bg-sky-950/30">
                <p className="text-sm font-bold text-sky-800 dark:text-sky-200">SOC approved closure</p>
                <p className="mt-1 text-sm text-sky-700 dark:text-sky-300">Choose the next VAPT due date and time to complete closure.</p>
                {record.summary?.next_vapt_due_date_rejection_reason && (
                  <p className="mt-3 rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
                    <strong>SOC requested a different date:</strong> {record.summary.next_vapt_due_date_rejection_reason}
                  </p>
                )}
                <div className="mt-3 flex flex-wrap items-end gap-3">
                  <label className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                    Next VAPT due date/time
                    <input type="datetime-local" min={minimumDateTimeLocal(browserTimezone())} value={clientDueDate} onChange={(e) => setClientDueDate(e.target.value)} className="mt-1 block rounded-lg border border-sky-200 bg-white px-3 py-2 text-sm text-slate-900 dark:border-sky-800 dark:bg-slate-900 dark:text-slate-100" />
                  </label>
                  <button type="button" onClick={handleClientDueDate} disabled={!clientDueDate} className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50">Complete closure</button>
                </div>
              </div>
            )}
            {isPlatformView && record.status === "client_completed" && !(record.findings || []).some((finding) => (finding.status || "") === "solved") && !rescanSchedules.length && (
              <div className="mt-3">
                <button type="button" onClick={handleDirectClosure} disabled={Boolean(closureBlockReason)} title={closureBlockReason || "Close without verification"} className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50">Close without verification</button>
                {closureBlockReason && <p className="mt-2 text-xs font-semibold text-red-600 dark:text-red-400">{closureBlockReason}</p>}
              </div>
            )}
          </div>

          {/* Stat cards — own full-width row, no longer squeezed inside the
              title flex container. */}
          <div>
            <div className="mb-3 flex items-center gap-2">
              <span className="h-2 w-2 rounded-full" style={{ backgroundColor: riskMeta.gauge }} />
              <span className={`text-xs font-black uppercase tracking-[0.24em] ${riskMeta.text}`}>
                Overall severity — {severityMeta(record.severity).label}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              {[
                { label: "Findings reported", value: totalReal, icon: <Layers size={16} />, color: "bg-purple-50 text-purple-600 dark:bg-purple-950/40 dark:text-purple-400" },
                { label: "Unique hosts", value: record.unique_hosts ?? 0, icon: <Globe size={16} />, color: "bg-sky-50 text-sky-600 dark:bg-sky-950/40 dark:text-sky-400" },
                { label: "Raw entries parsed", value: summary.raw_findings_parsed ?? 0, icon: <Database size={16} />, color: "bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400" },
                { label: "Empty rows excluded", value: summary.excluded_empty_rows ?? 0, icon: <Info size={16} />, color: "bg-amber-50 text-amber-600 dark:bg-amber-950/40 dark:text-amber-400" },
              ].map(({ label, value, icon, color }) => (
                <div key={label} className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
                  <div className={`mb-2 inline-flex h-9 w-9 items-center justify-center rounded-xl ${color}`}>
                    {icon}
                  </div>
                  <p className="text-2xl font-extrabold leading-none">{value}</p>
                  <p className="mt-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">{label}</p>
                </div>
              ))}
            </div>
            {(!(record.lifecycle_status === "closed" && record.next_vapt_due_at) && ((record.next_vapt_due_at && ["closure_pending_soc_due_date", "closed"].includes(record.lifecycle_status)) || !isPlatformView || rescanSchedules.some((schedule) => ["scheduled", "approved", "requested"].includes(schedule.status)))) && <div className="mt-4 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <p className="text-xs font-black uppercase tracking-[0.28em] text-slate-400 dark:text-slate-500">
                    {record.next_vapt_due_at && ["closure_pending_soc_due_date", "closed"].includes(record.lifecycle_status) ? "Next VAPT assessment" : "Next rescan"}
                  </p>
                  <p className="mt-2 text-lg font-extrabold text-slate-900 dark:text-slate-100">
                    {record.next_vapt_due_at && ["closure_pending_soc_due_date", "closed"].includes(record.lifecycle_status)
                      ? fmtDate(record.next_vapt_due_at)
                      : rescanSchedules.length > 0 ? fmtDate(rescanSchedules[0].scheduled_at) : "No rescan scheduled"}
                  </p>
                  {record.lifecycle_status === "closure_pending_soc_due_date" && record.next_vapt_due_at ? (
                    <p className="mt-1 text-xs font-semibold text-amber-600 dark:text-amber-400">Client-proposed date — waiting for SOC approval</p>
                  ) : record.lifecycle_status === "closed" && record.next_vapt_due_at ? (
                    <p className="mt-1 text-xs font-semibold text-emerald-600 dark:text-emerald-400">Next VAPT assessment date approved by SOC</p>
                  ) : rescanSchedules.length > 0 && rescanSchedules[0].status === "requested" && !isPlatformView && (
                    <p className="mt-1 text-xs font-semibold text-amber-600 dark:text-amber-400">
                      {rescanSchedules[0].date_proposal_status === "rejected"
                        ? "You rejected SOC's date — waiting for another proposal"
                        : rescanSchedules[0].date_proposed_by === "client"
                          ? "Your counter-proposal is waiting for SOC"
                          : "SOC proposed a new date — review or counter-propose below"}
                    </p>
                  )}
                  {!(record.next_vapt_due_at && ["closure_pending_soc_due_date", "closed"].includes(record.lifecycle_status)) && rescanSchedules.length > 0 && ["completed", "completed_with_errors", "failed"].includes(rescanSchedules[0].status) && (
                    <p className={`mt-1 text-xs font-semibold ${rescanSchedules[0].status === "failed" || rescanSchedules[0].status === "completed_with_errors" ? "text-amber-600 dark:text-amber-400" : "text-emerald-600 dark:text-emerald-400"}`}>{rescanSchedules[0].status === "failed" ? "Verification upload failed" : rescanSchedules[0].status === "completed_with_errors" ? "Completed with remaining findings" : "Verification upload completed"}</p>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  {/* User: accept/reject proposed dates */}
                  {!(record.lifecycle_status === "closed" && record.next_vapt_due_at) && !isPlatformView && rescanSchedules.length > 0 && rescanSchedules[0].status === "requested" && rescanSchedules[0].date_proposed_by === "soc" && rescanSchedules[0].date_proposal_status === "pending" && (
                    <>
                      <button
                        type="button"
                        onClick={() => handleAcceptDate(rescanSchedules[0].id)}
                        disabled={rescanActionLoading[rescanSchedules[0].id]}
                        className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-emerald-700 disabled:opacity-50"
                      >
                        <CheckCircle2 size={15} />
                        Accept date
                      </button>
                      <button
                        type="button"
                        onClick={() => handleRejectDate(rescanSchedules[0].id)}
                        disabled={rescanActionLoading[rescanSchedules[0].id]}
                        className="inline-flex items-center gap-2 rounded-xl border border-red-300 bg-red-50 px-4 py-2 text-sm font-semibold text-red-700 transition hover:bg-red-100 disabled:opacity-50 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400 dark:hover:bg-red-950/60"
                      >
                        Reject
                      </button>
                    </>
                  )}
                  {!(record.lifecycle_status === "closed" && record.next_vapt_due_at) && !isPlatformView && rescanSchedules.length > 0 && (rescanSchedules[0].status === "scheduled" || (rescanSchedules[0].status === "requested" && rescanSchedules[0].date_proposed_by === "soc" && rescanSchedules[0].date_proposal_status === "pending")) && (
                    <button
                      type="button"
                      onClick={() => toggleNewDateForm(rescanSchedules[0].id)}
                      className="inline-flex items-center gap-2 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2 text-sm font-semibold text-amber-700 transition hover:bg-amber-100 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-400 dark:hover:bg-amber-950/60"
                    >
                      <Clock size={15} />
                      Counter-propose date
                    </button>
                  )}
                  {/* SOC: schedule next scan */}
                  {isPlatformView && record.lifecycle_status === "closure_pending_soc_due_date" && record.next_vapt_due_at && (
                    <div className="flex flex-col items-start gap-2">
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={handleApproveClientDueDate}
                          disabled={dueDateApprovalLoading || dueDateRejectionLoading}
                          className="inline-flex items-center rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-emerald-700 disabled:cursor-wait disabled:opacity-60"
                        >
                          {dueDateApprovalLoading ? "Approving…" : "Approve client date"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setDueDateRejectionOpen((open) => !open)}
                          disabled={dueDateApprovalLoading || dueDateRejectionLoading}
                          className="inline-flex items-center rounded-xl border border-red-300 bg-red-50 px-4 py-2 text-sm font-semibold text-red-700 transition hover:bg-red-100 disabled:opacity-60 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400"
                        >
                          Reject with reason
                        </button>
                      </div>
                      {dueDateRejectionOpen && (
                        <div className="w-full max-w-md space-y-2">
                          <label className="block text-xs font-semibold text-slate-600 dark:text-slate-300">
                            Reason for requesting a different date
                            <textarea
                              value={dueDateRejectionReason}
                              onChange={(event) => setDueDateRejectionReason(event.target.value)}
                              rows={3}
                              className="mt-1 block w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 outline-none focus:border-red-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                            />
                          </label>
                          <button
                            type="button"
                            onClick={handleRejectClientDueDate}
                            disabled={dueDateRejectionLoading || !dueDateRejectionReason.trim()}
                            className="rounded-lg bg-red-600 px-3 py-2 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            {dueDateRejectionLoading ? "Rejecting…" : "Send rejection"}
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                  {isPlatformView && record.status === "client_completed" && record.lifecycle_status === "revalidation_required" && !rescanSchedules.some(s => ["scheduled", "approved", "requested"].includes(s.status)) && (
                    <button
                      type="button"
                      onClick={() => setShowRescanModal(true)}
                      className="inline-flex items-center rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-700"
                    >
                      Schedule next scan
                    </button>
                  )}
                  {!isPlatformView && !record.next_vapt_due_at && record.lifecycle_status === "revalidation_required" && !rescanSchedules.some(s => ["scheduled", "approved", "requested"].includes(s.status)) && (
                    <button
                      type="button"
                      onClick={() => setShowRescanModal(true)}
                      className="inline-flex items-center rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-700"
                    >
                      Schedule verification scan
                    </button>
                  )}
                </div>
              </div>
              <p className="mt-3 text-sm text-slate-600 dark:text-slate-400">
                {record.lifecycle_status === "closure_pending_soc_due_date" && record.next_vapt_due_at
                  ? "Your proposed next VAPT assessment date is waiting for SOC approval."
                  : record.lifecycle_status === "closed" && record.next_vapt_due_at
                  ? "The next VAPT assessment date has been approved by SOC."
                  : rescanSchedules.length > 0
                  ? rescanSchedules[0].status === "requested"
                    ? rescanSchedules[0].date_proposal_status === "rejected"
                      ? "You rejected the proposed time. SOC will propose another date."
                      : rescanSchedules[0].date_proposed_by === "client"
                        ? "Your counter-proposed date is waiting for SOC approval."
                        : "SOC proposed a date. You can accept it, reject it, or counter-propose another time."
                    : ["completed", "completed_with_errors", "failed"].includes(rescanSchedules[0].status)
                      ? rescanSchedules[0].status === "failed" ? "The manual verification upload could not confirm a fix. SOC must review the result before closing the cycle." : rescanSchedules[0].status === "completed_with_errors" ? "Some previously solved findings remain. SOC must review the result before closing the cycle." : "The manual verification upload has been completed."
                      : "SOC has scheduled the next verification scan for this report."
                  : "No next rescan has been scheduled yet."
                }
              </p>
              {!isPlatformView && newDateDraft[rescanSchedules[0]?.id]?.open && (
                <div className="mt-3 rounded-2xl border border-amber-200 bg-amber-50 p-4 dark:border-amber-900 dark:bg-amber-950/30">
                  <p className="mb-2 text-xs font-black uppercase tracking-[0.22em] text-amber-700 dark:text-amber-300">Propose a different date</p>
                  <div className="grid gap-3 sm:grid-cols-[220px_1fr_auto] sm:items-end">
                    <div>
                      <label className="mb-1 block text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-500 dark:text-slate-400">New date</label>
                      <input
                        type="datetime-local"
                        min={minimumDateTimeLocal(browserTimezone())}
                        value={newDateDraft[rescanSchedules[0].id]?.date || ""}
                        onChange={(e) => updateNewDateDraft(rescanSchedules[0].id, "date", e.target.value)}
                        className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2.5 text-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-500 dark:text-slate-400">Note</label>
                      <input
                        type="text"
                        placeholder="Optional reason"
                        value={newDateDraft[rescanSchedules[0].id]?.note || ""}
                        onChange={(e) => updateNewDateDraft(rescanSchedules[0].id, "note", e.target.value)}
                        className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2.5 text-sm outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
                      />
                    </div>
                    <button
                      type="button"
                      onClick={() => handleClientRequestNewDate(rescanSchedules[0].id)}
                      disabled={rescanActionLoading[rescanSchedules[0].id] || !newDateDraft[rescanSchedules[0].id]?.date}
                      className="inline-flex items-center justify-center rounded-xl bg-amber-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-amber-700 disabled:opacity-50"
                    >
                      Send to SOC
                    </button>
                  </div>
                </div>
              )}
              {rescanSchedules.length > 0 && rescanSchedules[0].note && (
                <p className="mt-3 rounded-2xl bg-slate-100 px-4 py-3 text-sm text-slate-700 dark:bg-slate-800 dark:text-slate-300">Note: {rescanSchedules[0].note}</p>
              )}
              {rescanActionError[rescanSchedules[0]?.id] && (
                <div className="mt-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-400">
                  {rescanActionError[rescanSchedules[0].id]}
                </div>
              )}
            </div>}
            <p className="mt-4 flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
              <ShieldAlert size={13} />
              Informational findings are excluded automatically so the report focuses on real vulnerabilities.
            </p>
            {canSubmitClientReview && (
              <div className="mt-4 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={handleSubmitReport}
                  disabled={submitStatus === "loading" || bulkSaving || hasInvalidDraft || hasPendingFindings}
                  className="rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {submitStatus === "loading"
                    ? "Submitting…"
                    : record.remediation_review_status === "changes_requested" || record.remediation_review_status === "rejected"
                      ? "Resubmit to SOC Analyst"
                      : "Submit to SOC Analyst"}
                </button>
                {hasPendingFindings && (
                  <p className="text-sm text-amber-600 dark:text-amber-400">
                    Finish triaging all findings before submitting.
                  </p>
                )}
              </div>
            )}
          </div>
        </div>

        {/* ── Rescan requests (platform / admin view) ── */}
        {isPlatformView && (
          <RescanRequestsPanel
            schedules={rescanSchedules}
            loading={rescanLoading}
            closureBlockReason={closureBlockReason}
            onApprove={handleApproveReschedule}
            onDecision={handleVerificationDecision}
            onToggleNewDate={toggleNewDateForm}
            onUpdateDraft={updateNewDateDraft}
            onSubmitNewDate={handleRequestNewDate}
            drafts={newDateDraft}
            actionLoading={rescanActionLoading}
            actionError={rescanActionError}
          />
        )}

        {/* ── Rescan timeline (multiple rescans) ── */}
        {isPlatformView && <RescanTimeline schedules={rescanSchedules} record={record} isPlatformView={isPlatformView} />}

        {/* ── Report view switcher ── */}
        <ReportSwitcherTabs
          selectedReport={selectedReport}
          onSelect={setSelectedReport}
          initialCount={(record.findings || []).length}
          verificationSchedules={rescanSchedules.filter((s) => ["completed", "completed_with_errors", "failed"].includes(s.status) && s.result_data)}
          record={record}
        />

        {/* ── Initial Report view ── */}
        {selectedReport === "initial" && (
          <>
            {/* ── Filters ── */}
            <div className="mb-6 grid gap-4 lg:grid-cols-[1fr_320px]">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <p className="mb-3 text-xs font-black uppercase tracking-wider text-slate-400">
              Severity distribution — click a bar to filter
            </p>
            <div className="space-y-2.5">
              {SEVERITY_ORDER.map((sev) => {
                const count = dist[sev] || 0;
                const meta = severityMeta(sev);
                const pct = totalReal ? Math.round((100 * count) / totalReal) : 0;
                const active = sevFilter === sev;
                return (
                  <button
                    key={sev}
                    type="button"
                    disabled={count === 0}
                    onClick={() => setSevFilter(active ? null : sev)}
                    className={`group flex w-full items-center gap-3 rounded-xl px-3 py-2 text-left transition active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-50 ${active ? "bg-slate-100 ring-1 ring-purple-300 dark:bg-slate-800 dark:ring-purple-700" : "hover:bg-slate-50 dark:hover:bg-slate-800/50"}`}
                  >
                    <span className={`w-16 shrink-0 text-xs font-bold ${meta.text}`}>{meta.label}</span>
                    <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                      <div
                        className={`h-full rounded-full ${meta.bar} transition-all duration-700 ${active ? "opacity-100" : "group-hover:opacity-90"}`}
                        style={{ width: `${Math.max(pct, count > 0 ? 4 : 0)}%` }}
                      />
                    </div>
                    <span className="w-12 shrink-0 text-right text-xs font-bold text-slate-700 dark:text-slate-300">{count}</span>
                    {active && <FilterX size={13} className="shrink-0 text-purple-600 dark:text-purple-400" />}
                  </button>
                );
              })}
            </div>
            {categories.length > 0 && (
              <div className="mt-4 border-t border-slate-100 pt-4 dark:border-slate-800">
                <p className="mb-2.5 text-xs font-black uppercase tracking-wider text-slate-400">Categories</p>
                <div className="flex flex-wrap gap-1.5">
                  {categories.map((c) => (
                    <CategoryChip
                      key={c.name}
                      category={`${c.name} (${c.count})`}
                      active={catFilter === c.name}
                      onClick={() => setCatFilter(catFilter === c.name ? null : c.name)}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <p className="mb-3 text-xs font-black uppercase tracking-wider text-slate-400">Search findings</p>
            <div className="relative">
              <Search size={16} className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Title, CVE, host, description…"
                className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2.5 pl-10 pr-3 text-sm text-slate-800 outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
              />
            </div>
            <div className="mt-4">
              <label className="mb-2 block text-xs font-bold uppercase tracking-[0.24em] text-slate-400 dark:text-slate-500">Filter by IP / host</label>
              <input
                type="text"
                value={ipFilter}
                onChange={(e) => setIpFilter(e.target.value)}
                placeholder="Enter IP or hostname"
                className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2.5 text-sm text-slate-800 outline-none transition focus:border-purple-400 focus:ring-2 focus:ring-purple-200 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-purple-500 dark:focus:ring-purple-900/40"
              />
            </div>
            <div className="mt-4 space-y-2 text-xs text-slate-500 dark:text-slate-400">
              <p className="flex items-center gap-2">
                <span className={`h-1.5 w-1.5 rounded-full ${riskMeta.dot}`} />
                Showing <b>{filteredFindings.length}</b> of {totalReal} findings
              </p>
              <p className="flex items-center gap-2">
                <Lock size={12} />
                Each finding may cover multiple hosts (consolidated).
              </p>
            </div>
            {(sevFilter || catFilter || statusFilter || search || ipFilter) && (
              <button
                type="button"
                onClick={() => { setSevFilter(null); setCatFilter(null); setStatusFilter(null); setSearch(""); setIpFilter(""); }}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-600 transition hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-purple-700 dark:hover:text-purple-400"
              >
                <FilterX size={12} /> Clear filters
              </button>
            )}
          </div>
        </div>

        <div className="mb-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <p className="mb-3 text-xs font-black uppercase tracking-wider text-slate-400">Status summary</p>
          {!isPlatformView && canSubmitClientReview && Object.keys(draftChanges).length > 0 && (
            <p className="mb-3 text-xs text-amber-700 dark:text-amber-400">
              Counts include unsaved selections. Save changes to keep them.
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            {[
              { key: "all", label: "All", count: statusCounts.all },
              { key: "pending", label: "Pending", count: statusCounts.pending },
              { key: "solved", label: "Solved", count: statusCounts.solved },
              { key: "ignore", label: "Ignored", count: statusCounts.ignore },
              { key: "false_positive", label: "False positive", count: statusCounts.false_positive },
            ].map((status) => {
              const active = statusFilter === status.key || (status.key === "all" && !statusFilter);
              return (
                <button
                  key={status.key}
                  type="button"
                  onClick={() => setStatusFilter(status.key === "all" ? null : status.key)}
                  className={`rounded-full border px-3 py-2 text-xs font-semibold transition ${active ? "border-purple-600 bg-purple-600 text-white" : "border-slate-200 bg-white text-slate-600 hover:border-purple-300 hover:text-purple-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-purple-700 dark:hover:text-purple-400"}`}
                >
                  {status.label} ({status.count})
                </button>
              );
            })}
          </div>
        </div>

        {findingsPageCount > 1 && (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3 text-sm text-slate-600 dark:text-slate-300">
            <span>
              Showing {(visibleFindingsPage - 1) * findingsPerPage + 1}–
              {Math.min(visibleFindingsPage * findingsPerPage, filteredFindings.length)} of {filteredFindings.length} matching findings
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setFindingsPage((page) => Math.max(1, page - 1))}
                disabled={visibleFindingsPage === 1}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-semibold disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700"
                aria-label="Previous findings page"
              >
                Previous
              </button>
              <span>Page {visibleFindingsPage} of {findingsPageCount}</span>
              <button
                type="button"
                onClick={() => setFindingsPage((page) => Math.min(findingsPageCount, page + 1))}
                disabled={visibleFindingsPage === findingsPageCount}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-semibold disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700"
                aria-label="Next findings page"
              >
                Next
              </button>
            </div>
          </div>
        )}

        {/* ── Findings ── */}
        {filteredFindings.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-slate-300 bg-white/60 p-12 text-center dark:border-slate-700 dark:bg-slate-900/40">
            <Search size={26} className="mb-3 text-slate-400" />
            <p className="text-sm font-semibold text-slate-600 dark:text-slate-300">No findings match your filters</p>
            <p className="mt-1 text-xs text-slate-400">Try a different search term or clear the severity / category filters.</p>
            {!isPlatformView && record.status !== "client_completed" && (
              <div className="mt-6 flex w-full max-w-sm flex-col items-center gap-3 rounded-2xl border border-slate-200 bg-slate-50 p-4 text-left dark:border-slate-800 dark:bg-slate-950/70">
                <p className="text-sm font-semibold text-slate-700 dark:text-slate-200">Submit this report to SOC once required findings are triaged.</p>
                <button
                  type="button"
                  onClick={handleSubmitReport}
                  disabled={submitStatus === "loading" || hasInvalidDraft || bulkSaving || hasPendingFindings || hasOpenSocReviewFlags}
                  className="w-full rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {submitStatus === "loading" ? "Submitting…" : "Submit to SOC Analyst"}
                </button>
                {hasPendingFindings && (
                  <div className="text-sm text-amber-600 dark:text-amber-400">
                    Critical, High, and Medium findings must be triaged before submitting. Low and Informational findings are optional.
                  </div>
                )}
                {submitError && (
                  <div className="text-sm text-red-600 dark:text-red-400">
                    {submitError}
                  </div>
                )}
                {hasInvalidDraft && (
                  <div className="text-sm text-amber-600 dark:text-amber-400">
                    Add a comment to every finding marked Ignore or False positive before saving.
                  </div>
                )}
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
            {/* Single scroll surface: both axes on one element, sticky header row, sticky first column. */}
            <div className="max-h-[70vh] overflow-auto rounded-t-2xl [scrollbar-gutter:stable]">
              <table className="w-full min-w-[1700px] border-collapse text-left">
                <thead className="text-[11px] font-black uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <tr>
                    <th className="sticky top-0 left-0 z-30 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Name</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">CVE</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">CVSS Base Score</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Risk</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Status / Notes</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Host</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">MAC Address</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Hostname</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Operating System</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Protocol</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Port</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Description</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Synopsis</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Solution</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">See Also</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Plugin Output</th>
                    <th className="sticky top-0 z-20 bg-slate-50 px-3 py-3 dark:bg-slate-800/90">Remark</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleFindings.map((f) => (
                    <FindingTableRow
                      key={`${f.id}-${f.status || "pending"}-${f.comment || ""}-${f.soc_review_flags?.length || 0}`}
                      finding={f}
                      draft={draftChanges[String(f.id)]}
                      onDraftChange={
                        canSubmitClientReview
                        && (
                          record.remediation_review_status !== "changes_requested"
                          || hasOpenSocReviewFlag(f)
                        )
                          ? handleDraftChange
                          : undefined
                      }
                      readOnly={isPlatformView || !canSubmitClientReview}
                      allowSocFlag={isPlatformView && record.remediation_review_status === "pending_soc_review"}
                      socReviewFlagDraft={socReviewFlagDrafts[String(f.id)]}
                      onSocReviewFlagDraftChange={handleSocReviewFlagDraftChange}
                    />
                  ))}
                </tbody>
              </table>
            </div>
            <div className="rounded-b-2xl border-t border-slate-200 bg-slate-50 px-4 py-4 dark:border-slate-800 dark:bg-slate-950/70">
              {isPlatformView || !canSubmitClientReview ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  {isPlatformView ? "Read-only view — this library cannot be modified." : "Your review is with SOC. No changes can be made until SOC requests follow-up."}
                </p>
              ) : (
                <>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="text-sm text-slate-600 dark:text-slate-300">
                      {Object.keys(draftChanges).length > 0
                        ? `${Object.keys(draftChanges).length} pending change${Object.keys(draftChanges).length > 1 ? "s" : ""}`
                        : "No unsaved changes."}
                    </div>
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                      {bulkSaveError && <div className="text-sm text-red-600 dark:text-red-400">{bulkSaveError}</div>}
                      <button
                        type="button"
                        onClick={handleSaveAll}
                        disabled={bulkSaving || Object.keys(draftChanges).length === 0 || hasInvalidDraft}
                        className="rounded-xl bg-purple-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-purple-700 disabled:cursor-not-allowed disabled:opacity-60"
                      >
                        {bulkSaving ? "Saving changes…" : "Save changes"}
                      </button>
                      {canSubmitClientReview && (
                        <button
                          type="button"
                          onClick={handleSubmitReport}
                          disabled={submitStatus === "loading" || hasInvalidDraft || bulkSaving || hasPendingFindings || hasOpenSocReviewFlags}
                          className="rounded-xl bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-60"
                        >
                          {submitStatus === "loading"
                            ? "Submitting…"
                            : record.remediation_review_status === "changes_requested" || record.remediation_review_status === "rejected"
                              ? "Resubmit to SOC Analyst"
                              : "Submit to SOC Analyst"}
                        </button>
                      )}
                    </div>
                  </div>
                  {hasPendingFindings && (
                    <div className="mt-2 text-sm text-amber-600 dark:text-amber-400">
                      Critical, High, and Medium findings must be marked Solved, Ignore, or False positive before submitting. Low and Informational findings are optional.
                    </div>
                  )}
                  {hasOpenSocReviewFlags && (
                    <div className="mt-2 text-sm text-amber-700 dark:text-amber-400">
                      Update and save every SOC-flagged finding before resubmitting.
                    </div>
                  )}
                  {submitError && (
                    <div className="mt-2 text-sm text-red-600 dark:text-red-400">
                      {submitError}
                    </div>
                  )}
                  {hasInvalidDraft && (
                    <div className="mt-2 text-sm text-amber-600 dark:text-amber-400">
                      Add a comment to every finding marked Ignore or False positive before saving.
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        )}
        {isPlatformView && record.remediation_review_status === "pending_soc_review" && (
          <section className="mt-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">SOC remediation decision</h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
              Review the client’s finding decisions above. Flag Ignore or False positive findings in their rows before requesting follow-up.
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <button type="button" onClick={() => handleRemediationReview("approved")} disabled={remediationReviewLoading || hasSelectedSocFlags} className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm transition-all duration-200 hover:-translate-y-0.5 hover:bg-emerald-700 hover:shadow-md active:translate-y-0 active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 focus-visible:ring-offset-2 disabled:cursor-wait disabled:opacity-70">
                {remediationReviewLoading ? <Loader2 size={14} className="animate-spin" /> : <CheckCircle2 size={14} />} {remediationReviewLoading ? "Reviewing…" : "Accept client remediation"}
              </button>
              <button type="button" onClick={() => handleRemediationReview("changes_requested")} disabled={remediationReviewLoading || !hasSelectedSocFlags || hasInvalidSocFlags} className="rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-semibold text-white disabled:cursor-not-allowed disabled:opacity-50">
                {remediationReviewLoading ? "Sending…" : "Request client follow-up"}
              </button>
              <button type="button" onClick={() => handleRemediationReview("rejected")} disabled={remediationReviewLoading || hasSelectedSocFlags} className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-700 disabled:cursor-not-allowed disabled:opacity-50">Request more remediation</button>
            </div>
          </section>
        )}
          </>
        )}

        {/* ── Verification Report views ── */}
        {selectedReport !== "initial" && (
          <VerificationReportTable
            schedule={rescanSchedules.find((s) => String(s.id) === String(selectedReport))}
            record={{ ...record, _scheduleIndex: rescanSchedules.findIndex((s) => String(s.id) === String(selectedReport)) }}
            isPlatformView={isPlatformView}
            onRequestFollowUp={(scheduleId, flags) => handleVerificationDecision(scheduleId, "changes_requested", flags)}
            onReviewSubmitted={handleVerificationReviewSubmitted}
            actionLoading={Boolean(rescanActionLoading[selectedReport])}
            actionError={rescanActionError[selectedReport] || ""}
          />
        )}
      </div>
      <RescanModal
        open={showRescanModal && record?.lifecycle_status !== "closed"}
        onClose={() => setShowRescanModal(false)}
        importId={record?.import_id}
        adminMode={isPlatformView}
        onScheduled={async () => {
          await refreshRescanSchedules();
          setToast({ text: 'Rescan scheduled', type: 'success' });
        }}
      />
    </div>
  );
}
