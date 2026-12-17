import React from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  MailWarning,
  ShieldAlert,
  Users,
} from 'lucide-react';
import type { DetectionResult, EngineSummary } from '../engine';
import type { PhishingAnalysisResult } from '../engine/phishingDetector';
import type { NavSection } from './Sidebar';

interface DashboardViewProps {
  employeeResults: DetectionResult[];
  employeeSummary: EngineSummary;
  phishingAnalyses: PhishingAnalysisResult[];
  onNavigate: (section: NavSection) => void;
  onInspectEmployeeEvent: (eventId: string) => void;
  onInspectPhishing: (id: string) => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  employeeResults,
  employeeSummary,
  phishingAnalyses,
  onNavigate,
  onInspectEmployeeEvent,
  onInspectPhishing,
}) => {
  const phishingDetectedCount = phishingAnalyses.filter(
    (p) => p.riskLevel === 'HIGH' || p.riskLevel === 'MEDIUM'
  ).length;
  const phishingHighRiskCount = phishingAnalyses.filter((p) => p.riskLevel === 'HIGH').length;
  const phishingMediumRiskCount = phishingAnalyses.filter((p) => p.riskLevel === 'MEDIUM').length;
  const phishingLowRiskCount = phishingAnalyses.filter((p) => p.riskLevel === 'LOW').length;

  const totalActivitiesAnalysed = employeeSummary.totalEventsScanned + phishingAnalyses.length;
  const suspiciousEmployeeActivities = employeeSummary.totalDetectedIncidents;
  const totalHighRiskAlerts = employeeSummary.highRiskCount + phishingHighRiskCount;
  const totalMediumRisk = employeeSummary.mediumRiskCount + phishingMediumRiskCount;
  const totalLowRisk = employeeSummary.lowRiskCount + phishingLowRiskCount;

  const pct = (count: number) =>
    totalActivitiesAnalysed === 0 ? 0 : Math.round((count / totalActivitiesAnalysed) * 100);

  // Combine top recent alerts across Checkpoint 1 & Checkpoint 2
  const combinedAlerts = [
    ...employeeResults
      .filter((r) => r.riskLevel !== 'Low Risk')
      .map((r) => ({
        id: r.eventId,
        source: 'Checkpoint 1 · Employee Activity' as const,
        title: `${r.employeeId} — ${r.activityLabel}`,
        detail: r.reason,
        score: r.riskScore,
        tier: r.riskLevel === 'High Risk' ? ('HIGH' as const) : ('MEDIUM' as const),
        onOpen: () => onInspectEmployeeEvent(r.eventId),
      })),
    ...phishingAnalyses
      .filter((p) => p.riskLevel !== 'LOW')
      .map((p) => ({
        id: p.id,
        source: 'Checkpoint 2 · Phishing Email' as const,
        title: `${p.input.senderName} — ${p.input.subject}`,
        detail:
          p.findings.map((f) => f.title).join(' · ') || 'Suspicious email indicators found.',
        score: p.riskScore,
        tier: p.riskLevel === 'HIGH' ? ('HIGH' as const) : ('MEDIUM' as const),
        onOpen: () => onInspectPhishing(p.id),
      })),
  ]
    .sort((a, b) => b.score - a.score)
    .slice(0, 6);

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-2 border-b border-slate-800/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-100 text-balance">
            Security Overview Dashboard
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Combined summary of Checkpoint 1 employee activity checks and Checkpoint 2 phishing detection (includes labeled demo data and your session analyses).
          </p>
        </div>
        <span className="font-mono text-xs text-slate-400 whitespace-nowrap">
          Demo + Session Data
        </span>
      </div>

      {/* 4 Summary Metric Cards */}
      <section
        aria-label="Platform summary metrics"
        className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4"
      >
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-400">Total Activities Analysed</p>
          <div className="mt-2 flex flex-wrap items-baseline justify-between gap-2">
            <span
              data-testid="dash-total-analysed"
              className="font-mono text-2xl sm:text-3xl font-semibold text-slate-100 tabular-nums"
            >
              {totalActivitiesAnalysed}
            </span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              {employeeSummary.totalEventsScanned} logs · {phishingAnalyses.length} emails
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-400">Suspicious Activities</p>
          <div className="mt-2 flex flex-wrap items-baseline justify-between gap-2">
            <span
              data-testid="dash-suspicious-activities"
              className="font-mono text-2xl sm:text-3xl font-semibold text-amber-400 tabular-nums"
            >
              {suspiciousEmployeeActivities}
            </span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              Employee events
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-400">Phishing Emails Detected</p>
          <div className="mt-2 flex flex-wrap items-baseline justify-between gap-2">
            <span
              data-testid="dash-phishing-detected"
              className="font-mono text-2xl sm:text-3xl font-semibold text-blue-400 tabular-nums"
            >
              {phishingDetectedCount}
            </span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              {phishingAnalyses.length} emails checked
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-400">High-Risk Alerts</p>
          <div className="mt-2 flex flex-wrap items-baseline justify-between gap-2">
            <span
              data-testid="dash-high-risk"
              className="font-mono text-2xl sm:text-3xl font-semibold text-red-400 tabular-nums"
            >
              {totalHighRiskAlerts}
            </span>
            <span className="font-mono text-[11px] text-red-300/80 tabular-nums">
              Score 70–100
            </span>
          </div>
        </div>
      </section>

      {/* Two Chart / Breakdown Cards */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">
                Risk Severity Breakdown
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Distribution across all analyzed employee events and emails.
              </p>
            </div>
          </div>

          <div className="mt-5 space-y-4">
            <div>
              <div className="flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 font-medium text-red-400">
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>High Risk (70–100)</span>
                </span>
                <span className="font-mono text-slate-200 tabular-nums">
                  {totalHighRiskAlerts} ({pct(totalHighRiskAlerts)}%)
                </span>
              </div>
              <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-red-500"
                  style={{ width: `${pct(totalHighRiskAlerts)}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 font-medium text-amber-400">
                  <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Medium Risk (35–69)</span>
                </span>
                <span className="font-mono text-slate-200 tabular-nums">
                  {totalMediumRisk} ({pct(totalMediumRisk)}%)
                </span>
              </div>
              <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-amber-500"
                  style={{ width: `${pct(totalMediumRisk)}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between text-xs">
                <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Low Risk (0–34)</span>
                </span>
                <span className="font-mono text-slate-200 tabular-nums">
                  {totalLowRisk} ({pct(totalLowRisk)}%)
                </span>
              </div>
              <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full bg-emerald-500"
                  style={{ width: `${pct(totalLowRisk)}%` }}
                />
              </div>
            </div>
          </div>
        </section>

        <section className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6">
          <h2 className="font-display text-base font-semibold text-slate-100">
            Detection Modules
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Jump directly to either checkpoint module to inspect logs or test new inputs.
          </p>

          <div className="mt-5 space-y-3">
            <div className="flex flex-col gap-3 rounded-md border border-slate-800 bg-[#0b1120] p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <Users className="mt-0.5 h-4 w-4 text-blue-400 shrink-0" aria-hidden="true" />
                <div>
                  <div className="text-sm font-semibold text-slate-100">
                    Employee Activity Detection (Checkpoint 1)
                  </div>
                  <p className="mt-0.5 text-xs text-slate-400">
                    <span className="font-mono text-slate-200 tabular-nums">
                      {employeeSummary.highRiskCount}
                    </span>{' '}
                    high risk,{' '}
                    <span className="font-mono text-slate-200 tabular-nums">
                      {employeeSummary.mediumRiskCount}
                    </span>{' '}
                    medium risk across {employeeSummary.totalEventsScanned} logs.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('employee')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Open Module</span>
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>

            <div className="flex flex-col gap-3 rounded-md border border-slate-800 bg-[#0b1120] p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <MailWarning className="mt-0.5 h-4 w-4 text-blue-400 shrink-0" aria-hidden="true" />
                <div>
                  <div className="text-sm font-semibold text-slate-100">
                    Phishing Email Detector (Checkpoint 2)
                  </div>
                  <p className="mt-0.5 text-xs text-slate-400">
                    <span className="font-mono text-slate-200 tabular-nums">
                      {phishingHighRiskCount}
                    </span>{' '}
                    high risk,{' '}
                    <span className="font-mono text-slate-200 tabular-nums">
                      {phishingMediumRiskCount}
                    </span>{' '}
                    medium risk across {phishingAnalyses.length} checked emails.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('phishing')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Analyze Email</span>
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* Recent Threat Activity */}
      <section
        aria-label="Recent threat activity"
        className="overflow-hidden rounded-lg border border-slate-800 bg-[#111827]"
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">
              Recent Threat Activity
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Highest-scoring flagged employee events and phishing attempts (click any row to inspect).
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] border-collapse text-left">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0d1424] text-xs font-medium text-slate-400">
                <th scope="col" className="px-4 py-3">Source Module</th>
                <th scope="col" className="px-4 py-3">Event / Email</th>
                <th scope="col" className="px-4 py-3">Severity</th>
                <th scope="col" className="px-4 py-3">Key Reason</th>
                <th scope="col" className="px-4 py-3 text-right">Risk Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {combinedAlerts.map((alert) => (
                <tr
                  key={alert.id}
                  onClick={alert.onOpen}
                  className="cursor-pointer transition-colors hover:bg-slate-800/45"
                >
                  <td className="px-4 py-3 align-top whitespace-nowrap text-blue-400 font-medium">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        alert.onOpen();
                      }}
                      className="text-left cursor-pointer hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                    >
                      {alert.source}
                    </button>
                  </td>
                  <td className="px-4 py-3 align-top font-medium text-slate-100 max-w-[240px]">
                    <div className="truncate">{alert.title}</div>
                  </td>
                  <td className="px-4 py-3 align-top whitespace-nowrap">
                    {alert.tier === 'HIGH' ? (
                      <span className="inline-flex items-center gap-1.5 font-semibold text-red-400">
                        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>High Risk</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 font-semibold text-amber-400">
                        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Medium Risk</span>
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 align-top text-slate-300 max-w-sm">
                    <div className="line-clamp-2 leading-relaxed">{alert.detail}</div>
                  </td>
                  <td className="px-4 py-3 align-top text-right font-mono font-semibold text-slate-100 tabular-nums whitespace-nowrap">
                    {alert.score} / 100
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
