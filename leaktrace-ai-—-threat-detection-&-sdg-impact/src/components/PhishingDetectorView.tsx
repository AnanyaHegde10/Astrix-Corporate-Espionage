import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  MailWarning,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import {
  PHISHING_DEMO_PRESETS,
  analyzePhishingEmail,
} from '../engine/phishingDetector';
import type {
  PhishingAnalysisResult,
  PhishingEmailInput,
  PhishingRiskLevel,
} from '../engine/phishingDetector';

interface PhishingDetectorViewProps {
  analyses: PhishingAnalysisResult[];
  selectedAnalysisId: string;
  onSelectAnalysisId: (id: string) => void;
  onAddAnalysis: (result: PhishingAnalysisResult) => void;
}

const EMPTY_FORM: PhishingEmailInput = {
  senderName: '',
  senderEmail: '',
  subject: '',
  message: '',
  optionalUrl: '',
};

function renderPhishingBadge(level: PhishingRiskLevel) {
  if (level === 'HIGH') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-red-400 whitespace-nowrap">
        <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span>HIGH RISK</span>
      </span>
    );
  }
  if (level === 'MEDIUM') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-amber-400 whitespace-nowrap">
        <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span>MEDIUM RISK</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-emerald-400 whitespace-nowrap">
      <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
      <span>LOW RISK</span>
    </span>
  );
}

function getScoreBarTone(level: PhishingRiskLevel): string {
  if (level === 'HIGH') return 'bg-red-500';
  if (level === 'MEDIUM') return 'bg-amber-500';
  return 'bg-emerald-500';
}

export const PhishingDetectorView: React.FC<PhishingDetectorViewProps> = ({
  analyses,
  selectedAnalysisId,
  onSelectAnalysisId,
  onAddAnalysis,
}) => {
  const [form, setForm] = useState<PhishingEmailInput>(PHISHING_DEMO_PRESETS[0].input);
  const [error, setError] = useState<string | null>(null);

  const activeResult =
    analyses.find((item) => item.id === selectedAnalysisId) ?? analyses[0] ?? null;

  const handleLoadPreset = (presetInput: PhishingEmailInput) => {
    setError(null);
    setForm({
      senderName: presetInput.senderName,
      senderEmail: presetInput.senderEmail,
      subject: presetInput.subject,
      message: presetInput.message,
      optionalUrl: presetInput.optionalUrl ?? '',
    });
  };

  const handleClear = () => {
    setError(null);
    setForm(EMPTY_FORM);
  };

  const handleAnalyzeSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.senderName.trim()) {
      setError('Please enter the sender display name.');
      return;
    }
    if (!form.senderEmail.trim()) {
      setError('Please enter the sender email address.');
      return;
    }
    if (!form.subject.trim()) {
      setError('Please enter the email subject.');
      return;
    }
    if (!form.message.trim()) {
      setError('Please enter the email message body.');
      return;
    }

    setError(null);
    const result = analyzePhishingEmail(form);
    onAddAnalysis(result);
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800/80 pb-5">
        <p className="text-xs font-medium text-blue-400">Checkpoint 2 · Phishing &amp; Impersonation Module</p>
        <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-100 text-balance">
          Phishing Email Detector
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-slate-400">
          Inspect suspicious sender identities, urgent credential or banking requests, and unsafe links using transparent rule-based scoring from 0 to 100.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
        {/* Left: Input Form */}
        <section
          aria-label="Phishing email analysis form"
          className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">
                Inspect Email Details
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Load a demo scenario or paste any suspicious email below.
              </p>
            </div>
            <button
              type="button"
              onClick={handleClear}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0b1120] px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              <span>Clear Form</span>
            </button>
          </div>

          <div className="mt-4">
            <p className="text-xs font-medium text-slate-400">Demo Scenarios (Sample Data)</p>
            <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {PHISHING_DEMO_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleLoadPreset(preset.input)}
                  className="rounded-md border border-slate-800 bg-[#0b1120] px-3 py-2 text-left transition-colors hover:border-slate-700 hover:bg-slate-800/70 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
                >
                  <div className="text-xs font-medium text-slate-200">{preset.label}</div>
                  <div className="mt-0.5 text-[11px] text-slate-400">{preset.sdgLabel}</div>
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={handleAnalyzeSubmit} className="mt-5 space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="phish-sender-name" className="block text-xs font-medium text-slate-300">
                  Sender Display Name
                </label>
                <input
                  id="phish-sender-name"
                  type="text"
                  value={form.senderName}
                  onChange={(e) => setForm({ ...form, senderName: e.target.value })}
                  placeholder="e.g. Corporate IT Helpdesk"
                  className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 text-sm text-slate-100 placeholder:text-slate-600 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>

              <div>
                <label htmlFor="phish-sender-email" className="block text-xs font-medium text-slate-300">
                  Sender Email Address
                </label>
                <input
                  id="phish-sender-email"
                  type="text"
                  value={form.senderEmail}
                  onChange={(e) => setForm({ ...form, senderEmail: e.target.value })}
                  placeholder="e.g. support@micr0soft-verify.xyz"
                  className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
                />
              </div>
            </div>

            <div>
              <label htmlFor="phish-subject" className="block text-xs font-medium text-slate-300">
                Email Subject
              </label>
              <input
                id="phish-subject"
                type="text"
                value={form.subject}
                onChange={(e) => setForm({ ...form, subject: e.target.value })}
                placeholder="e.g. URGENT: Verify your password within 24 hours"
                className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 text-sm text-slate-100 placeholder:text-slate-600 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
            </div>

            <div>
              <label htmlFor="phish-message" className="block text-xs font-medium text-slate-300">
                Email Message
              </label>
              <textarea
                id="phish-message"
                rows={4}
                value={form.message}
                onChange={(e) => setForm({ ...form, message: e.target.value })}
                placeholder="Paste the email text here..."
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-[#0b1120] p-3 text-sm leading-relaxed text-slate-100 placeholder:text-slate-600 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
            </div>

            <div>
              <label htmlFor="phish-url" className="block text-xs font-medium text-slate-300">
                Optional URL
              </label>
              <input
                id="phish-url"
                type="text"
                value={form.optionalUrl ?? ''}
                onChange={(e) => setForm({ ...form, optionalUrl: e.target.value })}
                placeholder="e.g. https://bit.ly/verify-login"
                className="mt-1.5 h-10 w-full rounded-lg border border-slate-700 bg-[#0b1120] px-3 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
            </div>

            {error && (
              <p role="alert" className="text-xs font-medium text-red-400">
                {error}
              </p>
            )}

            <div className="pt-1">
              <button
                type="submit"
                className="inline-flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 text-sm font-medium text-white transition-colors hover:bg-blue-500 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
              >
                <MailWarning className="h-4 w-4" aria-hidden="true" />
                <span>Analyze Email</span>
              </button>
            </div>
          </form>
        </section>

        {/* Right: Analysis Results */}
        <section
          aria-label="Phishing analysis result"
          className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6"
        >
          {activeResult ? (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2 text-xs text-slate-400 font-mono">
                    <span>{activeResult.id}</span>
                    {activeResult.isDemo && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span>Demo Sample</span>
                      </>
                    )}
                    {activeResult.sdgTag && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-blue-400">{activeResult.sdgTag}</span>
                      </>
                    )}
                  </div>
                  <h2 className="mt-1 font-display text-base font-semibold text-slate-100">
                    {activeResult.input.subject}
                  </h2>
                  <p className="mt-0.5 text-xs text-slate-400">
                    From: <span className="text-slate-200">{activeResult.input.senderName}</span>{' '}
                    <span className="font-mono text-slate-400">&lt;{activeResult.input.senderEmail}&gt;</span>
                  </p>
                </div>
                {renderPhishingBadge(activeResult.riskLevel)}
              </div>

              <div className="space-y-2 border-b border-slate-800 pb-4">
                <div className="flex items-baseline justify-between">
                  <span className="text-xs font-medium text-slate-400">Phishing Risk Score</span>
                  <span
                    data-testid="phishing-risk-score"
                    className="font-mono text-2xl font-semibold text-slate-100 tabular-nums"
                  >
                    {activeResult.riskScore}
                    <span className="text-sm font-normal text-slate-500"> / 100</span>
                  </span>
                </div>
                <div
                  aria-hidden="true"
                  className="h-2 w-full overflow-hidden rounded-full bg-slate-800"
                >
                  <div
                    className={`h-full transition-all duration-200 ${getScoreBarTone(activeResult.riskLevel)}`}
                    style={{ width: `${activeResult.riskScore}%` }}
                  />
                </div>
                <div className="flex justify-between font-mono text-[11px] text-slate-500 tabular-nums">
                  <span>0 (Low)</span>
                  <span>35 (Medium)</span>
                  <span>70–100 (High)</span>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-200">
                  Why It Received This Score ({activeResult.findings.length}{' '}
                  {activeResult.findings.length === 1 ? 'rule' : 'rules'} triggered)
                </h3>

                {activeResult.findings.length === 0 ? (
                  <p className="mt-2 rounded-md border border-slate-800 bg-[#0b1120] p-3 text-xs leading-relaxed text-slate-300">
                    No suspicious sender mismatches, urgent credential requests, or risky link indicators matched our rules.
                  </p>
                ) : (
                  <ul className="mt-3 space-y-2.5">
                    {activeResult.findings.map((finding, index) => (
                      <li
                        key={`${finding.id}-${index}`}
                        className="rounded-md border border-slate-800 bg-[#0b1120] p-3"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <span className="text-[11px] font-medium text-blue-400">
                              {finding.category}
                            </span>
                            <div className="text-xs font-semibold text-slate-100">
                              {finding.title}
                            </div>
                          </div>
                          <span className="font-mono text-xs font-semibold text-slate-200 tabular-nums whitespace-nowrap shrink-0">
                            +{finding.points} pts
                          </span>
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                          {finding.explanation}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div className="border-t border-slate-800 pt-4">
                <h3 className="text-xs font-semibold text-slate-200">
                  Recommended Security Action
                </h3>
                <p className="mt-1.5 text-xs leading-relaxed text-blue-200">
                  {activeResult.recommendedAction}
                </p>
              </div>

              <div className="border-t border-slate-800 pt-4">
                <p className="text-[11px] leading-relaxed text-slate-500">
                  <strong className="font-medium text-slate-400">Scope Note:</strong>{' '}
                  {activeResult.disclaimer}
                </p>
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-sm text-slate-400">
              Submit an email on the left to view the phishing risk breakdown.
            </div>
          )}
        </section>
      </div>

      {/* Recent Analyzed Emails */}
      <section
        aria-label="Recent phishing email analyses"
        className="overflow-hidden rounded-lg border border-slate-800 bg-[#111827]"
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h2 className="font-display text-sm font-semibold text-slate-100">
            Analyzed Email History (Demo + Session Results)
          </h2>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {analyses.length} emails
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] border-collapse text-left">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0d1424] text-xs font-medium text-slate-400">
                <th scope="col" className="px-4 py-2.5">Sender</th>
                <th scope="col" className="px-4 py-2.5">Subject</th>
                <th scope="col" className="px-4 py-2.5">Risk Level</th>
                <th scope="col" className="px-4 py-2.5">Findings</th>
                <th scope="col" className="px-4 py-2.5 text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {analyses.map((item) => {
                const isSelected = activeResult?.id === item.id;
                return (
                  <tr
                    key={item.id}
                    onClick={() => onSelectAnalysisId(item.id)}
                    aria-selected={isSelected}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-blue-950/35' : 'hover:bg-slate-800/45'
                    }`}
                  >
                    <td className="px-4 py-3 align-top">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectAnalysisId(item.id);
                        }}
                        className="text-left cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
                      >
                        <div className="font-medium text-slate-100">{item.input.senderName}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                          {item.input.senderEmail}
                        </div>
                      </button>
                    </td>
                    <td className="px-4 py-3 align-top text-slate-200 max-w-xs">
                      <div className="line-clamp-2">{item.input.subject}</div>
                    </td>
                    <td className="px-4 py-3 align-top whitespace-nowrap">
                      {renderPhishingBadge(item.riskLevel)}
                    </td>
                    <td className="px-4 py-3 align-top text-slate-400">
                      {item.findings.length === 0
                        ? 'No rules triggered'
                        : `${item.findings.length} rule(s): ${item.findings
                            .slice(0, 2)
                            .map((f) => f.category)
                            .join(', ')}`}
                    </td>
                    <td className="px-4 py-3 align-top text-right font-mono font-semibold text-slate-100 tabular-nums whitespace-nowrap">
                      {item.riskScore} / 100
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
