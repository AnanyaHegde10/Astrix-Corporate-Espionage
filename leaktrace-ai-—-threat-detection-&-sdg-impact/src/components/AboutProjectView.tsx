import React from 'react';
import { Code2, Layers, ShieldCheck, Workflow } from 'lucide-react';

export const AboutProjectView: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800/80 pb-5">
        <p className="text-xs font-medium text-blue-400">Exceptions 2026 · Hackathon Documentation</p>
        <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-100 text-balance">
          About LEAKTRACE AI
        </h1>
        <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-slate-400">
          A practical, beginner-friendly cybersecurity threat detection platform combining employee activity monitoring (Checkpoint 1) and phishing email inspection (Checkpoint 2).
        </p>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-slate-100">
              Problem Statement
            </h2>
          </div>
          <p className="mt-3 text-sm leading-relaxed text-slate-300">
            Essential organizations—such as water utilities, factories, and supply-chain operations—often lack affordable tools to detect two everyday risks: suspicious internal account behavior (like off-hours bulk downloads or repeated failed logins) and deceptive phishing emails impersonating IT staff, maintenance vendors, or suppliers.
          </p>
        </section>

        <section className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6">
          <div className="flex items-center gap-2.5">
            <Layers className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <h2 className="font-display text-base font-semibold text-slate-100">
              Our Solution
            </h2>
          </div>
          <p className="mt-3 text-sm leading-relaxed text-slate-300">
            LEAKTRACE AI brings together two transparent rule-based detection modules in one clean dashboard. It assigns a clear <span className="font-mono text-slate-100">0–100</span> risk score, explains the exact rules that triggered in plain English, and suggests an immediate next step—without requiring expensive AI APIs or heavy cloud infrastructure.
          </p>
        </section>
      </div>

      <section className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6">
        <div className="flex items-center gap-2.5">
          <Workflow className="h-5 w-5 text-blue-400" aria-hidden="true" />
          <h2 className="font-display text-base font-semibold text-slate-100">
            How the Rule-Based Engine Works
          </h2>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-6 divide-y divide-slate-800 md:grid-cols-3 md:divide-y-0 md:divide-x">
          <div className="pt-2 md:pt-0 md:pr-4">
            <div className="font-mono text-xs font-semibold text-blue-400">Step 1 · Inspect Inputs</div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              Checkpoint 1 reads employee event details (login attempts, timestamps, file counts, external emails). Checkpoint 2 reads sender name, sender email, subject, message body, and optional URLs.
            </p>
          </div>

          <div className="pt-4 md:pt-0 md:px-4">
            <div className="font-mono text-xs font-semibold text-blue-400">Step 2 · Apply Rules &amp; Add Points</div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              Each rule uses clear <code className="text-slate-200">if / else</code> checks (e.g., failed logins &ge; 4, or sender display name mismatch + shortened URL). Every triggered rule adds weighted points capped at 100.
            </p>
          </div>

          <div className="pt-4 md:pt-0 md:pl-4">
            <div className="font-mono text-xs font-semibold text-blue-400">Step 3 · Classify &amp; Recommend</div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              Scores from <span className="font-mono text-emerald-400">0–34</span> are Low Risk,{' '}
              <span className="font-mono text-amber-400">35–69</span> are Medium Risk, and{' '}
              <span className="font-mono text-red-400">70–100</span> are High Risk. Each result prints exact reasons and a practical action step.
            </p>
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6">
        <div className="flex items-center gap-2.5">
          <Code2 className="h-5 w-5 text-blue-400" aria-hidden="true" />
          <h2 className="font-display text-base font-semibold text-slate-100">
            Technology Used
          </h2>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
          <div className="border-t border-slate-800 pt-3">
            <div className="text-xs font-semibold text-slate-100">React 19 + TypeScript</div>
            <p className="mt-1 text-xs text-slate-400">
              Modular UI components with type-safe detection models.
            </p>
          </div>
          <div className="border-t border-slate-800 pt-3">
            <div className="text-xs font-semibold text-slate-100">Tailwind CSS v4</div>
            <p className="mt-1 text-xs text-slate-400">
              Responsive dark-navy cybersecurity dashboard styling.
            </p>
          </div>
          <div className="border-t border-slate-800 pt-3">
            <div className="text-xs font-semibold text-slate-100">Rule-Based TS Engines</div>
            <p className="mt-1 text-xs text-slate-400">
              Zero paid APIs; fast, explainable 0–100 scoring logic.
            </p>
          </div>
          <div className="border-t border-slate-800 pt-3">
            <div className="text-xs font-semibold text-slate-100">Vite + Node Test Runner</div>
            <p className="mt-1 text-xs text-slate-400">
              Fast bundling and automated unit verification of scoring rules.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
};
