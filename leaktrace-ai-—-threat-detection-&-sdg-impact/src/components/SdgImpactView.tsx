import React from 'react';
import { Droplets, Factory, PackageCheck } from 'lucide-react';

interface SdgItem {
  number: string;
  role: 'Primary SDG' | 'Supporting SDG';
  name: string;
  icon: React.ReactNode;
  problem: string;
  example: string;
  howLeaktraceHelps: string;
  expectedImpact: string;
}

const SDG_ITEMS: SdgItem[] = [
  {
    number: 'SDG 9',
    role: 'Primary SDG',
    name: 'Industry, Innovation and Infrastructure',
    icon: <Factory className="h-5 w-5 text-blue-400" aria-hidden="true" />,
    problem:
      'Industrial plants, engineering teams, and digital infrastructure rely on connected internal portals. Attackers frequently impersonate IT support or exploit compromised employee accounts to steal blueprints or disrupt operations.',
    example:
      'A manufacturing company receives a fake email pretending to be from its IT department asking an engineer to reset their password and enter an OTP. At the same time, suspicious off-hours downloads of proprietary schematics could expose plant systems.',
    howLeaktraceHelps:
      'LEAKTRACE AI combines Checkpoint 1 (flagging bulk downloads, failed logins, and off-hours activity) with Checkpoint 2 (identifying lookalike sender domains, display-name mismatches, and urgent credential links) before an employee submits credentials.',
    expectedImpact:
      'Helps engineering and operations teams spot common phishing and insider warning signs earlier, supporting safer and more resilient industrial infrastructure.',
  },
  {
    number: 'SDG 6',
    role: 'Supporting SDG',
    name: 'Clean Water and Sanitation',
    icon: <Droplets className="h-5 w-5 text-cyan-400" aria-hidden="true" />,
    problem:
      'Water treatment and distribution utilities increasingly depend on digital monitoring and remote maintenance logins. A single deceptive email or unauthorized file transfer can put operational security at risk.',
    example:
      'A water treatment facility employee receives a phishing email pretending to be from a maintenance provider requesting an urgent sensor update via an unverified IP link.',
    howLeaktraceHelps:
      'The Phishing Email Detector flags the free webmail mismatch, urgent language, and suspicious IP or shortened URL, while Employee Activity Detection highlights unusual terminal logins or removable media transfers.',
    expectedImpact:
      'Supports water facility staff in verifying suspicious vendor messages and protecting access to operational controls—helping reduce cybersecurity risks to essential water infrastructure.',
  },
  {
    number: 'SDG 12',
    role: 'Supporting SDG',
    name: 'Responsible Consumption and Production',
    icon: <PackageCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />,
    problem:
      'Manufacturing supply chains depend on trusted communication with raw-material suppliers and logistics partners. Invoice fraud and vendor impersonation can halt production lines and cause material or financial waste.',
    example:
      'A factory employee receives a fake supplier email claiming an audit requires an urgent change to bank details or purchase order payment instructions.',
    howLeaktraceHelps:
      'Checkpoint 2 flags requests for bank account or wire transfer changes, urgency pressure, and lookalike supplier domains, while Checkpoint 1 catches abnormal external forwarding of vendor pricing files.',
    expectedImpact:
      'Encourages verification before acting on financial or supplier changes, helping protect responsible manufacturing and supply-chain continuity.',
  },
];

export const SdgImpactView: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800/80 pb-5">
        <p className="text-xs font-medium text-blue-400">UN Sustainable Development Goals Alignment</p>
        <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-100 text-balance">
          SDG Impact &amp; Real-World Infrastructure Protection
        </h1>
        <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-slate-400">
          LEAKTRACE AI contributes to SDG 9 (Primary), SDG 6, and SDG 12 by improving cybersecurity awareness and catching common insider and phishing warning signs in essential organizations.
        </p>
      </div>

      {/* Honest Scope Statement */}
      <section className="rounded-lg border border-slate-800 bg-[#111827] p-5">
        <h2 className="font-display text-sm font-semibold text-slate-100">
          Honest Contribution &amp; Boundaries
        </h2>
        <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
          LEAKTRACE AI is a cybersecurity decision-support tool. It does not directly save water, eliminate manufacturing waste on its own, or guarantee prevention of every cyberattack. Instead, it supports these SDGs by helping staff detect suspicious employee activity and common phishing indicators before human error disrupts critical services.
        </p>
      </section>

      {/* SDG Cards */}
      <div className="grid grid-cols-1 gap-5">
        {SDG_ITEMS.map((sdg) => (
          <section
            key={sdg.number}
            aria-label={`${sdg.number} ${sdg.name}`}
            className="rounded-lg border border-slate-800 bg-[#111827] p-5 sm:p-6"
          >
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
              <div className="flex items-start gap-3">
                <div className="mt-0.5 flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-[#0b1120] shrink-0">
                  {sdg.icon}
                </div>
                <div>
                  <div className="flex items-center gap-2 text-xs text-slate-400">
                    <span className="font-mono font-semibold text-blue-400">{sdg.number}</span>
                    <span aria-hidden="true">·</span>
                    <span>{sdg.role}</span>
                  </div>
                  <h2 className="mt-0.5 font-display text-lg font-semibold text-slate-100">
                    {sdg.name}
                  </h2>
                </div>
              </div>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-6 md:grid-cols-2">
              <div>
                <h3 className="text-xs font-semibold text-slate-200">Real-World Problem</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{sdg.problem}</p>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-200">Practical Example</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{sdg.example}</p>
              </div>

              <div className="border-t border-slate-800/80 pt-4">
                <h3 className="text-xs font-semibold text-slate-200">How LEAKTRACE AI Helps</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  {sdg.howLeaktraceHelps}
                </p>
              </div>

              <div className="border-t border-slate-800/80 pt-4">
                <h3 className="text-xs font-semibold text-slate-200">Expected Positive Impact</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-blue-200">
                  {sdg.expectedImpact}
                </p>
              </div>
            </div>
          </section>
        ))}
      </div>
    </div>
  );
};
