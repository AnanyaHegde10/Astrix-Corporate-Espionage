/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useMemo, useState } from 'react';
import {
  DEFAULT_DETECTION_CONFIG,
  DetectionEngine,
  SAMPLE_TELEMETRY_EVENTS,
} from './engine';
import type { DetectionConfig, TelemetryEvent } from './engine';
import { SAMPLE_PHISHING_ANALYSES } from './engine/phishingDetector';
import type { PhishingAnalysisResult } from './engine/phishingDetector';
import { Sidebar } from './components/Sidebar';
import type { NavSection } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { DashboardView } from './components/DashboardView';
import { EmployeeActivityView } from './components/EmployeeActivityView';
import { PhishingDetectorView } from './components/PhishingDetectorView';
import { SdgImpactView } from './components/SdgImpactView';
import { AboutProjectView } from './components/AboutProjectView';
import { EvaluateEventModal } from './components/EvaluateEventModal';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Checkpoint 1 state (preserved)
  const [events, setEvents] = useState<TelemetryEvent[]>(SAMPLE_TELEMETRY_EVENTS);
  const [config, setConfig] = useState<DetectionConfig>(DEFAULT_DETECTION_CONFIG);
  const [selectedEventId, setSelectedEventId] = useState<string | null>('EVT-9012');
  const [isEvaluatorOpen, setIsEvaluatorOpen] = useState(false);

  // Checkpoint 2 state
  const [phishingAnalyses, setPhishingAnalyses] = useState<PhishingAnalysisResult[]>(
    SAMPLE_PHISHING_ANALYSES
  );
  const [selectedPhishingId, setSelectedPhishingId] = useState<string>(
    SAMPLE_PHISHING_ANALYSES[0].id
  );

  const engine = useMemo(() => new DetectionEngine(config), [config]);
  const evaluatedResults = useMemo(() => engine.evaluateBatch(events), [engine, events]);
  const employeeSummary = useMemo(
    () => engine.summarize(evaluatedResults),
    [engine, evaluatedResults]
  );

  const totalHighRiskAlerts =
    employeeSummary.highRiskCount +
    phishingAnalyses.filter((p) => p.riskLevel === 'HIGH').length;

  const handleAddEmployeeEvent = (newEvent: TelemetryEvent) => {
    setEvents((prev) => [newEvent, ...prev]);
    setSelectedEventId(newEvent.id);
    setActiveSection('employee');
  };

  const handleAddPhishingAnalysis = (result: PhishingAnalysisResult) => {
    setPhishingAnalyses((prev) => [result, ...prev]);
    setSelectedPhishingId(result.id);
  };

  const handlePrimaryAction = () => {
    if (activeSection === 'employee') {
      setIsEvaluatorOpen(true);
    } else {
      setActiveSection('phishing');
    }
  };

  const handleInspectEmployeeFromDashboard = (eventId: string) => {
    setSelectedEventId(eventId);
    setActiveSection('employee');
  };

  const handleInspectPhishingFromDashboard = (id: string) => {
    setSelectedPhishingId(id);
    setActiveSection('phishing');
  };

  return (
    <div className="flex min-h-screen bg-[#0b1120] text-slate-100">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        highRiskAlertCount={totalHighRiskAlerts}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          activeSection={activeSection}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onPrimaryAction={handlePrimaryAction}
        />

        <main className="mx-auto w-full max-w-[1280px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {activeSection === 'dashboard' && (
            <DashboardView
              employeeResults={evaluatedResults}
              employeeSummary={employeeSummary}
              phishingAnalyses={phishingAnalyses}
              onNavigate={setActiveSection}
              onInspectEmployeeEvent={handleInspectEmployeeFromDashboard}
              onInspectPhishing={handleInspectPhishingFromDashboard}
            />
          )}

          {activeSection === 'employee' && (
            <EmployeeActivityView
              evaluatedResults={evaluatedResults}
              summary={employeeSummary}
              config={config}
              onConfigChange={setConfig}
              selectedEventId={selectedEventId}
              onSelectEventId={setSelectedEventId}
            />
          )}

          {activeSection === 'phishing' && (
            <PhishingDetectorView
              analyses={phishingAnalyses}
              selectedAnalysisId={selectedPhishingId}
              onSelectAnalysisId={setSelectedPhishingId}
              onAddAnalysis={handleAddPhishingAnalysis}
            />
          )}

          {activeSection === 'sdg' && <SdgImpactView />}

          {activeSection === 'about' && <AboutProjectView />}
        </main>
      </div>

      <EvaluateEventModal
        isOpen={isEvaluatorOpen}
        onClose={() => setIsEvaluatorOpen(false)}
        onSubmitEvent={handleAddEmployeeEvent}
      />
    </div>
  );
}
