import React, { useMemo, useState } from 'react';
import type {
  DetectionConfig,
  DetectionResult,
  EngineSummary,
  RiskLevel,
} from '../engine';
import { SummaryMetrics } from './SummaryMetrics';
import { FilterToolbar } from './FilterToolbar';
import type { ActivityFilter, RiskFilter } from './FilterToolbar';
import { DetectionTable } from './DetectionTable';
import type { SortDirection, SortField } from './DetectionTable';
import { EventInspector } from './EventInspector';
import { RuleMatrixView } from './RuleMatrixView';
import { ModuleIntegrationView } from './ModuleIntegrationView';

export type Checkpoint1Tab = 'feed' | 'rules' | 'integration';

interface EmployeeActivityViewProps {
  evaluatedResults: DetectionResult[];
  summary: EngineSummary;
  config: DetectionConfig;
  onConfigChange: (nextConfig: DetectionConfig) => void;
  selectedEventId: string | null;
  onSelectEventId: (id: string | null) => void;
}

const RISK_ORDER: Record<RiskLevel, number> = {
  'High Risk': 3,
  'Medium Risk': 2,
  'Low Risk': 1,
};

function escapeCsvCell(value: string | number): string {
  const str = String(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export const EmployeeActivityView: React.FC<EmployeeActivityViewProps> = ({
  evaluatedResults,
  summary,
  config,
  onConfigChange,
  selectedEventId,
  onSelectEventId,
}) => {
  const [subTab, setSubTab] = useState<Checkpoint1Tab>('feed');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('ALL');
  const [activityFilter, setActivityFilter] = useState<ActivityFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortField, setSortField] = useState<SortField>('riskScore');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');

  const filteredAndSortedResults = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();

    const filtered = evaluatedResults.filter((item) => {
      if (riskFilter !== 'ALL' && item.riskLevel !== riskFilter) {
        return false;
      }
      if (activityFilter !== 'ALL' && item.activityType !== activityFilter) {
        return false;
      }
      if (!query) {
        return true;
      }
      const haystack = [
        item.eventId,
        item.employeeId,
        item.employeeName ?? '',
        item.department ?? '',
        item.activityLabel,
        item.ipAddress,
        item.location ?? '',
        item.riskLevel,
        item.reason,
        item.timestamp,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(query);
    });

    return [...filtered].sort((a, b) => {
      let comparison = 0;
      if (sortField === 'riskScore') {
        comparison = a.riskScore - b.riskScore;
      } else if (sortField === 'riskLevel') {
        comparison = RISK_ORDER[a.riskLevel] - RISK_ORDER[b.riskLevel];
      } else if (sortField === 'employeeId') {
        comparison = a.employeeId.localeCompare(b.employeeId);
      } else {
        comparison = Date.parse(a.timestamp) - Date.parse(b.timestamp);
      }
      return sortDirection === 'asc' ? comparison : -comparison;
    });
  }, [evaluatedResults, riskFilter, activityFilter, searchQuery, sortField, sortDirection]);

  const selectedResult = useMemo(
    () => evaluatedResults.find((item) => item.eventId === selectedEventId) ?? null,
    [evaluatedResults, selectedEventId]
  );

  const handleSortChange = (field: SortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDirection(field === 'employeeId' ? 'asc' : 'desc');
    }
  };

  const handleResetFilters = () => {
    setRiskFilter('ALL');
    setActivityFilter('ALL');
    setSearchQuery('');
  };

  const handleExportCsv = () => {
    const headers = [
      'Event ID',
      'Employee ID',
      'Employee Name',
      'Activity Type',
      'Timestamp',
      'IP Address',
      'Risk Level',
      'Risk Score',
      'Reason for Detection',
      'Suggested Action',
    ];
    const rows = filteredAndSortedResults.map((r) => [
      r.eventId,
      r.employeeId,
      r.employeeName ?? '',
      r.activityLabel,
      r.timestamp,
      r.ipAddress,
      r.riskLevel,
      r.riskScore,
      r.reason,
      r.suggestedAction,
    ]);
    const csvContent = [
      headers.map(escapeCsvCell).join(','),
      ...rows.map((row) => row.map(escapeCsvCell).join(',')),
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'leaktrace-employee-activity-report.csv';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-800/80 pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-xs font-medium text-blue-400">Checkpoint 1 · Preserved Module</p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-100 text-balance">
            Employee Activity Detection &amp; Scoring Engine
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Rule-based employee activity analysis covering failed logins, off-hours access, bulk downloads, and external file forwarding (includes labeled demo telemetry).
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Employee activity views"
          className="flex items-center gap-1 self-start rounded-lg border border-slate-800 bg-[#111827] p-1 shrink-0 sm:self-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'feed'}
            onClick={() => setSubTab('feed')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === 'feed'
                ? 'bg-slate-800 text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Detection Feed
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'rules'}
            onClick={() => setSubTab('rules')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === 'rules'
                ? 'bg-slate-800 text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Rule Matrix
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'integration'}
            onClick={() => setSubTab('integration')}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === 'integration'
                ? 'bg-slate-800 text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Module API
          </button>
        </div>
      </div>

      <SummaryMetrics summary={summary} />

      {subTab === 'feed' && (
        <div className="space-y-4">
          <FilterToolbar
            riskFilter={riskFilter}
            onRiskFilterChange={setRiskFilter}
            activityFilter={activityFilter}
            onActivityFilterChange={setActivityFilter}
            searchQuery={searchQuery}
            onSearchQueryChange={setSearchQuery}
            summary={summary}
            onExportCsv={handleExportCsv}
            filteredCount={filteredAndSortedResults.length}
          />

          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Demo Dataset + Session Evaluations</span>
            <span className="font-mono tabular-nums">
              Showing {filteredAndSortedResults.length} of {summary.totalEventsScanned} events
            </span>
          </div>

          <div
            className={`grid grid-cols-1 gap-5 ${
              selectedResult ? '2xl:grid-cols-[minmax(0,1fr)_320px]' : ''
            }`}
          >
            <DetectionTable
              results={filteredAndSortedResults}
              selectedEventId={selectedEventId}
              onSelectEvent={(id) => onSelectEventId(id)}
              sortField={sortField}
              sortDirection={sortDirection}
              onSortChange={handleSortChange}
              onResetFilters={handleResetFilters}
            />

            {selectedResult && (
              <EventInspector
                result={selectedResult}
                onClose={() => onSelectEventId(null)}
              />
            )}
          </div>
        </div>
      )}

      {subTab === 'rules' && (
        <RuleMatrixView config={config} onConfigChange={onConfigChange} />
      )}

      {subTab === 'integration' && <ModuleIntegrationView config={config} />}
    </div>
  );
};
