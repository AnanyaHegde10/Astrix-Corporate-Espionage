/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export type ActivityType =
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'FILE_DOWNLOAD'
  | 'EMAIL_FORWARD'
  | 'USB_TRANSFER'
  | 'PRIVILEGE_ESCALATION';

export type DataClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

export type RiskLevel = 'Low Risk' | 'Medium Risk' | 'High Risk';

export interface TelemetryEventDetails {
  failedAttemptCount?: number;
  fileCount?: number;
  dataVolumeMb?: number;
  classification?: DataClassification;
  externalRecipient?: string;
  isExternalDomain?: boolean;
  roleMismatch?: boolean;
  impossibleTravelKm?: number;
}

export interface TelemetryEvent {
  id: string;
  employeeId: string;
  employeeName?: string;
  department?: string;
  activityType: ActivityType;
  timestamp: string;
  ipAddress: string;
  location?: string;
  resource?: string;
  details: TelemetryEventDetails;
}

export interface DetectionConfig {
  workingHoursStart: number;
  workingHoursEnd: number;
  failedLoginThreshold: number;
  bulkDownloadFileThreshold: number;
  bulkDownloadVolumeMbThreshold: number;
  impossibleTravelKmThreshold: number;
}

export interface MatchedRule {
  ruleId: string;
  ruleName: string;
  points: number;
  reason: string;
}

export interface DetectionResult {
  eventId: string;
  employeeId: string;
  employeeName?: string;
  department?: string;
  activityType: ActivityType;
  activityLabel: string;
  timestamp: string;
  ipAddress: string;
  location?: string;
  riskScore: number;
  riskLevel: RiskLevel;
  reason: string;
  suggestedAction: string;
  matchedRules: MatchedRule[];
  rawEvent: TelemetryEvent;
}

export interface EngineSummary {
  totalEventsScanned: number;
  totalDetectedIncidents: number;
  highRiskCount: number;
  mediumRiskCount: number;
  lowRiskCount: number;
  averageRiskScore: number;
}

export interface RuleCatalogEntry {
  ruleId: string;
  ruleName: string;
  summary: string;
  targetRiskLevel: 'Medium Risk' | 'High Risk';
  basePoints: number;
  triggerCondition: string;
}

export const ACTIVITY_LABELS: Record<ActivityType, string> = {
  LOGIN_SUCCESS: 'Account Sign-In',
  LOGIN_FAILED: 'Failed Login Attempt',
  FILE_DOWNLOAD: 'Confidential File Download',
  EMAIL_FORWARD: 'External Email Forward',
  USB_TRANSFER: 'Removable Media Transfer',
  PRIVILEGE_ESCALATION: 'Privilege Role Change',
};

export const DEFAULT_DETECTION_CONFIG: DetectionConfig = {
  workingHoursStart: 8,
  workingHoursEnd: 19,
  failedLoginThreshold: 4,
  bulkDownloadFileThreshold: 10,
  bulkDownloadVolumeMbThreshold: 250,
  impossibleTravelKmThreshold: 800,
};

export const RULE_CATALOG: RuleCatalogEntry[] = [
  {
    ruleId: 'R-01',
    ruleName: 'Multiple Failed Logins',
    summary: 'Repeated failed authentication attempts from a single source.',
    targetRiskLevel: 'High Risk',
    basePoints: 70,
    triggerCondition: 'Failed login count meets or exceeds threshold (default: 4 attempts).',
  },
  {
    ruleId: 'R-02',
    ruleName: 'Bulk Confidential Download',
    summary: 'High-volume file retrieval of confidential or restricted assets.',
    targetRiskLevel: 'High Risk',
    basePoints: 65,
    triggerCondition:
      'Confidential/Restricted download exceeding file count (10+) or volume (250+ MB) threshold.',
  },
  {
    ruleId: 'R-03',
    ruleName: 'Off-Hours System Access',
    summary: 'Authentication or data access outside normal corporate hours.',
    targetRiskLevel: 'Medium Risk',
    basePoints: 35,
    triggerCondition: 'Event timestamp falls outside working hours (default: 08:00–19:00).',
  },
  {
    ruleId: 'R-04',
    ruleName: 'Suspicious File Forwarding',
    summary: 'Sensitive internal records forwarded to an external email domain.',
    targetRiskLevel: 'High Risk',
    basePoints: 72,
    triggerCondition: 'Email forward event targeting an external recipient with Confidential/Restricted data.',
  },
  {
    ruleId: 'R-05',
    ruleName: 'Cross-Department Role Mismatch',
    summary: 'Employee accessed systems or repositories outside their job scope.',
    targetRiskLevel: 'Medium Risk',
    basePoints: 40,
    triggerCondition: 'Telemetry flags activity outside the employee assigned department.',
  },
  {
    ruleId: 'R-06',
    ruleName: 'Impossible Travel Anomaly',
    summary: 'Sign-in originating from a distant location too quickly after prior login.',
    targetRiskLevel: 'Medium Risk',
    basePoints: 45,
    triggerCondition: 'Geo-distance jump meets or exceeds impossible travel threshold (default: 800 km).',
  },
  {
    ruleId: 'R-07',
    ruleName: 'Unusual Removable Media / Privilege Action',
    summary: 'USB data copy or unauthorized privilege escalation attempt.',
    targetRiskLevel: 'Medium Risk',
    basePoints: 50,
    triggerCondition: 'USB transfer or privilege escalation event recorded on protected workstation.',
  },
];

function extractLocalHour(isoTimestamp: string): number {
  const match = isoTimestamp.match(/T(\d{2}):\d{2}/);
  if (match) {
    return Number(match[1]);
  }
  const date = new Date(isoTimestamp);
  return Number.isNaN(date.getTime()) ? 12 : date.getHours();
}

function classifyRiskLevel(score: number): RiskLevel {
  if (score >= 70) return 'High Risk';
  if (score >= 35) return 'Medium Risk';
  return 'Low Risk';
}

function getSuggestedAction(riskLevel: RiskLevel, matchedRules: MatchedRule[], event: TelemetryEvent): string {
  if (riskLevel === 'High Risk') {
    const ruleIds = new Set(matchedRules.map((r) => r.ruleId));
    if (ruleIds.has('R-01')) {
      return 'Temporarily lock account, block suspicious IP, and require MFA password reset.';
    }
    if (ruleIds.has('R-04')) {
      return 'Quarantine outbound email, revoke external share tokens, and notify security lead.';
    }
    if (ruleIds.has('R-02')) {
      return 'Suspend vault access immediately and verify business justification with manager.';
    }
    return `Escalate ${event.employeeId} session for urgent security review and revoke active tokens.`;
  }
  if (riskLevel === 'Medium Risk') {
    return 'Verify activity directly with the employee and supervisor; enable step-up MFA verification.';
  }
  return 'No immediate action required. Continue standard automated audit logging.';
}

export function evaluateActivityEvent(
  event: TelemetryEvent,
  _context?: unknown,
  config: DetectionConfig = DEFAULT_DETECTION_CONFIG
): DetectionResult {
  const matchedRules: MatchedRule[] = [];
  const details = event.details ?? {};
  const classification = details.classification ?? 'INTERNAL';
  const isSensitive = classification === 'CONFIDENTIAL' || classification === 'RESTRICTED';

  // Rule R-01: Multiple failed login attempts
  const failedCount = details.failedAttemptCount ?? (event.activityType === 'LOGIN_FAILED' ? 1 : 0);
  if (failedCount >= config.failedLoginThreshold) {
    const extraAttempts = failedCount - config.failedLoginThreshold;
    const points = Math.min(85, 70 + extraAttempts * 5);
    matchedRules.push({
      ruleId: 'R-01',
      ruleName: 'Multiple Failed Logins',
      points,
      reason: `${failedCount} consecutive failed login attempts exceeded threshold (${config.failedLoginThreshold}).`,
    });
  }

  // Rule R-02: Bulk confidential/restricted file download
  const fileCount = details.fileCount ?? 0;
  const volumeMb = details.dataVolumeMb ?? 0;
  if (
    event.activityType === 'FILE_DOWNLOAD' &&
    isSensitive &&
    (fileCount >= config.bulkDownloadFileThreshold || volumeMb >= config.bulkDownloadVolumeMbThreshold)
  ) {
    matchedRules.push({
      ruleId: 'R-02',
      ruleName: 'Bulk Confidential Download',
      points: 65,
      reason: `Downloaded ${fileCount} ${classification.toLowerCase()} files (${volumeMb} MB) exceeding policy limit.`,
    });
  }

  // Rule R-03: Off-hours access
  const hour = extractLocalHour(event.timestamp);
  if (hour < config.workingHoursStart || hour >= config.workingHoursEnd) {
    const formattedHour = `${String(hour).padStart(2, '0')}:00`;
    matchedRules.push({
      ruleId: 'R-03',
      ruleName: 'Off-Hours System Access',
      points: 35,
      reason: `Activity occurred at ${formattedHour} outside working hours (${config.workingHoursStart}:00–${config.workingHoursEnd}:00).`,
    });
  }

  // Rule R-04: Suspicious external file forwarding
  const hasExternalRecipient = Boolean(details.externalRecipient?.trim()) || Boolean(details.isExternalDomain);
  if (event.activityType === 'EMAIL_FORWARD' && hasExternalRecipient) {
    const points = isSensitive ? 72 : 45;
    matchedRules.push({
      ruleId: 'R-04',
      ruleName: 'Suspicious File Forwarding',
      points,
      reason: `Forwarded ${classification.toLowerCase()} file to external address (${details.externalRecipient ?? 'external domain'}).`,
    });
  }

  // Rule R-05: Cross-department role mismatch
  if (details.roleMismatch) {
    matchedRules.push({
      ruleId: 'R-05',
      ruleName: 'Cross-Department Role Mismatch',
      points: 40,
      reason: 'Accessed sensitive resource outside employee assigned department scope.',
    });
  }

  // Rule R-06: Impossible travel
  const travelKm = details.impossibleTravelKm ?? 0;
  if (travelKm >= config.impossibleTravelKmThreshold) {
    matchedRules.push({
      ruleId: 'R-06',
      ruleName: 'Impossible Travel Anomaly',
      points: 45,
      reason: `Login location shifted ${travelKm.toLocaleString()} km since prior session.`,
    });
  }

  // Rule R-07: USB transfer or privilege escalation
  if (event.activityType === 'USB_TRANSFER' || event.activityType === 'PRIVILEGE_ESCALATION') {
    const points = isSensitive ? 55 : 42;
    matchedRules.push({
      ruleId: 'R-07',
      ruleName:
        event.activityType === 'USB_TRANSFER'
          ? 'Unapproved USB Transfer'
          : 'Privilege Role Change',
      points,
      reason:
        event.activityType === 'USB_TRANSFER'
          ? `Copied ${fileCount || 1} ${classification.toLowerCase()} file(s) to removable USB media.`
          : `Unusual privilege elevation requested on ${event.resource ?? 'production system'}.`,
    });
  }

  const rawScore =
    matchedRules.length === 0
      ? event.activityType === 'LOGIN_FAILED'
        ? 18
        : 8
      : matchedRules.reduce((sum, rule) => sum + rule.points, 0);

  const riskScore = Math.min(100, Math.max(0, rawScore));
  const riskLevel = classifyRiskLevel(riskScore);

  const reason =
    matchedRules.length > 0
      ? matchedRules.map((r) => r.reason).join(' ')
      : 'Routine activity within normal working hours and authorized role permissions.';

  return {
    eventId: event.id,
    employeeId: event.employeeId,
    employeeName: event.employeeName,
    department: event.department,
    activityType: event.activityType,
    activityLabel: ACTIVITY_LABELS[event.activityType],
    timestamp: event.timestamp,
    ipAddress: event.ipAddress,
    location: event.location,
    riskScore,
    riskLevel,
    reason,
    suggestedAction: getSuggestedAction(riskLevel, matchedRules, event),
    matchedRules,
    rawEvent: event,
  };
}

export function evaluateActivityBatch(
  events: TelemetryEvent[],
  config: DetectionConfig = DEFAULT_DETECTION_CONFIG
): DetectionResult[] {
  return events.map((event) => evaluateActivityEvent(event, undefined, config));
}

export class DetectionEngine {
  private readonly config: DetectionConfig;

  constructor(config: Partial<DetectionConfig> = {}) {
    this.config = { ...DEFAULT_DETECTION_CONFIG, ...config };
  }

  evaluateEvent(event: TelemetryEvent): DetectionResult {
    return evaluateActivityEvent(event, undefined, this.config);
  }

  evaluateBatch(events: TelemetryEvent[]): DetectionResult[] {
    return evaluateActivityBatch(events, this.config);
  }

  summarize(results: DetectionResult[]): EngineSummary {
    const totalEventsScanned = results.length;
    const highRiskCount = results.filter((r) => r.riskLevel === 'High Risk').length;
    const mediumRiskCount = results.filter((r) => r.riskLevel === 'Medium Risk').length;
    const lowRiskCount = results.filter((r) => r.riskLevel === 'Low Risk').length;
    const totalDetectedIncidents = highRiskCount + mediumRiskCount;
    const averageRiskScore =
      totalEventsScanned === 0
        ? 0
        : Math.round(results.reduce((sum, r) => sum + r.riskScore, 0) / totalEventsScanned);

    return {
      totalEventsScanned,
      totalDetectedIncidents,
      highRiskCount,
      mediumRiskCount,
      lowRiskCount,
      averageRiskScore,
    };
  }
}

// Clearly labeled demo telemetry events for Checkpoint 1 (15 total: 6 High, 5 Medium, 4 Low)
export const SAMPLE_TELEMETRY_EVENTS: TelemetryEvent[] = [
  {
    id: 'EVT-9012',
    employeeId: 'EMP-5023',
    employeeName: 'Liam Kowalski',
    department: 'Plant Automation',
    activityType: 'FILE_DOWNLOAD',
    timestamp: '2026-12-16T02:18:00-08:00',
    ipAddress: '198.51.100.42',
    location: 'External VPN Node',
    resource: '/vault/scada-control-blueprints',
    details: {
      fileCount: 24,
      dataVolumeMb: 410,
      classification: 'RESTRICTED',
    },
  },
  {
    id: 'EVT-9011',
    employeeId: 'EMP-8120',
    employeeName: 'Clara Voss',
    department: 'Platform Ops',
    activityType: 'LOGIN_FAILED',
    timestamp: '2026-12-16T03:12:00-08:00',
    ipAddress: '185.220.101.99',
    location: 'Unknown Proxy Exit',
    resource: 'Admin SSO Gateway',
    details: {
      failedAttemptCount: 6,
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-9010',
    employeeId: 'EMP-4091',
    employeeName: 'Devon Brooks',
    department: 'Supply Chain',
    activityType: 'FILE_DOWNLOAD',
    timestamp: '2026-12-16T16:05:00-08:00',
    ipAddress: '10.24.18.92',
    location: 'San Francisco HQ',
    resource: '/vault/vendor-contract-pricing',
    details: {
      fileCount: 32,
      dataVolumeMb: 520,
      classification: 'CONFIDENTIAL',
      roleMismatch: true,
    },
  },
  {
    id: 'EVT-9009',
    employeeId: 'EMP-2088',
    employeeName: 'Marcus Chen',
    department: 'Corporate Finance',
    activityType: 'EMAIL_FORWARD',
    timestamp: '2026-12-16T15:20:00-08:00',
    ipAddress: '10.24.12.40',
    location: 'San Francisco HQ',
    resource: 'Supplier_Payment_Schedule.xlsx',
    details: {
      classification: 'CONFIDENTIAL',
      externalRecipient: 'personal.backup@proton.me',
      isExternalDomain: true,
      fileCount: 1,
      dataVolumeMb: 14,
    },
  },
  {
    id: 'EVT-9008',
    employeeId: 'EMP-6174',
    employeeName: 'Nadia Al-Mansoor',
    department: 'Water Quality Ops',
    activityType: 'USB_TRANSFER',
    timestamp: '2026-12-16T21:40:00-08:00',
    ipAddress: '10.28.4.19',
    location: 'Treatment Plant Terminal 2',
    resource: 'Dosing_Calibration_Logs.zip',
    details: {
      fileCount: 8,
      dataVolumeMb: 95,
      classification: 'RESTRICTED',
    },
  },
  {
    id: 'EVT-9007',
    employeeId: 'EMP-7731',
    employeeName: 'Owen Park',
    department: 'IT Infrastructure',
    activityType: 'LOGIN_FAILED',
    timestamp: '2026-12-16T11:14:00-08:00',
    ipAddress: '203.0.113.77',
    location: 'Remote ISP',
    resource: 'SCADA Telemetry Portal',
    details: {
      failedAttemptCount: 5,
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-9006',
    employeeId: 'EMP-1042',
    employeeName: 'Elena Vance',
    department: 'Core R&D',
    activityType: 'LOGIN_SUCCESS',
    timestamp: '2026-12-16T02:25:00-08:00',
    ipAddress: '172.16.44.11',
    location: 'San Jose VPN',
    resource: 'Source Code Mirror',
    details: {
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-9005',
    employeeId: 'EMP-3390',
    employeeName: 'Tariq Haddad',
    department: 'Procurement',
    activityType: 'LOGIN_SUCCESS',
    timestamp: '2026-12-16T13:10:00-08:00',
    ipAddress: '192.0.2.155',
    location: 'Frankfurt Relay',
    resource: 'ERP Vendor Portal',
    details: {
      impossibleTravelKm: 9100,
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-9004',
    employeeId: 'EMP-5518',
    employeeName: 'Hannah Kim',
    department: 'Marketing',
    activityType: 'FILE_DOWNLOAD',
    timestamp: '2026-12-16T14:02:00-08:00',
    ipAddress: '10.24.30.18',
    location: 'San Francisco HQ',
    resource: '/engineering/cad-drawings',
    details: {
      fileCount: 3,
      dataVolumeMb: 18,
      classification: 'CONFIDENTIAL',
      roleMismatch: true,
    },
  },
  {
    id: 'EVT-9003',
    employeeId: 'EMP-9045',
    employeeName: 'Rohan Deshmukh',
    department: 'Facility Ops',
    activityType: 'PRIVILEGE_ESCALATION',
    timestamp: '2026-12-16T17:45:00-08:00',
    ipAddress: '10.24.51.10',
    location: 'Plant Control Room',
    resource: 'Admin Root Group',
    details: {
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-9002',
    employeeId: 'EMP-2204',
    employeeName: 'Sofia Rossi',
    department: 'HR Operations',
    activityType: 'EMAIL_FORWARD',
    timestamp: '2026-12-16T12:30:00-08:00',
    ipAddress: '10.24.11.67',
    location: 'San Francisco HQ',
    resource: 'Shift_Roster_Draft.pdf',
    details: {
      classification: 'INTERNAL',
      externalRecipient: 'contractor.review@gmail.com',
      isExternalDomain: true,
      fileCount: 1,
    },
  },
  {
    id: 'EVT-9001',
    employeeId: 'EMP-3115',
    employeeName: 'Priya Nair',
    department: 'Legal & Compliance',
    activityType: 'LOGIN_SUCCESS',
    timestamp: '2026-12-16T10:15:00-08:00',
    ipAddress: '10.24.08.15',
    location: 'San Francisco HQ',
    resource: 'Corporate SSO',
    details: {
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-9000',
    employeeId: 'EMP-1189',
    employeeName: 'Lucas Meyer',
    department: 'Water Quality Ops',
    activityType: 'FILE_DOWNLOAD',
    timestamp: '2026-12-16T09:40:00-08:00',
    ipAddress: '10.28.4.12',
    location: 'Treatment Plant Terminal 1',
    resource: '/reports/daily-turbidity-summary.pdf',
    details: {
      fileCount: 1,
      dataVolumeMb: 4,
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-8999',
    employeeId: 'EMP-6402',
    employeeName: 'Maya Lin',
    department: 'Manufacturing',
    activityType: 'LOGIN_FAILED',
    timestamp: '2026-12-16T11:50:00-08:00',
    ipAddress: '10.24.22.90',
    location: 'Factory Floor Terminal',
    resource: 'Inventory Dashboard',
    details: {
      failedAttemptCount: 1,
      classification: 'INTERNAL',
    },
  },
  {
    id: 'EVT-8998',
    employeeId: 'EMP-7012',
    employeeName: 'Daniel Okafor',
    department: 'Sustainability',
    activityType: 'LOGIN_SUCCESS',
    timestamp: '2026-12-16T15:05:00-08:00',
    ipAddress: '10.24.14.23',
    location: 'San Francisco HQ',
    resource: 'ESG Supply Ledger',
    details: {
      classification: 'PUBLIC',
    },
  },
];
