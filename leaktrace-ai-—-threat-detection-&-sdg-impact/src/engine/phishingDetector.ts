/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export type PhishingRiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export type PhishingRuleCategory = 'Suspicious Sender' | 'Suspicious Message' | 'Suspicious Links';

export interface PhishingEmailInput {
  senderName: string;
  senderEmail: string;
  subject: string;
  message: string;
  optionalUrl?: string;
}

export interface PhishingFinding {
  id: string;
  category: PhishingRuleCategory;
  title: string;
  explanation: string;
  points: number;
}

export interface PhishingAnalysisResult {
  id: string;
  analyzedAt: string;
  input: PhishingEmailInput;
  riskScore: number;
  riskLevel: PhishingRiskLevel;
  findings: PhishingFinding[];
  recommendedAction: string;
  disclaimer: string;
  isDemo?: boolean;
  sdgTag?: 'SDG 6' | 'SDG 9' | 'SDG 12';
}

export interface PhishingDemoPreset {
  id: string;
  label: string;
  sdgLabel: string;
  input: PhishingEmailInput;
}

export const PHISHING_DETECTOR_DISCLAIMER =
  'Rule-based detection identifies common phishing and impersonation indicators (sender mismatches, urgent credential/payment requests, and risky URLs). It helps reduce human error but cannot guarantee detection of every sophisticated or zero-day phishing email.';

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'mail.ru',
  'yandex.com',
  'gmx.com',
  'zoho.com',
]);

const HIGH_RISK_TLDS = ['.xyz', '.top', '.click', '.tk', '.ru', '.info', '.loan', '.gq', '.zip'];

const URL_SHORTENERS = [
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'rebrand.ly',
  'cutt.ly',
  'shorturl.at',
];

const OFFICIAL_ROLE_KEYWORDS = [
  'it ',
  'helpdesk',
  'support',
  'security',
  'admin',
  'maintenance',
  'scada',
  'water',
  'utility',
  'finance',
  'payroll',
  'hr',
  'supplier',
  'procurement',
  'vendor',
  'bank',
  'microsoft',
  'google',
];

const LOOKALIKE_BRAND_PATTERNS: { pattern: RegExp; note: string }[] = [
  { pattern: /micr[0o]s[0o]ft|rnicrosoft/i, note: 'Lookalike spelling resembling "Microsoft"' },
  { pattern: /g[0o]{2}gle|gmai1/i, note: 'Lookalike spelling resembling "Google/Gmail"' },
  { pattern: /paypa[1l]|payp4l/i, note: 'Lookalike spelling resembling "PayPal"' },
  { pattern: /aquaf[1l][0o]w|water-?utility-?verify|scada-?portal-?alert/i, note: 'Suspicious infrastructure impersonation domain' },
  { pattern: /(secure|verify|login|update|billing|support)[-_].*(portal|account|auth|pay|check)/i, note: 'Deceptive multi-word verification domain pattern' },
];

function extractDomainFromEmail(email: string): string {
  const atIndex = email.lastIndexOf('@');
  if (atIndex === -1) return '';
  return email.slice(atIndex + 1).trim().toLowerCase();
}

function extractUrlsFromText(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s<>"')]+/gi);
  return matches ? matches.map((u) => u.trim()) : [];
}

function extractHostFromUrl(rawUrl: string): string {
  try {
    const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    return new URL(normalized).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function getBaseDomain(domain: string): string {
  const parts = domain.split('.').filter(Boolean);
  if (parts.length <= 2) return domain;
  return parts.slice(-2).join('.');
}

function checkSuspiciousSender(senderName: string, senderEmail: string): PhishingFinding[] {
  const findings: PhishingFinding[] = [];
  const cleanName = senderName.trim().toLowerCase();
  const cleanEmail = senderEmail.trim().toLowerCase();
  const emailDomain = extractDomainFromEmail(cleanEmail);
  const localPart = cleanEmail.split('@')[0] ?? '';

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(cleanEmail)) {
    findings.push({
      id: 'SND-01',
      category: 'Suspicious Sender',
      title: 'Malformed Sender Address',
      explanation: `Sender email "${senderEmail}" does not follow a valid standard email format.`,
      points: 30,
    });
    return findings;
  }

  // 1. Display name claims an official/corporate/utility role while using free webmail
  const claimsOfficialRole = OFFICIAL_ROLE_KEYWORDS.some((kw) => cleanName.includes(kw));
  if (claimsOfficialRole && FREE_WEBMAIL_DOMAINS.has(emailDomain)) {
    findings.push({
      id: 'SND-02',
      category: 'Suspicious Sender',
      title: 'Display Name & Email Domain Mismatch',
      explanation: `Display name "${senderName}" claims an official or vendor role, but uses a public webmail domain (${emailDomain}).`,
      points: 35,
    });
  } else if (cleanName.length >= 4) {
    // Check if display name includes a clear brand/company word that does not match email domain or local part
    const nameTokens = cleanName
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((t) => t.length >= 4 && !['team', 'dept', 'department', 'desk', 'alert', 'notice'].includes(t));
    const domainAndLocal = `${emailDomain} ${localPart}`;
    const hasAnyTokenMatch = nameTokens.some((token) => domainAndLocal.includes(token));
    if (nameTokens.length > 0 && !hasAnyTokenMatch) {
      findings.push({
        id: 'SND-03',
        category: 'Suspicious Sender',
        title: 'Unrelated Display Name & Email Address',
        explanation: `Display name "${senderName}" does not align with sender address "${senderEmail}".`,
        points: 20,
      });
    }
  }

  // 2. High-risk / uncommon TLD or suspicious digits in domain
  const matchedTld = HIGH_RISK_TLDS.find((tld) => emailDomain.endsWith(tld));
  if (matchedTld) {
    findings.push({
      id: 'SND-04',
      category: 'Suspicious Sender',
      title: 'High-Risk Sender Domain Extension',
      explanation: `Sender domain "${emailDomain}" uses "${matchedTld}", a domain extension frequently abused in phishing campaigns.`,
      points: 25,
    });
  }

  // 3. Lookalike / typosquatted domain check
  const lookalikeMatch = LOOKALIKE_BRAND_PATTERNS.find((entry) => entry.pattern.test(emailDomain));
  if (lookalikeMatch) {
    findings.push({
      id: 'SND-05',
      category: 'Suspicious Sender',
      title: 'Possible Lookalike Domain',
      explanation: `${lookalikeMatch.note} detected in sender domain "${emailDomain}".`,
      points: 35,
    });
  } else if (/[0-9]/.test(emailDomain) && claimsOfficialRole) {
    findings.push({
      id: 'SND-06',
      category: 'Suspicious Sender',
      title: 'Numeric Substitution in Sender Domain',
      explanation: `Sender domain "${emailDomain}" contains numbers alongside an official display name, which can indicate a lookalike domain.`,
      points: 20,
    });
  }

  return findings;
}

function checkSuspiciousMessage(subject: string, message: string): PhishingFinding[] {
  const findings: PhishingFinding[] = [];
  const combined = `${subject} ${message}`.toLowerCase();

  const urgencyPhrases = [
    'urgent',
    'immediately',
    'within 24 hours',
    'within 12 hours',
    'account suspended',
    'will be suspended',
    'final warning',
    'action required',
    'unauthorized access',
    'expire today',
    'locked immediately',
    'overdue penalty',
  ];
  const matchedUrgency = urgencyPhrases.filter((phrase) => combined.includes(phrase));
  if (matchedUrgency.length > 0) {
    findings.push({
      id: 'MSG-01',
      category: 'Suspicious Message',
      title: 'Urgent or Threatening Language',
      explanation: `Uses pressure tactics (${matchedUrgency.slice(0, 3).map((p) => `"${p}"`).join(', ')}) to rush the reader into acting without verifying.`,
      points: Math.min(30, 18 + (matchedUrgency.length - 1) * 6),
    });
  }

  const credentialOrBankPhrases = [
    'password',
    'otp',
    'one-time code',
    'verification code',
    'pin code',
    'mfa code',
    'bank details',
    'bank account',
    'wire transfer',
    'routing number',
    'iban',
    'swift code',
    'credit card',
    'update payment',
    'purchase order payment',
    'login credentials',
  ];
  const matchedSensitive = credentialOrBankPhrases.filter((phrase) => combined.includes(phrase));
  if (matchedSensitive.length > 0) {
    findings.push({
      id: 'MSG-02',
      category: 'Suspicious Message',
      title: 'Requests Credentials, OTP, or Banking Changes',
      explanation: `Requests sensitive information or financial changes (${matchedSensitive.slice(0, 3).map((p) => `"${p}"`).join(', ')}).`,
      points: 35,
    });
  }

  const misleadingLures = [
    'click here to verify',
    'confirm your identity',
    'verify your account',
    'reset your password',
    'download the attached invoice',
    'avoid service disconnection',
    'mandatory compliance update',
  ];
  const matchedLures = misleadingLures.filter((phrase) => combined.includes(phrase));
  if (matchedLures.length > 0) {
    findings.push({
      id: 'MSG-03',
      category: 'Suspicious Message',
      title: 'Misleading Verification or Action Lure',
      explanation: `Includes common phishing call-to-action phrasing (${matchedLures.slice(0, 2).map((p) => `"${p}"`).join(', ')}).`,
      points: 20,
    });
  }

  return findings;
}

function checkSuspiciousLinks(
  senderEmail: string,
  message: string,
  optionalUrl?: string
): PhishingFinding[] {
  const findings: PhishingFinding[] = [];
  const candidateUrls: string[] = [];

  if (optionalUrl && optionalUrl.trim()) {
    candidateUrls.push(optionalUrl.trim());
  }
  for (const inlineUrl of extractUrlsFromText(message)) {
    if (!candidateUrls.includes(inlineUrl)) {
      candidateUrls.push(inlineUrl);
    }
  }

  if (candidateUrls.length === 0) {
    return findings;
  }

  const senderDomain = extractDomainFromEmail(senderEmail);
  const senderBaseDomain = getBaseDomain(senderDomain);

  for (const rawUrl of candidateUrls) {
    const host = extractHostFromUrl(rawUrl);
    if (!host) {
      findings.push({
        id: 'LNK-01',
        category: 'Suspicious Links',
        title: 'Malformed URL Detected',
        explanation: `The link "${rawUrl}" could not be parsed as a standard web address.`,
        points: 20,
      });
      continue;
    }

    // Shortened URL check
    if (URL_SHORTENERS.some((shortener) => host === shortener || host.endsWith(`.${shortener}`))) {
      findings.push({
        id: 'LNK-02',
        category: 'Suspicious Links',
        title: 'Shortened URL Hides True Destination',
        explanation: `Link "${rawUrl}" uses URL shortener (${host}), masking the final landing page.`,
        points: 30,
      });
    }

    // Raw IP address URL
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      findings.push({
        id: 'LNK-03',
        category: 'Suspicious Links',
        title: 'Direct IP Address Link',
        explanation: `Link "${rawUrl}" points to a raw IP address (${host}) instead of an official domain name.`,
        points: 35,
      });
    }

    // Unencrypted HTTP
    if (/^http:\/\//i.test(rawUrl)) {
      findings.push({
        id: 'LNK-04',
        category: 'Suspicious Links',
        title: 'Unencrypted HTTP Link',
        explanation: `Link "${rawUrl}" uses unencrypted HTTP instead of HTTPS.`,
        points: 15,
      });
    }

    // Domain mismatch with sender domain
    const linkBaseDomain = getBaseDomain(host);
    if (senderBaseDomain && linkBaseDomain && senderBaseDomain !== linkBaseDomain) {
      findings.push({
        id: 'LNK-05',
        category: 'Suspicious Links',
        title: 'Link Domain Differs From Sender Domain',
        explanation: `URL points to "${host}", which does not match the sender domain "${senderDomain}".`,
        points: 25,
      });
    }

    // Lookalike or risky TLD in link
    const riskyLinkTld = HIGH_RISK_TLDS.find((tld) => host.endsWith(tld));
    const lookalikeLink = LOOKALIKE_BRAND_PATTERNS.find((entry) => entry.pattern.test(host));
    if (riskyLinkTld || lookalikeLink) {
      findings.push({
        id: 'LNK-06',
        category: 'Suspicious Links',
        title: 'Unsafe-Looking Link Domain',
        explanation: lookalikeLink
          ? `${lookalikeLink.note} found in link "${host}".`
          : `Link domain "${host}" uses high-risk extension "${riskyLinkTld}".`,
        points: 25,
      });
    }
  }

  return findings;
}

function getPhishingRecommendation(riskLevel: PhishingRiskLevel, findings: PhishingFinding[]): string {
  if (riskLevel === 'HIGH') {
    const hasBank = findings.some((f) => f.id === 'MSG-02');
    if (hasBank) {
      return 'Do NOT click any links, share passwords/OTPs, or update banking details. Verify the request via an official phone number or known internal directory, and report this email to Security.';
    }
    return 'Do NOT open links or reply. Block the sender domain, alert your IT/Security team immediately, and warn colleagues who may have received the same lure.';
  }
  if (riskLevel === 'MEDIUM') {
    return 'Treat this email with caution. Confirm the sender identity through a separate trusted channel before clicking links or sharing any operational details.';
  }
  return 'No major phishing rules triggered, though you should always confirm unexpected requests before sharing sensitive data.';
}

export function analyzePhishingEmail(
  input: PhishingEmailInput,
  options?: { id?: string; analyzedAt?: string; isDemo?: boolean; sdgTag?: 'SDG 6' | 'SDG 9' | 'SDG 12' }
): PhishingAnalysisResult {
  const senderFindings = checkSuspiciousSender(input.senderName, input.senderEmail);
  const messageFindings = checkSuspiciousMessage(input.subject, input.message);
  const linkFindings = checkSuspiciousLinks(input.senderEmail, input.message, input.optionalUrl);

  const allFindings = [...senderFindings, ...messageFindings, ...linkFindings];
  const rawScore = allFindings.reduce((total, item) => total + item.points, 0);
  const riskScore = Math.min(100, Math.max(0, rawScore));

  let riskLevel: PhishingRiskLevel = 'LOW';
  if (riskScore >= 70) {
    riskLevel = 'HIGH';
  } else if (riskScore >= 35) {
    riskLevel = 'MEDIUM';
  }

  return {
    id: options?.id ?? `PHISH-${Math.floor(1000 + Math.random() * 8999)}`,
    analyzedAt: options?.analyzedAt ?? new Date().toISOString(),
    input: {
      senderName: input.senderName.trim(),
      senderEmail: input.senderEmail.trim(),
      subject: input.subject.trim(),
      message: input.message.trim(),
      optionalUrl: input.optionalUrl?.trim() || undefined,
    },
    riskScore,
    riskLevel,
    findings: allFindings,
    recommendedAction: getPhishingRecommendation(riskLevel, allFindings),
    disclaimer: PHISHING_DETECTOR_DISCLAIMER,
    isDemo: options?.isDemo,
    sdgTag: options?.sdgTag,
  };
}

export const PHISHING_DEMO_PRESETS: PhishingDemoPreset[] = [
  {
    id: 'preset-sdg9',
    label: 'IT Credential Reset (SDG 9)',
    sdgLabel: 'SDG 9 · Industrial Infrastructure',
    input: {
      senderName: 'Corporate IT Helpdesk',
      senderEmail: 'it-alert@micr0soft-support-verify.xyz',
      subject: 'URGENT: SCADA Engineering Account Suspended Within 24 Hours',
      message:
        'Unauthorized access detected on your manufacturing portal. Click here to verify your login credentials and enter your password and OTP immediately to avoid lockout.',
      optionalUrl: 'https://bit.ly/scada-verify-reset',
    },
  },
  {
    id: 'preset-sdg6',
    label: 'Water Maintenance Lure (SDG 6)',
    sdgLabel: 'SDG 6 · Water Infrastructure',
    input: {
      senderName: 'AquaFlow Maintenance Support',
      senderEmail: 'dispatch.aquaflow@gmail.com',
      subject: 'Action Required: Telemetry Sensor Calibration Patch',
      message:
        'Your water treatment terminal needs a mandatory compliance update. Confirm your identity and enter your MFA code using the maintenance link before shift change.',
      optionalUrl: 'http://198.51.100.24/water-login',
    },
  },
  {
    id: 'preset-sdg12',
    label: 'Fake Supplier Bank Change (SDG 12)',
    sdgLabel: 'SDG 12 · Supply Chain',
    input: {
      senderName: 'Apex Raw Materials Billing',
      senderEmail: 'accounts@apex-billing-update.top',
      subject: 'Urgent Invoice #PO-8841: Update Bank Account Details',
      message:
        'Due to an audit, please update our bank details and routing number for tomorrow purchase order payment immediately to avoid overdue penalty.',
      optionalUrl: 'https://tinyurl.com/vendor-bank-form',
    },
  },
  {
    id: 'preset-safe',
    label: 'Normal Internal Memo',
    sdgLabel: 'Baseline Safe Example',
    input: {
      senderName: 'Plant Operations Desk',
      senderEmail: 'operations@greengrid-plant.com',
      subject: 'Weekly Preventive Maintenance Schedule',
      message:
        'Hello team, please find the updated maintenance roster on the internal intranet ahead of Friday morning shift.',
      optionalUrl: 'https://intranet.greengrid-plant.com/schedule',
    },
  },
];

export const SAMPLE_PHISHING_ANALYSES: PhishingAnalysisResult[] = [
  analyzePhishingEmail(PHISHING_DEMO_PRESETS[0].input, {
    id: 'PHISH-4012',
    analyzedAt: '2026-12-16T08:42:00-08:00',
    isDemo: true,
    sdgTag: 'SDG 9',
  }),
  analyzePhishingEmail(PHISHING_DEMO_PRESETS[1].input, {
    id: 'PHISH-4011',
    analyzedAt: '2026-12-16T10:15:00-08:00',
    isDemo: true,
    sdgTag: 'SDG 6',
  }),
  analyzePhishingEmail(PHISHING_DEMO_PRESETS[2].input, {
    id: 'PHISH-4010',
    analyzedAt: '2026-12-16T13:20:00-08:00',
    isDemo: true,
    sdgTag: 'SDG 12',
  }),
  analyzePhishingEmail(PHISHING_DEMO_PRESETS[3].input, {
    id: 'PHISH-4009',
    analyzedAt: '2026-12-16T14:50:00-08:00',
    isDemo: true,
  }),
];
