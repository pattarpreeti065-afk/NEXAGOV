export type NexaPage =
  | 'home'
  | 'dashboard'
  | 'website-scanner'
  | 'ai-intelligence'
  | 'auto-fix-studio'
  | 'citizen-experience-lab'
  | 'reports-verification';

export const NEXA_IMAGES = {
  heroParliament:
    'https://lh3.googleusercontent.com/aida/ALJJyrBt1VXUXQIivCX1ZnUM3VJp3e_cWcFS5HYgblQwBuTpkPJZpYmZWiqRoeAGobvu2uBSEEUBcL0dVnDPDnVagavgRttKZSlmKfvrNlUHWWFWqUGR8Gaf3-7Tmwk3LVApefTfJMkB5InugpIo51tZR8BJck9IMPH99wriT-ssMAIxB0MfRECeS6xVIDNr-rvSAcB4CPBxAmSLEtY6cn43uObPmvHx8cKBQGYMQ0hJEbHkCap1c2tRZqsFrRk',
  neonRibbons:
    'https://lh3.googleusercontent.com/aida/ALJJyrB2Wv3DgDMdbu0h-O74JKZ7tRRHg-c7Og6SgUz3KiD_6J_algfMJ8Wo3L36A4FH6aU2LuYDZHsnxNN4CDZ57JZp-bTbu6HiGp_2_iCagDcyasBWOXmpRU1r-Nm1TeDyjTHAUTInXKMVrvGlnrECpz5YgEIPSpn8_yej5TKjz3zz2AJ7a5hT87cXFMzZAcVI_fTlPxabr1TCi_gnqalttez-iPHoEv7YU679sSKs-gGTXcKib8GnYZ66Kufy',
  bannerScanner:
    'https://lh3.googleusercontent.com/aida/ALJJyrCkoO_tJ7KOjOkJmbLQf6kCWGjQoEqJZqRLiVW7RqegnPDdjGts3DdsHmAYo6N6kW7rEtKw_7WMamRkRLZLi8Soa6-ABlAYDdoSsKRdIAplCpFy4g_HrFAaHlIIWcE_8_SoyA7JuPfCy5bIp7yldKufu0PxDx1dAsfPQUNtYWqbL0vM-VcVV6rBl4h_k7zDCLCpwZCHNI2b9mKoJx6k7ugRmS6qF2r2DeIqsyWMJQmiUgKsPQAsGPGQQQ',
  bannerDashboard:
    'https://lh3.googleusercontent.com/aida/ALJJyrBrQ-jPTt4IpCVZfw8giKbA6g_w9hkepWFU1gor0qZoX8n3EWGhHyo4MFGhBWFaT57oTwqVUxOg62lsicbsR0fJ00_cEc1Hw1wAyMZxTd5JXC5Z7VVuBTPl5DLqpbFXbLBGaMFaCJlcYvYDU3rXZxSUU1v5bQPREccoXkrhGydy4h1Xx5h-V5WycsclEXv8CP5YF2panO4sbTqOP_UQtpy2CvaQyKzNY3zOOAv1Zm8dbrkrzm4aiozvbpps',
  bannerAi:
    'https://lh3.googleusercontent.com/aida/ALJJyrDE-ozFJ6u7R6b7r93aVUcRuPbaL8QoLK27a43fnyUD9YQLGzHaPlBE5IX8DzRDUa0Mi3Y_Ks-_my1IS9_BzeA0ESww9zQ2W2WPkPBmitHvIhYhghI6P_p64k-doT06bKIS7KVsszLg7UQ3Sk2286ngW468IrgNfzKWdreNAimrRl93C4CmIsl78dDjCjRlGqO1QekXgURAyry6PvJMpgFpJqYfPFGEjbqC75Gk1xcriOHJzw',
  bannerAutofix:
    'https://lh3.googleusercontent.com/aida/ALJJyrA8q6rfjAdEP3GFECN3oAjlymaoQYWyTIUc6PMIzjvd-VQVfE8460CqSQbvG13xHbxrdWipNgtBnekGy-L9ZyFIg6PHyoVzb8dqJasOeLPDWIBzrWHVzMedlAG8jWs8XossY_dRwwMNhy-LY1Fx-QmTyVJ666RzN2s0D9zQFVoWoxaK9EzrffA0j4aNXE-MobUK9OKgdmvKthVOayqvLKLuTTzJA7GFIFtCB7A9ZJOu8gY97oYEtY1J',
  bannerCitizen:
    'https://lh3.googleusercontent.com/aida/ALJJyrCNvC90q_NysT6kRYl1FiqEtxTWVEIIkcdiXshVQ20CIhNT6WZLKSyjTTvIfNzMyK_r9YHGLLzkxCz2EqDUdrJaRT-CbIOLsS9lWYalOkXzeZ_m50cdcthsFhvAfMFLvuRkkgjYZhRENCKpKsfyUJf2OQYGXSBcNwQ6IFauKPxvvaQ-6sEQv0eRSZ2lpGYjg4zdK4gHu-7wg5xKkP6Xohj5d9oJerlAfWxYeui-evQd2a9gL6AOHFNEow',
  bannerReports:
    'https://lh3.googleusercontent.com/aida/ALJJyrBnIY4xpiy24-tU5viFo8ccW6C1m2AlXaIdgRBKKdopSsOru1MsRFXmbKm8kUyjxPKMMVBh2A4QjHv0RnYPlXdYnRZZXxz3-YON17xTghFzdPE9z__6GkZItT05dnn-t9-W9yiPyKmR0Ak5Qpps0X4uU40L1CklnRKLwRF1f1J_32hU1y3FOqI4grZqMHINQlqA-YWLT06UKC96Gk_KLJf0Tn-X8O2Megnlfl9-DJnYxWfqLR5Ebh0nMg',
  dashboardBannerParliament:
    'https://lh3.googleusercontent.com/aida/ALJJyrAItbPAjbBnYsZr4-FYNTdtGescBjYHg4gQ44ygKhoIGiq24c99uzWOvxzhDgPPaoGOP1vU9g0atgpge0ahTFlCJxMaQRcjVL9yHBhE_PWznTPihSYfyNCYkfSX2mKOnCW0nuoWv-2wkQOXhySd-06NwZ5rZZAIcINvEnBDFhwaCYV3eeK2u8DaWLOep0Aasq2CREACYqsiluI0lnIe3CZLCeY_2tI9J-HEChH5n8wu70iLg2QhV6XXrF_8biEFRqJlhOtZiPw',
} as const;

export type IssueSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface DetectedIssue {
  id: string;
  title: string;
  severity: IssueSeverity;
  category: string;
  clause: string;
  fixIndex?: number;
  actionType: 'autofix' | 'inspect';
}

export const INITIAL_ISSUES: DetectedIssue[] = [
  {
    id: 'iss-1',
    title: 'Missing <html lang> Declaration',
    severity: 'critical',
    category: 'Indian-Language & Screen Reader',
    clause: 'Critical • Indian-Language & Screen Reader',
    fixIndex: 1,
    actionType: 'autofix',
  },
  {
    id: 'iss-2',
    title: 'Low Contrast Secondary Navigation',
    severity: 'high',
    category: 'WCAG 2.1 AA 1.4.3',
    clause: 'High • WCAG 2.1 AA 1.4.3 (3.1:1)',
    fixIndex: 2,
    actionType: 'autofix',
  },
  {
    id: 'iss-3',
    title: 'Missing Alt Text on Banner Emblem',
    severity: 'medium',
    category: 'GIGW Clause 5.2.1',
    clause: 'Medium • GIGW Clause 5.2.1',
    fixIndex: 0,
    actionType: 'autofix',
  },
  {
    id: 'iss-4',
    title: 'Missing Referrer-Policy Header',
    severity: 'low',
    category: 'Security Best Practice',
    clause: 'Low • Security Best Practice',
    actionType: 'inspect',
  },
];

export interface AutoFixItem {
  id: number;
  pillLabel: string;
  orig: string;
  fixed: string;
  clauseTitle: string;
  explanation: string;
  summaryPoints: string[];
  applied: boolean;
}

export const INITIAL_FIXES: AutoFixItem[] = [
  {
    id: 0,
    pillLabel: '1. Missing alt text',
    orig: `1  <img src="logo.png">`,
    fixed: `1  <img src="logo.png"\n2       alt="Government Logo">`,
    clauseTitle: 'Why this fix matters (GIGW Clause 5.2.1)',
    explanation:
      'Adding descriptive alt text ensures screen readers announce the official emblem to visually impaired citizens.',
    summaryPoints: [
      'Added descriptive alt text',
      'WCAG 2.1 AA compliant',
      'Zero layout regressions',
    ],
    applied: false,
  },
  {
    id: 1,
    pillLabel: '2. Missing <html lang>',
    orig: `1  <html>`,
    fixed: `1  <html lang="en">`,
    clauseTitle: 'Why this fix matters (GIGW Clause 7.1)',
    explanation:
      'Declaring the document language lets screen readers and translation tools pronounce content accurately (GIGW 7.1).',
    summaryPoints: [
      'Added root lang="en" attribute',
      'Enables Bhashini & screen reader detection',
      'WCAG 3.1.1 Level A compliant',
    ],
    applied: false,
  },
  {
    id: 2,
    pillLabel: '3. Button Contrast',
    orig: `1  <button style="color:#94A3B8">`,
    fixed: `1  <button class="bg-light-primary text-light-on-primary">`,
    clauseTitle: 'Why this fix matters (WCAG 2.1 AA 1.4.3)',
    explanation:
      'Upgrading button contrast to >= 4.5:1 resolves WCAG 2.1 AA 1.4.3 readability failures for low-vision citizens.',
    summaryPoints: [
      'Raised foreground contrast to 11.4:1',
      'WCAG 2.1 AA 1.4.3 verified',
      'Accessible focus ring preserved',
    ],
    applied: false,
  },
];

export interface SimulationMode {
  id: string;
  label: string;
  sublabel: string;
  previewTitle: string;
  insight: string;
  usabilityScore: string;
  icon: string;
  iconBgClass: string;
}

export const SIMULATION_MODES: SimulationMode[] = [
  {
    id: 'low-vision',
    label: 'Low Vision',
    sublabel: 'Magnify',
    previewTitle: 'Low Vision Simulation',
    insight: 'Blur & 150% zoom test active — headings remain legible.',
    usabilityScore: '95% Citizen Usability Score',
    icon: 'visibility',
    iconBgClass: 'nexa-btn-glow text-[#FFFFFF]',
  },
  {
    id: 'color-blindness',
    label: 'Color Blindness',
    sublabel: 'Contrast',
    previewTitle: 'Color Blindness Simulation',
    insight: 'Deuteranopia filter active — status relies on icons + text.',
    usabilityScore: '94% Non-Hue Clarity Score',
    icon: 'palette',
    iconBgClass: 'bg-warning-container text-warning',
  },
  {
    id: 'keyboard-only',
    label: 'Keyboard-Only',
    sublabel: 'Tab flow',
    previewTitle: 'Keyboard-Only Navigation',
    insight: 'Tab-order focus rings verified across 18 interactive controls.',
    usabilityScore: '100% Keyboard Reachability',
    icon: 'keyboard',
    iconBgClass: 'bg-light-secondary-container text-[#002E92]',
  },
  {
    id: 'screen-reader',
    label: 'Screen Reader',
    sublabel: 'ARIA audio',
    previewTitle: 'Screen Reader Preview',
    insight: 'ARIA landmarks & alt text read-aloud sequence verified.',
    usabilityScore: '96% Landmark Hierarchy Score',
    icon: 'volume_up',
    iconBgClass: 'bg-light-secondary-container text-[#002E92]',
  },
  {
    id: 'mobile',
    label: 'Mobile Experience',
    sublabel: '390px view',
    previewTitle: 'Mobile Experience',
    insight: '390px responsive viewport — zero horizontal overflow.',
    usabilityScore: '98% Touch Target Score',
    icon: 'smartphone',
    iconBgClass: 'bg-success-container text-success',
  },
  {
    id: 'low-bandwidth',
    label: 'Low Bandwidth',
    sublabel: '3G rural',
    previewTitle: 'Low Bandwidth Simulation',
    insight: '3G throttle (400 kbps) — core content loads in 1.8s.',
    usabilityScore: '91% Rural Delivery Score',
    icon: 'speed',
    iconBgClass: 'bg-light-error-container text-light-error',
  },
];

export interface ScanRecord {
  id: string;
  dateTime: string;
  url: string;
  beforeScore: number;
  afterScore: number;
  status: 'Verified' | 'Pending Re-scan' | 'Compliant' | 'Needs Review';
  certificateId: string;
  resolvedCount: number;
  remainingCount: number;
}

export const INITIAL_SCAN_RECORDS: ScanRecord[] = [
  {
    id: 'scan-1',
    dateTime: '24 Apr 2025, 10:30 AM',
    url: 'https://india.gov.in',
    beforeScore: 76,
    afterScore: 94,
    status: 'Verified',
    certificateId: 'NX-2025-04',
    resolvedCount: 62,
    remainingCount: 22,
  },
  {
    id: 'scan-2',
    dateTime: '22 Apr 2025, 02:15 PM',
    url: 'https://digitalindia.gov.in',
    beforeScore: 71,
    afterScore: 87,
    status: 'Pending Re-scan',
    certificateId: 'NX-2025-03',
    resolvedCount: 48,
    remainingCount: 31,
  },
  {
    id: 'scan-3',
    dateTime: '20 Apr 2025, 11:50 AM',
    url: 'https://mygov.in',
    beforeScore: 82,
    afterScore: 96,
    status: 'Verified',
    certificateId: 'NX-2025-02',
    resolvedCount: 74,
    remainingCount: 11,
  },
];

export const INDIAN_LANGUAGES = [
  { label: 'Hindi (हिन्दी)', score: 96, tone: 'success' as const },
  { label: 'Tamil (தமிழ்)', score: 92, tone: 'success' as const },
  { label: 'Bengali (বাংলা)', score: 89, tone: 'warning' as const },
  { label: 'Marathi (मराठी)', score: 94, tone: 'success' as const },
  { label: 'Telugu (తెలుగు)', score: 91, tone: 'success' as const },
];
