export type PackMeta = {
  label: string;
  short: string;
  icon: string;
  tone: string;
  blurb: string;
};

export const PACK_ORDER = [
  'workflow',
  'network',
  'web',
  'threat',
  'identity',
  'cloud',
  'social',
  'appsec',
  'forensics',
  'blockchain',
  'email',
  'geoint',
  'ai',
  'asset',
  'analysis',
  'defensive',
];

export const PACK_META: Record<string, PackMeta> = {
  workflow: {
    label: 'Workflows',
    short: 'WF',
    icon: '◎',
    tone: 'jade',
    blurb: 'Composite investigations that fan out across packs.',
  },
  network: {
    label: 'Network & DNS',
    short: 'NET',
    icon: '⌁',
    tone: 'ice',
    blurb: 'DNS, ASN, TLS, ports and service posture.',
  },
  web: {
    label: 'Web & AppSec',
    short: 'WEB',
    icon: '◇',
    tone: 'champagne',
    blurb: 'Front-end, API, auth and exposure checks.',
  },
  threat: {
    label: 'Threat Intel',
    short: 'THR',
    icon: '⚠',
    tone: 'red',
    blurb: 'Malware, phishing, CVE and ATT&CK context.',
  },
  identity: {
    label: 'Identity',
    short: 'ID',
    icon: '◉',
    tone: 'violet',
    blurb: 'People, companies, sanctions and public records.',
  },
  cloud: {
    label: 'Cloud & Exposure',
    short: 'CLD',
    icon: '☁',
    tone: 'ice',
    blurb: 'Buckets, Firebase, Supabase and service APIs.',
  },
  social: {
    label: 'Social & Code',
    short: 'SOC',
    icon: '◍',
    tone: 'champagne',
    blurb: 'Profiles, repositories, links and code hosts.',
  },
  appsec: {
    label: 'AppSec & Supply Chain',
    short: 'SEC',
    icon: '⛨',
    tone: 'jade',
    blurb: 'Dependencies, IaC, CI/CD, SBOM and licenses.',
  },
  forensics: {
    label: 'Forensics',
    short: 'FOR',
    icon: '▤',
    tone: 'violet',
    blurb: 'Binary, document, archive and YARA analysis.',
  },
  blockchain: {
    label: 'Blockchain',
    short: 'BC',
    icon: '⬡',
    tone: 'champagne',
    blurb: 'Wallets, tokens, ENS and sanctions screens.',
  },
  email: {
    label: 'Email',
    short: 'EML',
    icon: '✉',
    tone: 'ice',
    blurb: 'Authentication, phishing and PGP analysis.',
  },
  geoint: {
    label: 'GEOINT & Media',
    short: 'GEO',
    icon: '⌖',
    tone: 'jade',
    blurb: 'Images, POIs, flights and live geography.',
  },
  ai: {
    label: 'AI & Agent',
    short: 'AI',
    icon: '✧',
    tone: 'violet',
    blurb: 'LLM exposure, prompt injection and agent safety.',
  },
  asset: {
    label: 'Assets',
    short: 'AST',
    icon: '▣',
    tone: 'ice',
    blurb: 'Attack surface and asset inventory.',
  },
  analysis: {
    label: 'Analysis',
    short: 'AN',
    icon: '∿',
    tone: 'jade',
    blurb: 'Entity extraction and enrichment.',
  },
  defensive: {
    label: 'Defensive',
    short: 'DEF',
    icon: '◈',
    tone: 'red',
    blurb: 'Defensive controls and monitoring.',
  },
};

export function packMeta(pack: string): PackMeta {
  return (
    PACK_META[pack] || {
      label: pack.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase()),
      short: pack.slice(0, 3).toUpperCase(),
      icon: '•',
      tone: 'muted',
      blurb: 'Additional VX.2 tools.',
    }
  );
}

export function packRank(pack: string): number {
  const index = PACK_ORDER.indexOf(pack);
  return index === -1 ? 99 : index;
}
