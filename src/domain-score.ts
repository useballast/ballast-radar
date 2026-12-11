import {
  classifyMx,
  isDmarc,
  isSpf,
  parseDmarc,
  parseSpf,
  type ListStatus,
  type MxFamily,
} from "./dns-parse.js";

export const WEIGHTS = { mx: 15, spf: 20, dkim: 20, dmarc: 20, blacklists: 20, age: 5 } as const;
export const SPF_LOOKUP_LIMIT = 10;
export const YOUNG_DOMAIN_DAYS = 30;

export interface ListResult {
  id: string;
  name: string;
  status: ListStatus;
  resolverBlocked?: boolean;
}

export interface DomainFacts {
  domain: string;
  exists: boolean;
  mx: { exchange: string; priority: number }[];
  spfRecords: string[];
  spfLookups: number | null;
  dmarcRecords: string[];
  dkim: { checked: string[]; found: { selector: string; valid: boolean }[] };
  domainLists: ListResult[];
  ipLists: { ip: string; lists: ListResult[] }[];
  registeredAt: string | null;
  firstSeenHours: number | null;
  mtaSts: boolean;
  bimi: boolean;
}

export type CheckStatus = "pass" | "warn" | "fail" | "info";
export type CheckId = "mx" | "spf" | "dkim" | "dmarc" | "blacklists" | "age" | "mta-sts" | "bimi";

export interface CheckRow {
  id: CheckId;
  label: string;
  status: CheckStatus;
  points: number;
  max: number;
  summary: string;
  details: string[];
  fix: string | null;
}

export type Grade = "A" | "B" | "C" | "D" | "F";

export interface DomainScore {
  score: number;
  grade: Grade;
  verdict: string;
  mxFamily: MxFamily;
  mxLabel: string;
  checks: CheckRow[];
}

export function scoreDomain(facts: DomainFacts, now: Date = new Date()): DomainScore {
  if (!facts.exists) {
    return {
      score: 0,
      grade: "F",
      verdict: "This domain does not exist in DNS.",
      mxFamily: "none",
      mxLabel: "No mail server",
      checks: [
        {
          id: "mx",
          label: "Domain",
          status: "fail",
          points: 0,
          max: 100,
          summary: "No DNS records found for this name.",
          details: [],
          fix: "Check the spelling, or register the domain before sending from it.",
        },
      ],
    };
  }

  const mx = classifyMx(facts.mx.map((m) => m.exchange));
  const checks: CheckRow[] = [
    mxCheck(facts, mx.label),
    spfCheck(facts),
    dkimCheck(facts),
    dmarcCheck(facts),
    blacklistCheck(facts),
    ageCheck(facts, now),
    {
      id: "mta-sts",
      label: "MTA-STS",
      status: "info",
      points: 0,
      max: 0,
      summary: facts.mtaSts ? "Published." : "Not published (optional).",
      details: [],
      fix: null,
    },
    {
      id: "bimi",
      label: "BIMI",
      status: "info",
      points: 0,
      max: 0,
      summary: facts.bimi ? "Published." : "Not published (optional).",
      details: [],
      fix: null,
    },
  ];

  const score = Math.round(checks.reduce((sum, c) => sum + c.points, 0));
  const grade = gradeFor(score);
  return { score, grade, verdict: verdictFor(grade), mxFamily: mx.family, mxLabel: mx.label, checks };
}

export function gradeFor(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function verdictFor(grade: Grade): string {
  switch (grade) {
    case "A":
      return "Ready to send.";
    case "B":
      return "Almost ready. Fix the warnings before sending.";
    case "C":
      return "Risky. Mailbox providers will doubt this domain.";
    case "D":
      return "Not ready. Expect the spam folder.";
    case "F":
      return "Do not send from this domain yet.";
  }
}

function mxCheck(f: DomainFacts, label: string): CheckRow {
  const max = WEIGHTS.mx;
  if (f.mx.length === 0) {
    return {
      id: "mx",
      label: "MX records",
      status: "fail",
      points: 0,
      max,
      summary: "No MX records. This domain cannot receive replies.",
      details: [],
      fix: "Add the MX records from your mail provider (Google Workspace, Microsoft 365, or your host).",
    };
  }
  const sorted = [...f.mx].sort((a, b) => a.priority - b.priority);
  const via = label === "Other provider" ? sorted[0]!.exchange.replace(/\.$/, "") : label;
  return {
    id: "mx",
    label: "MX records",
    status: "pass",
    points: max,
    max,
    summary: `Receives mail through ${via}.`,
    details: sorted.slice(0, 5).map((m) => `${m.priority} ${m.exchange}`),
    fix: null,
  };
}

function spfCheck(f: DomainFacts): CheckRow {
  const max = WEIGHTS.spf;
  const base = { id: "spf" as const, label: "SPF", max };
  const records = f.spfRecords.filter(isSpf);

  if (records.length === 0) {
    return {
      ...base,
      status: "fail",
      points: 0,
      summary: "No SPF record.",
      details: [],
      fix: 'Add a TXT record at the root, e.g. "v=spf1 include:_spf.google.com ~all".',
    };
  }
  if (records.length > 1) {
    return {
      ...base,
      status: "fail",
      points: 0,
      summary: `${records.length} SPF records found. Receivers treat this as a PermError.`,
      details: records,
      fix: "Merge them into a single v=spf1 record.",
    };
  }

  const record = records[0]!;
  const spf = parseSpf(record);
  const details = [record];
  if (f.spfLookups !== null) details.push(`${f.spfLookups} of ${SPF_LOOKUP_LIMIT} DNS lookups used`);

  if (f.spfLookups !== null && f.spfLookups > SPF_LOOKUP_LIMIT) {
    return {
      ...base,
      status: "fail",
      points: 6,
      summary: `Too many DNS lookups (${f.spfLookups}). SPF fails for every message.`,
      details,
      fix: "Remove unused includes or flatten the record to stay under 10 DNS lookups.",
    };
  }
  if (spf.all === "-all" || spf.all === "~all") {
    return { ...base, status: "pass", points: max, summary: `Valid, ends with ${spf.all}.`, details, fix: null };
  }
  if (spf.all === null && spf.redirect) {
    return { ...base, status: "pass", points: max, summary: "Valid, delegated with redirect.", details, fix: null };
  }
  return {
    ...base,
    status: "warn",
    points: 8,
    summary: spf.all === "+all" ? "Ends with +all, letting anyone spoof your domain." : `Ends with ${spf.all ?? "no all mechanism"}, which protects nothing.`,
    details,
    fix: 'End the record with "~all" (soft fail) or "-all" (hard fail).',
  };
}

function dkimCheck(f: DomainFacts): CheckRow {
  const max = WEIGHTS.dkim;
  const base = { id: "dkim" as const, label: "DKIM", max };
  const valid = f.dkim.found.filter((d) => d.valid);
  const revoked = f.dkim.found.filter((d) => !d.valid);

  if (valid.length > 0) {
    return {
      ...base,
      status: "pass",
      points: max,
      summary: `Key found for selector ${valid.map((d) => d.selector).join(", ")}.`,
      details: revoked.map((d) => `Selector ${d.selector} has an empty (revoked) key`),
      fix: null,
    };
  }
  return {
    ...base,
    status: "fail",
    points: 0,
    summary:
      revoked.length === 0
        ? "No DKIM key on common selectors."
        : revoked.length <= 3
          ? `Only revoked keys found (${revoked.map((d) => d.selector).join(", ")}).`
          : `Only revoked keys found (${revoked.length} selectors).`,
    details: [`Checked ${f.dkim.checked.length} selectors (pass --selector <name> for custom)`],
    fix: "Enable DKIM signing in your mail provider and publish the TXT record. Use --selector if custom.",
  };
}

function dmarcCheck(f: DomainFacts): CheckRow {
  const max = WEIGHTS.dmarc;
  const base = { id: "dmarc" as const, label: "DMARC", max };
  const records = f.dmarcRecords.filter(isDmarc);

  if (records.length === 0) {
    return {
      ...base,
      status: "fail",
      points: 0,
      summary: "No DMARC record. Gmail and Yahoo require one for bulk senders.",
      details: [],
      fix: `Add TXT at _dmarc.${f.domain}: "v=DMARC1; p=none; rua=mailto:dmarc@${f.domain}".`,
    };
  }
  if (records.length > 1) {
    return {
      ...base,
      status: "fail",
      points: 0,
      summary: `${records.length} DMARC records found. Receivers ignore all of them.`,
      details: records,
      fix: "Keep exactly one v=DMARC1 record.",
    };
  }

  const record = records[0]!;
  const d = parseDmarc(record);
  const details = [record];
  const noRua = d.rua.length === 0;

  if (d.policy === null) {
    return { ...base, status: "fail", points: 0, summary: "Record has no valid p= policy.", details, fix: "Add p=none, p=quarantine, or p=reject." };
  }
  if (d.policy === "none") {
    return {
      ...base,
      status: "warn",
      points: noRua ? 8 : 12,
      summary: noRua ? "Policy is p=none with no rua= reporting address." : "Policy is p=none (monitoring only).",
      details,
      fix: noRua
        ? `Add rua=mailto:dmarc@${f.domain} to receive reports, then move to p=quarantine.`
        : "Move to p=quarantine once reports confirm all your senders align.",
    };
  }
  return {
    ...base,
    status: noRua ? "warn" : "pass",
    points: noRua ? 16 : max,
    summary: d.testing
      ? `Policy is p=${d.policy} in test mode (t=y).`
      : `Policy is p=${d.policy}${d.pct < 100 ? ` on ${d.pct}% of mail` : ""}.`,
    details,
    fix: noRua ? `Add rua=mailto:dmarc@${f.domain} to monitor spoofed mail.` : null,
  };
}

function blacklistCheck(f: DomainFacts): CheckRow {
  const max = WEIGHTS.blacklists;
  const domainHits = f.domainLists.filter((l) => l.status === "listed");
  const ipHits = f.ipLists.flatMap((ip) => ip.lists.filter((l) => l.status === "listed").map((l) => ({ ip: ip.ip, ...l })));
  const all = [...f.domainLists, ...f.ipLists.flatMap((ip) => ip.lists)];
  const unknown = all.filter((l) => l.status === "unknown");
  const checked = all.length - unknown.length;

  const points = Math.max(0, max - domainHits.length * 10 - ipHits.length * 5);
  const details = [
    ...domainHits.map((l) => `Domain listed on ${l.name}`),
    ...ipHits.map((l) => `Mail server ${l.ip} listed on ${l.name}`),
  ];
  if (unknown.length > 0) details.push(`No answer from ${[...new Set(unknown.map((l) => l.name))].join(", ")}`);

  if (domainHits.length === 0 && ipHits.length === 0) {
    return {
      id: "blacklists",
      label: "Blacklists",
      status: checked === 0 ? "warn" : "pass",
      points,
      max,
      summary: checked === 0 ? "Blacklists did not answer." : `Clean across ${checked} checks.`,
      details,
      fix: null,
    };
  }
  return {
    id: "blacklists",
    label: "Blacklists",
    status: domainHits.length > 0 ? "fail" : "warn",
    points,
    max,
    summary: `Listed ${domainHits.length + ipHits.length} time${domainHits.length + ipHits.length === 1 ? "" : "s"}.`,
    details,
    fix:
      domainHits.length > 0
        ? "Stop sending from this domain, fix the root cause, and request delisting."
        : "Your mail server IP is listed. Contact your provider or request delisting.",
  };
}

function ageCheck(f: DomainFacts, now: Date): CheckRow {
  const max = WEIGHTS.age;
  if (f.firstSeenHours !== null) {
    return {
      id: "age",
      label: "Domain age",
      status: "warn",
      points: 0,
      max,
      summary: `First seen in DNS < ${f.firstSeenHours}h ago (Spamhaus ZRD).`,
      details: ["Listed on Spamhaus Zero Reputation Domains (ZRD)", ...(f.registeredAt ? [`Registered ${f.registeredAt.slice(0, 10)}`] : [])],
      fix: "Warm up new domains for 2–4 weeks starting at 5–10 emails/day per mailbox.",
    };
  }
  if (!f.registeredAt) {
    return { id: "age", label: "Domain age", status: "info", points: max, max, summary: "Registration date not published by RDAP.", details: [], fix: null };
  }
  const days = Math.floor((now.getTime() - new Date(f.registeredAt).getTime()) / 86_400_000);
  const registered = f.registeredAt.slice(0, 10);
  if (days < YOUNG_DOMAIN_DAYS) {
    return {
      id: "age",
      label: "Domain age",
      status: "warn",
      points: 0,
      max,
      summary: `Registered ${days} day${days === 1 ? "" : "s"} ago.`,
      details: [`Registered ${registered}`],
      fix: "Warm up for 2–4 weeks before cold outreach, starting at 5–10 emails/day.",
    };
  }
  return { id: "age", label: "Domain age", status: "pass", points: max, max, summary: formatAge(days), details: [`Registered ${registered}`], fix: null };
}

function formatAge(days: number): string {
  if (days >= 730) return `${Math.floor(days / 365)} years old.`;
  if (days >= 60) return `${Math.floor(days / 30)} months old.`;
  return `${days} days old.`;
}
