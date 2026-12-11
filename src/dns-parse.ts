// Pure parsers for DNS answers used by ballast-radar. Zero I/O, zero dependencies.

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * Turns whatever a user passed ("https://www.Acme.com/pricing", "jo@acme.com", "acme.com.")
 * into a lowercase ASCII hostname, or null when it is not a plausible public domain.
 */
export function normalizeDomain(input: string): string | null {
  let value = input.trim().toLowerCase();
  if (!value) return null;
  const at = value.lastIndexOf("@");
  if (at !== -1) value = value.slice(at + 1);
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.split(/[/?#]/)[0] ?? "";
  value = value.replace(/:\d+$/, "").replace(/\.$/, "");
  if (value.startsWith("www.")) value = value.slice(4);
  if (!value || value.length > 253) return null;

  let ascii: string;
  try {
    ascii = new URL(`http://${value}`).hostname;
  } catch {
    return null;
  }
  const labels = ascii.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => LABEL.test(l))) return null;
  const tld = labels[labels.length - 1]!;
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) return null;
  return ascii;
}

/** DKIM selector: a dot-separated list of DNS labels. */
export function normalizeSelector(input: string | null | undefined): string | null {
  const value = input?.trim().toLowerCase().replace(/\._domainkey.*$/, "");
  if (!value || value.length > 120) return null;
  return value.split(".").every((l) => /^[a-z0-9_-]{1,63}$/.test(l)) ? value : null;
}

/** TXT answers come back as chunk arrays; a record is the concatenation of its chunks. */
export function joinTxt(chunks: string[][]): string[] {
  return chunks.map((c) => c.join(""));
}

// ---------------------------------------------------------------------------
// SPF
// ---------------------------------------------------------------------------

export type SpfAll = "-all" | "~all" | "?all" | "+all" | null;

export interface ParsedSpf {
  includes: string[];
  redirect: string | null;
  all: SpfAll;
  lookupTerms: number;
}

export function isSpf(record: string): boolean {
  return /^v=spf1(\s|$)/i.test(record.trim());
}

export function parseSpf(record: string): ParsedSpf {
  const terms = record.trim().split(/\s+/).slice(1);
  const includes: string[] = [];
  let redirect: string | null = null;
  let all: SpfAll = null;
  let lookupTerms = 0;

  for (const raw of terms) {
    const term = raw.toLowerCase();
    const qualifier = /^[+\-~?]/.test(term) ? term[0]! : "+";
    const body = /^[+\-~?]/.test(term) ? term.slice(1) : term;
    const [name, value] = splitTerm(body);

    switch (name) {
      case "all":
        all = `${qualifier}all` as SpfAll;
        break;
      case "include":
        lookupTerms++;
        if (value) includes.push(value);
        break;
      case "a":
      case "mx":
      case "ptr":
      case "exists":
        lookupTerms++;
        break;
      case "redirect":
        lookupTerms++;
        redirect = value;
        break;
    }
  }
  return { includes, redirect, all, lookupTerms };
}

function splitTerm(body: string): [string, string | null] {
  const m = /^([a-z0-9-]+)(?:[:=](.*))?$/.exec(body);
  if (!m) return [body, null];
  const name = m[1]!.split("/")[0]!;
  return [name, m[2] ?? null];
}

// ---------------------------------------------------------------------------
// DMARC
// ---------------------------------------------------------------------------

export type DmarcPolicy = "none" | "quarantine" | "reject";

export interface ParsedDmarc {
  policy: DmarcPolicy | null;
  subdomainPolicy: DmarcPolicy | null;
  pct: number;
  testing: boolean;
  rua: string[];
}

export function isDmarc(record: string): boolean {
  return /^v=dmarc1\s*(;|$)/i.test(record.trim());
}

export function parseDmarc(record: string): ParsedDmarc {
  const tags = new Map<string, string>();
  for (const part of record.split(";")) {
    const i = part.indexOf("=");
    if (i === -1) continue;
    tags.set(part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).trim());
  }
  const policy = asPolicy(tags.get("p"));
  const pct = Number.parseInt(tags.get("pct") ?? "100", 10);
  return {
    policy,
    subdomainPolicy: asPolicy(tags.get("sp")) ?? policy,
    pct: Number.isFinite(pct) ? Math.min(100, Math.max(0, pct)) : 100,
    testing: tags.get("t")?.toLowerCase() === "y",
    rua: (tags.get("rua") ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  };
}

function asPolicy(value: string | undefined): DmarcPolicy | null {
  const v = value?.toLowerCase();
  return v === "none" || v === "quarantine" || v === "reject" ? v : null;
}

// ---------------------------------------------------------------------------
// DKIM
// ---------------------------------------------------------------------------

export interface ParsedDkim {
  valid: boolean;
  keyType: string;
}

export function parseDkim(record: string): ParsedDkim | null {
  const tags = new Map<string, string>();
  for (const part of record.split(";")) {
    const i = part.indexOf("=");
    if (i === -1) continue;
    tags.set(part.slice(0, i).trim().toLowerCase(), part.slice(i + 1).replace(/\s+/g, ""));
  }
  const v = tags.get("v");
  if (v !== undefined && v.toLowerCase() !== "dkim1") return null;
  if (!tags.has("p")) return null;
  return { valid: (tags.get("p") ?? "").length > 0, keyType: (tags.get("k") ?? "rsa").toLowerCase() };
}

// ---------------------------------------------------------------------------
// MX
// ---------------------------------------------------------------------------

export type MxFamily = "google" | "microsoft" | "other" | "none";

const MX_PROVIDERS: { suffixes: string[]; family: MxFamily; label: string }[] = [
  { suffixes: ["google.com", "googlemail.com", "smtp.google.com"], family: "google", label: "Google Workspace" },
  { suffixes: ["mail.protection.outlook.com", "outlook.com", "hotmail.com"], family: "microsoft", label: "Microsoft 365" },
  { suffixes: ["zoho.com", "zoho.eu", "zoho.in"], family: "other", label: "Zoho Mail" },
  { suffixes: ["protonmail.ch", "proton.me"], family: "other", label: "Proton Mail" },
  { suffixes: ["messagingengine.com"], family: "other", label: "Fastmail" },
  { suffixes: ["secureserver.net"], family: "other", label: "GoDaddy" },
  { suffixes: ["mimecast.com"], family: "other", label: "Mimecast" },
  { suffixes: ["pphosted.com"], family: "other", label: "Proofpoint" },
  { suffixes: ["yandex.net", "yandex.ru"], family: "other", label: "Yandex" },
  { suffixes: ["icloud.com"], family: "other", label: "iCloud" },
];

export function classifyMx(hosts: string[]): { family: MxFamily; label: string } {
  if (hosts.length === 0) return { family: "none", label: "No mail server" };
  const primary = hosts.map((h) => h.toLowerCase().replace(/\.$/, ""));
  for (const p of MX_PROVIDERS) {
    if (primary.some((h) => p.suffixes.some((s) => h === s || h.endsWith(`.${s}`)))) {
      return { family: p.family, label: p.label };
    }
  }
  return { family: "other", label: "Other provider" };
}

// ---------------------------------------------------------------------------
// DNS blocklists
// ---------------------------------------------------------------------------

export type ListStatus = "listed" | "clean" | "unknown";

export interface Dnsbl {
  id: string;
  name: string;
  zone: string;
  kind: "domain" | "ip";
}

export function interpretDnsbl(listId: string, answers: string[]): ListStatus {
  if (answers.length === 0) return "clean";
  const codes = answers.filter((a) => a.startsWith("127."));
  if (codes.length === 0) return "unknown";

  if (listId.startsWith("spamhaus")) {
    // 127.255.255.252 typing error, .254 public resolver blocked, .255 excessive queries.
    if (codes.every((c) => c.startsWith("127.255.255."))) return "unknown";
    return "listed";
  }
  if (listId === "uribl") {
    const bits = codes.reduce((acc, c) => acc | lastOctet(c), 0);
    if (bits & 1) return "unknown";
    return bits & (2 | 8) ? "listed" : "clean";
  }
  if (listId === "surbl") {
    const bits = codes.reduce((acc, c) => acc | lastOctet(c), 0);
    if (bits === 1) return "unknown";
    return bits & ~1 ? "listed" : "clean";
  }
  if (listId === "mailspike") {
    return codes.some((c) => lastOctet(c) >= 2) ? "listed" : "unknown";
  }
  return codes.some((c) => lastOctet(c) >= 2) ? "listed" : "unknown";
}

/** True when Spamhaus answered 127.255.255.254 (open/public resolver refused). */
export function isSpamhausResolverBlocked(listId: string, answers: string[]): boolean {
  return listId.startsWith("spamhaus") && answers.some((a) => a === "127.255.255.254" || a === "127.255.255.255");
}

function lastOctet(ip: string): number {
  return Number.parseInt(ip.split(".")[3] ?? "0", 10) || 0;
}

export function interpretZrd(answers: string[]): { status: ListStatus; hours: number | null } {
  if (answers.length === 0) return { status: "clean", hours: null };
  const hours = answers
    .filter((a) => a.startsWith("127.0.2."))
    .map(lastOctet)
    .filter((n) => n >= 2 && n <= 24);
  if (hours.length === 0) return { status: "unknown", hours: null };
  return { status: "listed", hours: Math.min(...hours) };
}

/** ZRD has no public mirror: it is only queried with a Spamhaus DQS key. */
export function zrdZone(spamhausDqsKey?: string | null): string | null {
  const dqs = spamhausDqsKey?.trim();
  return dqs ? `${dqs}.zrd.dq.spamhaus.net` : null;
}

export function reverseIpv4(ip: string): string | null {
  const parts = ip.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return null;
  return parts.reverse().join(".");
}

/** Lists to query. With a Spamhaus DQS key, Spamhaus zones switch to your private DQS mirror. */
export function dnsblCatalog(spamhausDqsKey?: string | null): { domain: Dnsbl[]; ip: Dnsbl[] } {
  const dqs = spamhausDqsKey?.trim();
  return {
    domain: [
      { id: "spamhaus-dbl", name: "Spamhaus DBL", kind: "domain", zone: dqs ? `${dqs}.dbl.dq.spamhaus.net` : "dbl.spamhaus.org" },
      { id: "surbl", name: "SURBL", kind: "domain", zone: "multi.surbl.org" },
      { id: "uribl", name: "URIBL", kind: "domain", zone: "multi.uribl.com" },
    ],
    ip: [
      { id: "spamhaus-zen", name: "Spamhaus ZEN", kind: "ip", zone: dqs ? `${dqs}.zen.dq.spamhaus.net` : "zen.spamhaus.org" },
      { id: "barracuda", name: "Barracuda", kind: "ip", zone: "b.barracudacentral.org" },
      { id: "spamcop", name: "SpamCop", kind: "ip", zone: "bl.spamcop.net" },
      { id: "uceprotect", name: "UCEPROTECT L1", kind: "ip", zone: "dnsbl-1.uceprotect.net" },
      { id: "psbl", name: "PSBL", kind: "ip", zone: "psbl.surriel.com" },
      { id: "mailspike", name: "Mailspike", kind: "ip", zone: "bl.mailspike.net" },
    ],
  };
}

export const COMMON_DKIM_SELECTORS = [
  "google",
  "selector1",
  "selector2",
  "zmail",
  "zoho",
  "protonmail",
  "protonmail2",
  "protonmail3",
  "fm1",
  "fm2",
  "sig1",
  "k1",
  "k2",
  "mandrill",
  "s1",
  "s2",
  "resend",
  "smtp",
  "mailjet",
  "default",
  "mail",
  "dkim",
  "mxvault",
] as const;
