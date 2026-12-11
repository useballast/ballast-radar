// Pure cold email pre-flight linter: spam phrases, link shorteners, spintax syntax, merge tags,
// word count, ALL CAPS and opt-out wording. Zero dependencies.

const SPAM_PHRASES = [
  "100% free",
  "100% guaranteed",
  "act immediately",
  "act now",
  "additional income",
  "all natural",
  "as seen on",
  "be your own boss",
  "buy direct",
  "click below",
  "click here",
  "click now",
  "congratulations",
  "credit card",
  "double your",
  "earn extra",
  "exclusive deal",
  "fast cash",
  "financial freedom",
  "free access",
  "free gift",
  "free money",
  "free trial",
  "get paid",
  "get started now",
  "great offer",
  "guaranteed",
  "increase sales",
  "instant access",
  "limited offer",
  "limited time",
  "make money",
  "million dollars",
  "no catch",
  "no credit check",
  "no hidden fees",
  "no obligation",
  "no strings attached",
  "offer expires",
  "once in a lifetime",
  "one time offer",
  "only a few left",
  "order now",
  "risk-free",
  "risk free",
  "satisfaction guaranteed",
  "special promotion",
  "this isn't spam",
  "this is not spam",
  "urgent",
  "winner",
  "work from home",
  "you have been selected",
  "you won",
] as const;

const SHORTENERS = new Set([
  "bit.ly",
  "buff.ly",
  "cutt.ly",
  "goo.gl",
  "is.gd",
  "lnkd.in",
  "ow.ly",
  "rb.gy",
  "rebrand.ly",
  "shorturl.at",
  "t.co",
  "t.ly",
  "tiny.cc",
  "tinyurl.com",
]);

const OPT_OUT_RE =
  /\{\{\s*unsubscribe\s*\}\}|unsubscribe|opt[ -]?out|not interested|(?:won'?t|will not|never) (?:write|email|reach out|follow up|contact you) again|(?:stop|no more) (?:emails|emailing|writing)|rather not hear|reply (?:with )?["“]?(?:stop|no)\b|not the right person|let me know (?:if|and) (?:you'?d|you would) (?:rather|prefer) not/i;

const URL_RE = /\bhttps?:\/\/[^\s<>"')\]]+|\bwww\.[^\s<>"')\]]+/gi;
const IP_HOST_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const ACRONYMS = new Set(["AI", "API", "B2B", "B2C", "CEO", "CFO", "CMO", "CRM", "CTO", "DKIM", "DMARC", "DNS", "FAQ", "GDPR", "HTML", "ICP", "KPI", "LLM", "MCP", "MX", "PR", "ROI", "SAAS", "SDR", "SEO", "SLA", "SMTP", "SPF", "SQL", "UI", "URL", "UX", "VP"]);

export type LintStatus = "pass" | "warn" | "fail";

export interface LintCheck {
  id: string;
  label: string;
  status: LintStatus;
  summary: string;
  details: string[];
}

export interface LintReport {
  verdict: "ready" | "tighten" | "fix";
  subject: string;
  words: number;
  links: number;
  spintaxVariations: number;
  checks: LintCheck[];
}

/** Parses optional `Subject: ...` first line from a raw email file. */
export function splitSubjectAndBody(raw: string): { subject: string; body: string } {
  const normalized = raw.replace(/\r\n?/g, "\n").trim();
  const match = /^subject\s*:\s*(.+)(?:\n+([\s\S]*))?$/i.exec(normalized);
  if (match) return { subject: match[1]!.trim(), body: (match[2] ?? "").trim() };
  return { subject: "", body: normalized };
}

/** Validates `{opt1|opt2}` spintax syntax (ignoring `{{merge_tags}}`) and counts variations. */
export function checkSpintax(text: string): { ok: boolean; variations: number; errors: string[] } {
  const stripped = text.replace(/\{\{[^{}]*\}\}/g, "");
  const errors: string[] = [];
  let variations = 1;
  let i = 0;

  while (i < stripped.length) {
    const ch = stripped[i];
    if (ch === "{") {
      const close = stripped.indexOf("}", i + 1);
      if (close === -1) {
        errors.push(`Unclosed spintax brace near "${stripped.slice(i, i + 30)}"`);
        break;
      }
      const inner = stripped.slice(i + 1, close);
      if (inner.includes("{")) {
        errors.push(`Nested spintax block near "{${inner.slice(0, 25)}}"`);
      } else if (!inner.includes("|")) {
        errors.push(`Single-brace token "{${inner.slice(0, 25)}}" (missing "|" or meant {{variable}}?)`);
      } else {
        const opts = inner.split("|");
        if (opts.some((o) => !o.trim())) errors.push(`Empty spintax option in "{${inner.slice(0, 30)}}"`);
        const uniq = new Set(opts.map((o) => o.trim().toLowerCase()));
        if (uniq.size < opts.length) errors.push(`Duplicate spintax option in "{${inner.slice(0, 30)}}"`);
        variations = Math.min(1_000_000, variations * Math.max(1, opts.length));
      }
      i = close + 1;
    } else if (ch === "}") {
      errors.push(`Stray closing "}" near "${stripped.slice(Math.max(0, i - 15), i + 10)}"`);
      i++;
    } else {
      i++;
    }
  }
  return { ok: errors.length === 0, variations, errors };
}

export function lintEmail(input: { subject?: string; body: string }): LintReport {
  const subject = (input.subject ?? "").trim();
  const body = input.body.replace(/\r\n?/g, "\n").trim();
  const combined = [subject, body].filter(Boolean).join("\n\n");
  const lower = combined.toLowerCase();
  const words = body ? body.split(/\s+/).filter(Boolean).length : 0;

  const checks: LintCheck[] = [];

  // 1. Subject line
  if (subject) {
    const issues: string[] = [];
    if (subject.length > 60) issues.push(`${subject.length} chars (may truncate on mobile past ~45–50 chars)`);
    if (/^re\s*:/i.test(subject)) issues.push('Starts with fake "Re:" prefix');
    if (/[!?]{2,}/.test(subject)) issues.push("Repeated punctuation");
    if (subject.length >= 6 && subject === subject.toUpperCase() && /[A-Z]/.test(subject)) issues.push("ALL CAPS subject");
    checks.push({
      id: "subject",
      label: "Subject line",
      status: issues.length === 0 ? "pass" : issues.some((x) => x.includes("Re:") || x.includes("ALL CAPS")) ? "fail" : "warn",
      summary: issues.length === 0 ? `Clean (${subject.length} chars).` : issues.join("; "),
      details: [],
    });
  }

  // 2. Spam trigger phrases
  const phrases = SPAM_PHRASES.filter((p) => new RegExp(`\\b${p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(lower));
  checks.push({
    id: "phrases",
    label: "Spam phrases",
    status: phrases.length === 0 ? "pass" : phrases.length >= 3 ? "fail" : "warn",
    summary: phrases.length === 0 ? "No common spam triggers found." : `${phrases.length} trigger phrase${phrases.length === 1 ? "" : "s"} found.`,
    details: phrases.slice(0, 8),
  });

  // 3. Links & shorteners
  const urls = [...combined.matchAll(URL_RE)].map((m) => m[0].replace(/[.,;:!?)]+$/, ""));
  const badLinks: string[] = [];
  for (const u of urls) {
    try {
      const host = new URL(u.startsWith("http") ? u : `https://${u}`).hostname.toLowerCase().replace(/^www\./, "");
      if (SHORTENERS.has(host)) badLinks.push(`Link shortener (${host}) — inherits shared spam reputation`);
      if (IP_HOST_RE.test(host)) badLinks.push(`Raw IP link (${host})`);
    } catch {
      badLinks.push(`Malformed URL: ${u}`);
    }
  }
  checks.push({
    id: "links",
    label: "Links",
    status: badLinks.length > 0 ? "fail" : urls.length > 2 ? "warn" : "pass",
    summary:
      badLinks.length > 0
        ? `${badLinks.length} risky link${badLinks.length === 1 ? "" : "s"}.`
        : urls.length > 2
          ? `${urls.length} links (keep cold emails to 0–1 links).`
          : urls.length === 0
            ? "No links (best for first-touch deliverability)."
            : `${urls.length} link${urls.length === 1 ? "" : "s"}.`,
    details: badLinks,
  });

  // 4. Spintax & merge tags
  const spintax = checkSpintax(combined);
  const brokenTags: string[] = [];
  if (/\{\{[^}]*$/.test(combined) || /^[^{]*\}\}/.test(combined)) brokenTags.push("Unclosed {{merge_tag}}");
  for (const m of combined.matchAll(/\[(?:FIRST_?NAME|LAST_?NAME|COMPANY|NAME|TITLE|EMAIL)\]/gi)) {
    brokenTags.push(`Unfilled bracket placeholder ${m[0]}`);
  }
  const syntaxIssues = [...spintax.errors, ...brokenTags];
  checks.push({
    id: "syntax",
    label: "Spintax & tags",
    status: syntaxIssues.length > 0 ? "fail" : "pass",
    summary:
      syntaxIssues.length > 0
        ? `${syntaxIssues.length} template syntax issue${syntaxIssues.length === 1 ? "" : "s"}.`
        : spintax.variations > 1
          ? `Valid spintax (${spintax.variations.toLocaleString("en-US")} variations).`
          : "No broken merge tags or spintax errors.",
    details: syntaxIssues,
  });

  // 5. Length
  checks.push({
    id: "length",
    label: "Length",
    status: words === 0 ? "fail" : words > 175 ? "warn" : "pass",
    summary: words === 0 ? "Body is empty." : words > 175 ? `${words} words (cold emails convert best under ~120 words).` : `${words} words.`,
    details: [],
  });

  // 6. ALL CAPS & shouting
  const capsWords = [...combined.matchAll(/\b[A-Z]{4,}\b/g)].map((m) => m[0]).filter((w) => !ACRONYMS.has(w));
  const bangs = (combined.match(/!/g) ?? []).length;
  const shouting: string[] = [];
  if (capsWords.length >= 2) shouting.push(`ALL CAPS words: ${[...new Set(capsWords)].slice(0, 5).join(", ")}`);
  if (bangs >= 3) shouting.push(`${bangs} exclamation marks`);
  checks.push({
    id: "tone",
    label: "Caps & punctuation",
    status: shouting.length > 0 ? "warn" : "pass",
    summary: shouting.length > 0 ? shouting.join("; ") : "Natural casing and punctuation.",
    details: [],
  });

  // 7. Opt-out wording
  const hasOptOut = OPT_OUT_RE.test(body);
  checks.push({
    id: "optout",
    label: "Opt-out line",
    status: hasOptOut ? "pass" : "warn",
    summary: hasOptOut ? "Includes a clear way to opt out." : "No opt-out line found (adds spam-complaint risk).",
    details: hasOptOut ? [] : ['Add a short line like "Not relevant? Just reply no and I won\'t follow up." or {{unsubscribe}}'],
  });

  const fails = checks.filter((c) => c.status === "fail").length;
  const warns = checks.filter((c) => c.status === "warn").length;
  const verdict = fails > 0 ? "fix" : warns > 0 ? "tighten" : "ready";
  return { verdict, subject, words, links: urls.length, spintaxVariations: spintax.variations, checks };
}
