import type { DomainReport } from "./check-domain.js";
import type { CheckRow, CheckStatus, Grade } from "./domain-score.js";
import type { LintReport } from "./lint-email.js";

// Truecolor ANSI helpers — zero dependencies, respects NO_COLOR and --no-color.

let colorEnabled = !process.env.NO_COLOR && process.stdout.isTTY !== false;

export function setColor(enabled: boolean) {
  colorEnabled = enabled;
}

const wrap = (code: string, text: string) => (colorEnabled ? `\x1b[${code}m${text}\x1b[0m` : text);

const bold = (s: string) => wrap("1", s);
const dim = (s: string) => wrap("2", s);
const white = (s: string) => wrap("38;2;240;240;240", s);
const muted = (s: string) => wrap("38;2;148;148;154", s);
const border = (s: string) => wrap("38;2;64;64;70", s);
const brand = (s: string) => wrap("38;2;255;95;31", s);
const ok = (s: string) => wrap("38;2;34;197;94", s);
const warn = (s: string) => wrap("38;2;245;158;11", s);
const bad = (s: string) => wrap("38;2;239;68;68", s);

const ANSI_RE = /\x1b\[[0-9;]*m/g;
const visLen = (s: string) => s.replace(ANSI_RE, "").length;
const padRight = (s: string, width: number) => s + " ".repeat(Math.max(0, width - visLen(s)));
const padLeft = (s: string, width: number) => " ".repeat(Math.max(0, width - visLen(s))) + s;

function trunc(s: string, max: number): string {
  if (s.length <= max) return s;
  return `${s.slice(0, Math.max(0, max - 1))}…`;
}

function gradeColor(grade: Grade, s: string): string {
  if (grade === "A") return ok(bold(s));
  if (grade === "B") return ok(s);
  if (grade === "C") return warn(bold(s));
  return bad(bold(s));
}

function statusIcon(status: CheckStatus): string {
  switch (status) {
    case "pass":
      return ok("●");
    case "warn":
      return warn("▲");
    case "fail":
      return bad("✖");
    case "info":
      return muted("○");
  }
}

function scoreBar(score: number, width = 14): string {
  const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * width);
  const bar = "█".repeat(filled) + "░".repeat(width - filled);
  if (score >= 90) return ok(bar);
  if (score >= 75) return ok(bar);
  if (score >= 60) return warn(bar);
  return bad(bar);
}

function termWidth(): number {
  const cols = process.stdout.columns ?? 92;
  return Math.max(66, Math.min(104, cols));
}

function box(title: string, rightMeta: string, lines: string[], width = termWidth()): string {
  const inner = width - 4;
  const titlePart = ` ${title} `;
  const metaPart = rightMeta ? ` ${rightMeta} ` : "";
  const fill = Math.max(1, width - 2 - visLen(titlePart) - visLen(metaPart));
  const top = border("╭") + border("─") + titlePart + border("─".repeat(Math.max(0, fill - 1))) + metaPart + border("╮");
  const bottom = border(`╰${"─".repeat(width - 2)}╯`);
  const body = lines.map((line) => {
    const pad = Math.max(0, inner - visLen(line));
    return `${border("│")} ${line}${" ".repeat(pad)} ${border("│")}`;
  });
  return [top, ...body, bottom].join("\n");
}

function formatSourceTag(r: DomainReport): string {
  if (r.spamhausDqsUsed) return muted("local DNS + Spamhaus DQS");
  return muted("local DNS");
}

/** Single-domain rich radar card. */
export function renderDomainReport(r: DomainReport, opts: { watch?: boolean; prevScore?: number } = {}): string {
  const w = termWidth();
  const inner = w - 4;
  const lines: string[] = [];

  const delta =
    opts.prevScore !== undefined && opts.prevScore !== r.score
      ? r.score > opts.prevScore
        ? ok(` ▲+${r.score - opts.prevScore}`)
        : bad(` ▼${r.score - opts.prevScore}`)
      : "";

  const headerLeft = `${bold(white(r.domain))}  ${gradeColor(r.grade, `Grade ${r.grade}`)}  ${scoreBar(r.score)}  ${bold(white(`${r.score}`))}${muted("/100")}${delta}`;
  const headerRight = muted(`${r.durationMs}ms`);
  lines.push(headerLeft + " ".repeat(Math.max(2, inner - visLen(headerLeft) - visLen(headerRight))) + headerRight);
  lines.push(`${muted(r.verdict)}  ${dim("·")}  ${muted(r.mxLabel)}  ${dim("·")}  ${formatSourceTag(r)}`);
  lines.push(border("─".repeat(inner)));

  const labelW = 13;
  const ptsW = 7;
  const summaryW = Math.max(24, inner - labelW - ptsW - 6);

  for (const c of r.checks) {
    const pts = c.max > 0 ? muted(`${c.points}/${c.max}`) : muted("info");
    const row = `${statusIcon(c.status)}  ${padRight(white(c.label), labelW)} ${padRight(muted(trunc(c.summary, summaryW)), summaryW)} ${padLeft(pts, ptsW)}`;
    lines.push(row);
    for (const d of c.details.slice(0, 3)) {
      lines.push(`   ${muted("↳")} ${dim(trunc(d, inner - 6))}`);
    }
  }

  const fixes = r.checks.filter((c): c is CheckRow & { fix: string } => Boolean(c.fix));
  if (fixes.length > 0) {
    lines.push("");
    lines.push(bold(white("Actionable fixes")));
    for (const f of fixes) {
      lines.push(`  ${statusIcon(f.status)} ${white(f.label)}: ${muted(trunc(f.fix, inner - visLen(f.label) - 8))}`);
    }
  }

  if (r.spamhausResolverBlocked && !r.spamhausDqsUsed) {
    lines.push("");
    lines.push(`${warn("ℹ")} ${muted("Spamhaus blocked your local DNS resolver (127.255.255.254).")}`);
    lines.push(`  ${muted("Add your own")} ${white("SPAMHAUS_DQS_KEY")} ${muted("(portal.spamhaus.com) or pass")} ${white("--dns <ip>")}${muted(".")}`);
  }

  lines.push(border("─".repeat(inner)));
  const cta =
    r.score >= 75
      ? `${brand("ballast.to")} ${muted("— ready to send? Unlimited mailboxes & warmup from $29/mo")}`
      : `${brand("ballast.to")} ${muted("— nightly DNS & blacklist monitoring + warmup on every plan")}`;
  lines.push(cta);

  const title = `${brand("●")} ${bold(white("ballast-radar"))}${opts.watch ? muted(" · live") : ""}`;
  const meta = opts.watch ? muted(`updated ${new Date(r.checkedAt).toLocaleTimeString()}`) : muted("v0.1.0");
  return box(title, meta, lines, w);
}

function checkPill(c: CheckRow | undefined): string {
  if (!c) return muted("—");
  if (c.id === "spf" && c.status === "pass") return ok("✓ SPF");
  if (c.id === "dkim" && c.status === "pass") return ok("✓ DKIM");
  if (c.id === "dmarc" && c.status === "pass") return ok("✓ DMARC");
  if (c.id === "mx" && c.status === "pass") return ok("✓ MX");
  if (c.id === "blacklists" && c.status === "pass") return ok("✓ Clean");
  if (c.status === "pass") return ok("✓");
  if (c.status === "warn") return warn(`▲ ${c.label.split(" ")[0]}`);
  if (c.status === "fail") return bad(`✖ ${c.label.split(" ")[0]}`);
  return muted("○");
}

/** Multi-domain fleet radar table. */
export function renderFleetReport(
  reports: DomainReport[],
  opts: { watch?: boolean; prevScores?: Map<string, number> } = {},
): string {
  const w = termWidth();
  const inner = w - 4;
  const lines: string[] = [];

  const avg = Math.round(reports.reduce((s, r) => s + r.score, 0) / Math.max(1, reports.length));
  const healthy = reports.filter((r) => r.score >= 75).length;
  const listed = reports.filter((r) => r.checks.some((c) => c.id === "blacklists" && c.status === "fail")).length;

  const summary =
    `${bold(white(`${reports.length} domains`))}  ${dim("·")}  ` +
    `avg ${bold(white(`${avg}/100`))}  ${dim("·")}  ` +
    `${ok(`${healthy} ready`)}${listed ? `  ${dim("·")}  ${bad(`${listed} blacklisted`)}` : ""}`;
  lines.push(summary);
  lines.push(border("─".repeat(inner)));

  const domW = Math.min(28, Math.max(16, ...reports.map((r) => r.domain.length + 1)));
  lines.push(
    `${padRight(muted("DOMAIN"), domW)}  ${padRight(muted("SCORE"), 10)}  ${padRight(muted("MX"), 6)} ${padRight(muted("SPF"), 7)} ${padRight(muted("DKIM"), 8)} ${padRight(muted("DMARC"), 9)} ${muted("DNSBL")}`,
  );

  for (const r of reports) {
    const byId = new Map(r.checks.map((c) => [c.id, c]));
    const prev = opts.prevScores?.get(r.domain);
    const delta = prev !== undefined && prev !== r.score ? (r.score > prev ? ok("▲") : bad("▼")) : " ";
    const scoreStr = `${gradeColor(r.grade, r.grade)} ${white(String(r.score).padStart(3))}${delta}`;
    const bl = byId.get("blacklists");
    const blStr = bl?.status === "pass" ? ok("Clean") : bl?.status === "fail" ? bad(trunc(bl.summary, 14)) : warn(trunc(bl?.summary ?? "Warn", 14));
    lines.push(
      `${padRight(white(trunc(r.domain, domW)), domW)}  ${padRight(scoreStr, 10)}  ` +
        `${padRight(checkPill(byId.get("mx")), 6)} ${padRight(checkPill(byId.get("spf")), 7)} ` +
        `${padRight(checkPill(byId.get("dkim")), 8)} ${padRight(checkPill(byId.get("dmarc")), 9)} ${blStr}`,
    );
  }

  const needingFixes = reports.filter((r) => r.checks.some((c) => c.fix && c.status === "fail"));
  if (needingFixes.length > 0) {
    lines.push("");
    lines.push(bold(white("Priority fixes")));
    for (const r of needingFixes.slice(0, 6)) {
      const topFix = r.checks.find((c) => c.fix && c.status === "fail");
      if (topFix?.fix) {
        lines.push(`  ${bad("✖")} ${white(r.domain)} ${muted(`(${topFix.label}):`)} ${muted(trunc(topFix.fix, inner - r.domain.length - topFix.label.length - 10))}`);
      }
    }
  }

  const anySpamhausBlocked = reports.some((r) => r.spamhausResolverBlocked && !r.spamhausDqsUsed);
  if (anySpamhausBlocked) {
    lines.push("");
    lines.push(`${warn("ℹ")} ${muted("Spamhaus blocked your local resolver. Set")} ${white("SPAMHAUS_DQS_KEY")} ${muted("or use")} ${white("--dns <ip>")}${muted(".")}`);
  }

  lines.push(border("─".repeat(inner)));
  const footer = opts.watch
    ? `${muted("Keys:")} ${white("r")} ${muted("refresh")}  ${white("q")} ${muted("quit")}  ${dim("·")}  ${brand("ballast.to")} ${muted("— nightly monitoring & warmup")}`
    : `${brand("ballast.to")} ${muted("— nightly monitoring, warmup & unlimited mailboxes ($29/mo)")}`;
  lines.push(footer);

  const title = `${brand("●")} ${bold(white("ballast-radar"))}${opts.watch ? muted(" · live watch") : ""}`;
  const meta = opts.watch ? muted(`updated ${new Date().toLocaleTimeString()}`) : muted(`${reports.length} checked`);
  return box(title, meta, lines, w);
}

/** Cold email pre-flight linter card. */
export function renderLintReport(report: LintReport, label: string): string {
  const w = termWidth();
  const inner = w - 4;
  const lines: string[] = [];

  const verdictBadge =
    report.verdict === "ready"
      ? ok(bold("READY TO SEND"))
      : report.verdict === "tighten"
        ? warn(bold("TIGHTEN UP"))
        : bad(bold("FIX BEFORE SENDING"));

  lines.push(`${bold(white(label))}  ${verdictBadge}`);
  const stats = [
    `${report.words} words`,
    `${report.links} link${report.links === 1 ? "" : "s"}`,
    ...(report.spintaxVariations > 1 ? [`${report.spintaxVariations.toLocaleString("en-US")} spintax variations`] : []),
  ].join("  ·  ");
  lines.push(muted(stats));
  lines.push(border("─".repeat(inner)));

  const labelW = 18;
  for (const c of report.checks) {
    lines.push(`${statusIcon(c.status)}  ${padRight(white(c.label), labelW)} ${muted(trunc(c.summary, inner - labelW - 5))}`);
    for (const d of c.details.slice(0, 5)) {
      lines.push(`   ${muted("↳")} ${dim(trunc(d, inner - 6))}`);
    }
  }

  lines.push(border("─".repeat(inner)));
  lines.push(`${brand("ballast.to/check/spam")} ${muted("— spintax, subject lines & sequences on every plan")}`);

  return box(`${brand("●")} ${bold(white("ballast-radar lint"))}`, muted("cold email pre-flight"), lines, w);
}

/** Lightweight inline terminal spinner for non-JSON interactive runs. */
export function startSpinner(message: string): { stop: () => void } {
  if (!process.stderr.isTTY) return { stop: () => {} };
  const frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
  let i = 0;
  const timer = setInterval(() => {
    process.stderr.write(`\r${brand(frames[i++ % frames.length]!)} ${muted(message)} `);
  }, 80);
  return {
    stop: () => {
      clearInterval(timer);
      process.stderr.write("\r\x1b[2K");
    },
  };
}
