import { readFileSync } from "node:fs";
import { checkDomain, type CheckOptions, type DomainReport } from "./check-domain.js";
import { lintEmail, splitSubjectAndBody } from "./lint-email.js";
import { renderDomainReport, renderFleetReport, renderLintReport, setColor, startSpinner } from "./ui.js";

const VERSION = "0.1.0";

const HELP = `
ballast-radar v${VERSION} — Terminal radar for cold email domain deliverability & copy linting.

Usage:
  ballast-radar <domain...> [options]     Check MX, SPF, DKIM, DMARC, 9 DNSBLs & domain age
  ballast-radar lint <file> [options]     Lint a cold email for spam phrases, spintax & links

Options:
  -f, --file <path>          Read domains from a newline-separated file
  -s, --selector <name>      Custom DKIM selector to probe alongside common selectors
  -w, --watch                Live terminal dashboard (press r to refresh, q to quit)
  -i, --interval <sec>       Watch refresh interval in seconds (default: 60, min: 15)
  --spamhaus-key <key>       Spamhaus DQS key (or set SPAMHAUS_DQS_KEY env var)
  --dns <ip[:port]>          Custom recursive DNS resolver (or set DNS_RESOLVER)
  --min-score <0-100>        Exit with code 1 if any domain scores below this threshold (for CI)
  --json                     Output machine-readable JSON
  --no-color                 Disable ANSI colors
  -h, --help                 Show this help
  -v, --version              Show version

Lint options:
  --subject <text>           Subject line (overrides "Subject:" header in file)
  --body <text>              Email body text (alternative to passing a file or stdin)

Examples:
  npx ballast-radar ballast.to
  npx ballast-radar acme.com getacme.io tryacme.com --watch
  SPAMHAUS_DQS_KEY=yourkey npx ballast-radar acme.com
  npx ballast-radar lint email.txt
  npx ballast-radar acme.com --min-score 80 --json
`.trim();

interface ParsedArgs {
  mode: "radar" | "lint" | "help" | "version";
  positionals: string[];
  file?: string;
  selector?: string;
  watch: boolean;
  intervalSec: number;
  spamhausKey?: string;
  dnsServer?: string;
  minScore?: number;
  json: boolean;
  noColor: boolean;
  subject?: string;
  body?: string;
}

function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = {
    mode: "radar",
    positionals: [],
    watch: false,
    intervalSec: 60,
    json: false,
    noColor: false,
  };

  let i = 0;
  if (argv[0] === "lint") {
    out.mode = "lint";
    i = 1;
  }

  const nextVal = (flag: string): string => {
    const v = argv[++i];
    if (v === undefined) throw new Error(`Missing value for ${flag}`);
    return v;
  };

  for (; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") {
      out.mode = "help";
      return out;
    }
    if (arg === "-v" || arg === "--version") {
      out.mode = "version";
      return out;
    }
    if (arg === "-w" || arg === "--watch") out.watch = true;
    else if (arg === "--json") out.json = true;
    else if (arg === "--no-color") out.noColor = true;
    else if (arg === "-f" || arg === "--file") out.file = nextVal(arg);
    else if (arg === "-s" || arg === "--selector") out.selector = nextVal(arg);
    else if (arg === "-i" || arg === "--interval") {
      const n = Number.parseInt(nextVal(arg), 10);
      if (!Number.isFinite(n) || n < 15) throw new Error("--interval must be at least 15 seconds.");
      out.intervalSec = n;
    } else if (arg === "--spamhaus-key") out.spamhausKey = nextVal(arg);
    else if (arg === "--dns") out.dnsServer = nextVal(arg);
    else if (arg === "--min-score") {
      const n = Number.parseInt(nextVal(arg), 10);
      if (!Number.isFinite(n) || n < 0 || n > 100) throw new Error("--min-score must be between 0 and 100.");
      out.minScore = n;
    } else if (arg === "--subject") out.subject = nextVal(arg);
    else if (arg === "--body") out.body = nextVal(arg);
    else if (arg === "--lint") {
      out.mode = "lint";
      const target = argv[i + 1];
      if (target && !target.startsWith("-")) out.positionals.push(argv[++i]!);
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      out.positionals.push(arg);
    }
  }
  return out;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8");
}

async function runLint(args: ParsedArgs): Promise<number> {
  let raw = "";
  let label = "email";
  if (args.body !== undefined) {
    raw = args.body;
    label = "inline email";
  } else if (args.positionals[0]) {
    label = args.positionals[0]!;
    raw = readFileSync(label, "utf8");
  } else if (!process.stdin.isTTY) {
    label = "stdin";
    raw = await readStdin();
  } else {
    console.error("Usage: ballast-radar lint <file>  (or pass --body \"...\" / pipe stdin)");
    return 2;
  }

  const split = splitSubjectAndBody(raw);
  const report = lintEmail({ subject: args.subject ?? split.subject, body: args.body !== undefined ? args.body : split.body });
  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(renderLintReport(report, label));
  }
  return report.verdict === "fix" ? 1 : 0;
}

async function checkAll(domains: string[], opts: CheckOptions): Promise<DomainReport[]> {
  const concurrency = 5;
  const results: DomainReport[] = new Array(domains.length);
  let cursor = 0;

  await Promise.all(
    Array.from({ length: Math.min(concurrency, domains.length) }, async () => {
      while (cursor < domains.length) {
        const idx = cursor++;
        results[idx] = await checkDomain(domains[idx]!, opts);
      }
    }),
  );
  return results;
}

function loadDomains(args: ParsedArgs): string[] {
  const list = [...args.positionals];
  if (args.file) {
    const contents = readFileSync(args.file, "utf8");
    for (const line of contents.split(/\r?\n/)) {
      const clean = line.split("#")[0]?.trim();
      if (clean) list.push(clean);
    }
  }
  return [...new Set(list)];
}

async function runWatch(domains: string[], opts: CheckOptions, intervalSec: number): Promise<number> {
  const prevScores = new Map<string, number>();
  const useAltScreen = Boolean(process.stdout.isTTY);
  let timer: NodeJS.Timeout | null = null;
  let running = false;
  let stopped = false;
  let lastFrame = "";

  const drawFrame = (frame: string) => {
    if (useAltScreen) {
      process.stdout.write(`\x1b[H\x1b[J${frame}\n`);
    } else {
      console.log(frame);
    }
  };

  const paint = async () => {
    if (running || stopped) return;
    running = true;
    try {
      const reports = await checkAll(domains, opts);
      if (stopped) return;
      const frame =
        reports.length === 1
          ? renderDomainReport(reports[0]!, { watch: true, prevScore: prevScores.get(reports[0]!.domain) })
          : renderFleetReport(reports, { watch: true, prevScores });
      lastFrame = frame;
      drawFrame(frame);
      for (const r of reports) prevScores.set(r.domain, r.score);
    } catch (error) {
      if (useAltScreen) process.stdout.write("\x1b[H\x1b[J");
      console.error(`Refresh error: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      running = false;
      if (!stopped) {
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => void paint(), intervalSec * 1000);
      }
    }
  };

  if (useAltScreen) {
    process.stdout.write("\x1b[?1049h\x1b[?25l\x1b[H\x1b[J");
    process.stdout.write(`Scanning ${domains.length === 1 ? domains[0] : `${domains.length} domains`}…\n`);
  }

  return new Promise<number>((resolve) => {
    const cleanup = () => {
      if (stopped) return;
      stopped = true;
      if (timer) clearTimeout(timer);
      if (process.stdin.isTTY) {
        process.stdin.setRawMode(false);
        process.stdin.pause();
      }
      if (useAltScreen) {
        process.stdout.write("\x1b[?25h\x1b[?1049l");
        if (lastFrame) console.log(lastFrame);
      }
      resolve(0);
    };

    process.on("SIGINT", cleanup);
    process.on("SIGTERM", cleanup);

    if (process.stdin.isTTY) {
      process.stdin.setRawMode(true);
      process.stdin.resume();
      process.stdin.setEncoding("utf8");
      process.stdin.on("data", (key: string) => {
        if (key === "q" || key === "\u0003") cleanup();
        else if (key === "r" || key === "R") {
          if (timer) clearTimeout(timer);
          void paint();
        }
      });
    }

    void paint();
  });
}

async function main(): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    return 2;
  }

  if (args.noColor || args.json) setColor(false);
  if (args.mode === "help") {
    console.log(HELP);
    return 0;
  }
  if (args.mode === "version") {
    console.log(VERSION);
    return 0;
  }
  if (args.mode === "lint") return runLint(args);

  const domains = loadDomains(args);
  if (domains.length === 0) {
    console.log(HELP);
    return 0;
  }

  const opts: CheckOptions = {
    selector: args.selector,
    spamhausKey: args.spamhausKey,
    dnsServer: args.dnsServer,
  };

  if (args.watch && !args.json) {
    return runWatch(domains, opts, args.intervalSec);
  }

  const spinner = args.json ? { stop: () => {} } : startSpinner(`Scanning ${domains.length === 1 ? domains[0] : `${domains.length} domains`}…`);
  let reports: DomainReport[];
  try {
    reports = await checkAll(domains, opts);
  } finally {
    spinner.stop();
  }

  if (args.json) {
    console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
  } else if (reports.length === 1) {
    console.log(renderDomainReport(reports[0]!));
  } else {
    console.log(renderFleetReport(reports));
  }

  if (args.minScore !== undefined && reports.some((r) => r.score < args.minScore!)) {
    return 1;
  }
  return 0;
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
