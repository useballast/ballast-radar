import {
  COMMON_DKIM_SELECTORS,
  dnsblCatalog,
  interpretDnsbl,
  interpretZrd,
  isDmarc,
  isSpamhausResolverBlocked,
  isSpf,
  joinTxt,
  normalizeDomain,
  normalizeSelector,
  parseDkim,
  parseSpf,
  reverseIpv4,
  zrdZone,
  type Dnsbl,
} from "./dns-parse.js";
import { scoreDomain, SPF_LOOKUP_LIMIT, type DomainFacts, type DomainScore, type ListResult } from "./domain-score.js";
import { registrationDate } from "./rdap.js";
import { dnsQuery, isNoRecord } from "./resolver.js";

export type CheckSource = "local";

export interface DomainReport extends DomainScore {
  domain: string;
  selector: string | null;
  exists: boolean;
  checkedAt: string;
  durationMs: number;
  source: CheckSource;
  spamhausResolverBlocked: boolean;
  spamhausDqsUsed: boolean;
  facts?: DomainFacts;
}

export interface CheckOptions {
  selector?: string | null;
  spamhausKey?: string | null;
  dnsServer?: string;
}

/** Checks a domain locally via DNS + RDAP. */
export async function checkDomain(rawDomain: string, opts: CheckOptions = {}): Promise<DomainReport> {
  const domain = normalizeDomain(rawDomain);
  if (!domain) throw new Error(`Invalid domain: "${rawDomain}"`);
  const selector = normalizeSelector(opts.selector);

  const started = performance.now();
  const dqsKey = (opts.spamhausKey ?? process.env.SPAMHAUS_DQS_KEY ?? "").trim() || null;
  const { facts, spamhausResolverBlocked } = await gatherFacts(domain, selector, dqsKey, opts.dnsServer);
  const score = scoreDomain(facts);
  return {
    ...score,
    domain,
    selector,
    exists: facts.exists,
    checkedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started),
    source: "local",
    spamhausResolverBlocked,
    spamhausDqsUsed: Boolean(dqsKey),
    facts,
  };
}

async function gatherFacts(
  domain: string,
  selector: string | null,
  dqsKey: string | null,
  dnsServer?: string,
): Promise<{ facts: DomainFacts; spamhausResolverBlocked: boolean }> {
  const lists = dnsblCatalog(dqsKey);
  const selectors = [...new Set([...(selector ? [selector] : []), ...COMMON_DKIM_SELECTORS])];

  const soa = await dnsQuery((r) => r.resolveSoa(domain), dnsServer);
  if (!soa.ok && soa.code === "ENOTFOUND") {
    const [a, mx] = await Promise.all([
      dnsQuery((r) => r.resolve4(domain), dnsServer),
      dnsQuery((r) => r.resolveMx(domain), dnsServer),
    ]);
    if (!a.ok && !mx.ok && a.code === "ENOTFOUND" && mx.code === "ENOTFOUND") {
      return { facts: emptyFacts(domain, selectors), spamhausResolverBlocked: false };
    }
  }

  const [mx, apexTxt, dmarcTxt, dkim, domainLists, registeredAt, firstSeenHours, mtaSts, bimi] = await Promise.all([
    dnsQuery((r) => r.resolveMx(domain), dnsServer),
    dnsQuery((r) => r.resolveTxt(domain), dnsServer),
    dnsQuery((r) => r.resolveTxt(`_dmarc.${domain}`), dnsServer),
    checkDkim(domain, selectors, dnsServer),
    Promise.all(lists.domain.map((l) => queryList(l, domain, dnsServer))),
    registrationDate(domain).catch(() => null),
    queryZrd(domain, dqsKey, dnsServer),
    txtStartsWith(`_mta-sts.${domain}`, "v=stsv1", dnsServer),
    txtStartsWith(`default._bimi.${domain}`, "v=bimi1", dnsServer),
  ]);

  const mxHosts = mx.ok ? mx.value.filter((m) => m.exchange && m.exchange !== ".") : [];
  const spfRecords = apexTxt.ok ? joinTxt(apexTxt.value).filter(isSpf) : [];
  const [spfLookups, ipLists] = await Promise.all([
    spfRecords.length === 1 ? countSpfLookups(spfRecords[0]!, dnsServer) : Promise.resolve(null),
    checkMxIps(mxHosts, lists.ip, dnsServer),
  ]);

  const spamhausResolverBlocked =
    domainLists.some((l) => l.resolverBlocked) || ipLists.some((ip) => ip.lists.some((l) => l.resolverBlocked));

  return {
    facts: {
      domain,
      exists: true,
      mx: mxHosts.map((m) => ({ exchange: m.exchange, priority: m.priority })),
      spfRecords,
      spfLookups,
      dmarcRecords: dmarcTxt.ok ? joinTxt(dmarcTxt.value).filter(isDmarc) : [],
      dkim,
      domainLists,
      ipLists,
      registeredAt,
      firstSeenHours,
      mtaSts,
      bimi,
    },
    spamhausResolverBlocked,
  };
}

function emptyFacts(domain: string, selectors: string[]): DomainFacts {
  return {
    domain,
    exists: false,
    mx: [],
    spfRecords: [],
    spfLookups: null,
    dmarcRecords: [],
    dkim: { checked: selectors, found: [] },
    domainLists: [],
    ipLists: [],
    registeredAt: null,
    firstSeenHours: null,
    mtaSts: false,
    bimi: false,
  };
}

async function checkDkim(domain: string, selectors: string[], dnsServer?: string): Promise<DomainFacts["dkim"]> {
  const found: { selector: string; valid: boolean }[] = [];
  const chunkSize = 5;
  for (let i = 0; i < selectors.length; i += chunkSize) {
    const chunk = selectors.slice(i, i + chunkSize);
    const results = await Promise.all(
      chunk.map(async (selector) => {
        const txt = await dnsQuery((r) => r.resolveTxt(`${selector}._domainkey.${domain}`), dnsServer);
        if (!txt.ok) return null;
        for (const record of joinTxt(txt.value)) {
          const parsed = parseDkim(record);
          if (parsed) return { selector, valid: parsed.valid };
        }
        return null;
      }),
    );
    for (const r of results) if (r) found.push(r);
  }
  return { checked: selectors, found };
}

async function queryList(list: Dnsbl, key: string, dnsServer?: string): Promise<ListResult> {
  const answer = await dnsQuery((r) => r.resolve4(`${key}.${list.zone}`), dnsServer);
  if (answer.ok) {
    return {
      id: list.id,
      name: list.name,
      status: interpretDnsbl(list.id, answer.value),
      resolverBlocked: isSpamhausResolverBlocked(list.id, answer.value),
    };
  }
  return { id: list.id, name: list.name, status: isNoRecord(answer.code) ? "clean" : "unknown" };
}

async function checkMxIps(mx: { exchange: string; priority: number }[], lists: Dnsbl[], dnsServer?: string): Promise<DomainFacts["ipLists"]> {
  const hosts = [...mx].sort((a, b) => a.priority - b.priority).slice(0, 3);
  const answers = await Promise.all(hosts.map((h) => dnsQuery((r) => r.resolve4(h.exchange), dnsServer)));
  const ips = [...new Set(answers.flatMap((a) => (a.ok ? a.value : [])))].slice(0, 4);

  return Promise.all(
    ips.map(async (ip) => {
      const reversed = reverseIpv4(ip);
      const results = reversed ? await Promise.all(lists.map((l) => queryList(l, reversed, dnsServer))) : [];
      return { ip, lists: results };
    }),
  );
}

async function queryZrd(domain: string, dqsKey: string | null, dnsServer?: string): Promise<number | null> {
  const zone = zrdZone(dqsKey);
  if (!zone) return null;
  const answer = await dnsQuery((r) => r.resolve4(`${domain}.${zone}`), dnsServer);
  return answer.ok ? interpretZrd(answer.value).hours : null;
}

async function txtStartsWith(name: string, prefix: string, dnsServer?: string): Promise<boolean> {
  const txt = await dnsQuery((r) => r.resolveTxt(name), dnsServer);
  return txt.ok && joinTxt(txt.value).some((t) => t.trim().toLowerCase().startsWith(prefix));
}

async function countSpfLookups(record: string, dnsServer?: string): Promise<number | null> {
  let total = 0;
  let failed = false;
  const seen = new Set<string>();

  async function walk(rec: string, depth: number): Promise<void> {
    const spf = parseSpf(rec);
    total += spf.lookupTerms;
    if (total > SPF_LOOKUP_LIMIT || depth >= 10) return;
    const targets = [...spf.includes, ...(spf.redirect ? [spf.redirect] : [])].filter((t) => !t.includes("%") && !seen.has(t));
    targets.forEach((t) => seen.add(t));
    await Promise.all(
      targets.map(async (target) => {
        const txt = await dnsQuery((r) => r.resolveTxt(target), dnsServer);
        if (!txt.ok) {
          if (!isNoRecord(txt.code)) failed = true;
          return;
        }
        const child = joinTxt(txt.value).find(isSpf);
        if (child) await walk(child, depth + 1);
      }),
    );
  }

  await walk(record, 0);
  return failed && total <= SPF_LOOKUP_LIMIT ? null : total;
}
