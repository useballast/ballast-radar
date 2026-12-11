// Domain registration date via RDAP (IANA bootstrap with rdap.org fallback).

type Bootstrap = { services: [string[], string[]][] };

let bootstrap: { at: number; map: Map<string, string> } | null = null;
const DAY = 86_400_000;

async function rdapBase(tld: string): Promise<string> {
  if (!bootstrap || Date.now() - bootstrap.at > DAY) {
    try {
      const res = await fetch("https://data.iana.org/rdap/dns.json", { signal: AbortSignal.timeout(2000) });
      const json = (await res.json()) as Bootstrap;
      const map = new Map<string, string>();
      for (const [tlds, urls] of json.services) {
        const url = urls.find((u) => u.startsWith("https://")) ?? urls[0];
        if (url) for (const t of tlds) map.set(t.toLowerCase(), url.endsWith("/") ? url : `${url}/`);
      }
      bootstrap = { at: Date.now(), map };
    } catch {
      // Keep stale bootstrap if available.
    }
  }
  return bootstrap?.map.get(tld) ?? "https://rdap.org/";
}

type RdapDomain = { events?: { eventAction?: string; eventDate?: string }[] };

export async function registrationDate(domain: string, timeoutMs = 2500): Promise<string | null> {
  const labels = domain.split(".");
  const tld = labels[labels.length - 1]!;
  const base = await rdapBase(tld);
  const deadline = AbortSignal.timeout(timeoutMs);

  for (let i = 0; i <= Math.min(2, labels.length - 2); i++) {
    const name = labels.slice(i).join(".");
    try {
      const res = await fetch(`${base}domain/${name}`, {
        headers: { accept: "application/rdap+json" },
        signal: deadline,
      });
      if (res.status === 404) continue;
      if (!res.ok) return null;
      const data = (await res.json()) as RdapDomain;
      const reg = data.events?.find((e) => e.eventAction === "registration")?.eventDate;
      return reg ? new Date(reg).toISOString() : null;
    } catch {
      return null;
    }
  }
  return null;
}
