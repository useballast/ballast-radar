import { lookup, Resolver } from "node:dns/promises";
import { isIP } from "node:net";

let cachedResolver: Promise<Resolver> | null = null;
let cachedKey = "";

export function getResolver(dnsServer?: string): Promise<Resolver> {
  const key = (dnsServer ?? process.env.DNS_RESOLVER ?? "").trim();
  if (!cachedResolver || cachedKey !== key) {
    cachedKey = key;
    cachedResolver = createResolver(key).catch((error) => {
      cachedResolver = null;
      throw error;
    });
  }
  return cachedResolver;
}

async function createResolver(configured: string): Promise<Resolver> {
  const resolver = new Resolver({ timeout: 2500, tries: 2 });
  if (configured) {
    const [host, port = "53"] = configured.split(":");
    const ip = isIP(host!) ? host! : (await lookup(host!, { family: 4 })).address;
    resolver.setServers([`${ip}:${port}`]);
  } else {
    const system = resolver.getServers();
    resolver.setServers([...new Set(["1.1.1.1", "1.0.0.1", "8.8.8.8", ...system])]);
  }
  return resolver;
}

export type DnsOutcome<T> = { ok: true; value: T } | { ok: false; code: string };

export async function dnsQuery<T>(fn: (r: Resolver) => Promise<T>, dnsServer?: string): Promise<DnsOutcome<T>> {
  try {
    const resolver = await getResolver(dnsServer);
    return { ok: true, value: await fn(resolver) };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "EUNKNOWN";
    return { ok: false, code };
  }
}

export function isNoRecord(code: string): boolean {
  return code === "ENOTFOUND" || code === "ENODATA";
}
