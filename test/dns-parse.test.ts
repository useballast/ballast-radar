import { describe, expect, it } from "vitest";
import {
  classifyMx,
  dnsblCatalog,
  interpretDnsbl,
  interpretZrd,
  isSpamhausResolverBlocked,
  normalizeDomain,
  parseDkim,
  parseDmarc,
  parseSpf,
  reverseIpv4,
  zrdZone,
} from "../src/dns-parse.js";

describe("normalizeDomain", () => {
  it("normalizes emails, URLs and www prefixes", () => {
    expect(normalizeDomain("https://www.Acme.com/pricing")).toBe("acme.com");
    expect(normalizeDomain("alex@getballast.site.")).toBe("getballast.site");
    expect(normalizeDomain("not a domain")).toBeNull();
    expect(normalizeDomain("192.168.1.1")).toBeNull();
  });
});

describe("SPF, DMARC, DKIM & MX parsers", () => {
  it("parses SPF includes and lookup terms", () => {
    const spf = parseSpf("v=spf1 include:_spf.google.com include:spf.zoho.eu mx a -all");
    expect(spf.includes).toEqual(["_spf.google.com", "spf.zoho.eu"]);
    expect(spf.lookupTerms).toBe(4);
    expect(spf.all).toBe("-all");
  });

  it("parses DMARC tags including t=y and rua", () => {
    const d = parseDmarc("v=DMARC1; p=quarantine; pct=50; t=y; rua=mailto:dmarc@acme.com");
    expect(d).toMatchObject({ policy: "quarantine", pct: 50, testing: true, rua: ["mailto:dmarc@acme.com"] });
  });

  it("detects valid vs revoked DKIM records", () => {
    expect(parseDkim("v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4")).toEqual({ valid: true, keyType: "rsa" });
    expect(parseDkim("v=DKIM1; p=")).toEqual({ valid: false, keyType: "rsa" });
    expect(parseDkim("google-site-verification=abc")).toBeNull();
  });

  it("classifies MX providers", () => {
    expect(classifyMx(["aspmx.l.google.com."])).toEqual({ family: "google", label: "Google Workspace" });
    expect(classifyMx(["acme-com.mail.protection.outlook.com"])).toEqual({ family: "microsoft", label: "Microsoft 365" });
  });
});

describe("DNSBL & Spamhaus DQS", () => {
  it("treats Spamhaus 127.255.255.254 as unknown (resolver blocked), never listed", () => {
    expect(interpretDnsbl("spamhaus-dbl", ["127.255.255.254"])).toBe("unknown");
    expect(isSpamhausResolverBlocked("spamhaus-dbl", ["127.255.255.254"])).toBe(true);
    expect(interpretDnsbl("spamhaus-dbl", ["127.0.1.2"])).toBe("listed");
    expect(isSpamhausResolverBlocked("spamhaus-dbl", ["127.0.1.2"])).toBe(false);
  });

  it("switches Spamhaus zones to DQS when key is supplied", () => {
    expect(zrdZone(null)).toBeNull();
    expect(zrdZone("mykey")).toBe("mykey.zrd.dq.spamhaus.net");
    expect(dnsblCatalog("mykey").domain[0]?.zone).toBe("mykey.dbl.dq.spamhaus.net");
    expect(dnsblCatalog(null).domain[0]?.zone).toBe("dbl.spamhaus.org");
    expect(interpretZrd(["127.0.2.6"])).toEqual({ status: "listed", hours: 6 });
    expect(reverseIpv4("1.2.3.4")).toBe("4.3.2.1");
  });
});
