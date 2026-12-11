import { describe, expect, it } from "vitest";
import { scoreDomain, type DomainFacts } from "../src/domain-score.js";

const healthyFacts: DomainFacts = {
  domain: "acme.com",
  exists: true,
  mx: [{ exchange: "aspmx.l.google.com", priority: 1 }],
  spfRecords: ["v=spf1 include:_spf.google.com ~all"],
  spfLookups: 3,
  dmarcRecords: ["v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.com"],
  dkim: { checked: ["google"], found: [{ selector: "google", valid: true }] },
  domainLists: [
    { id: "spamhaus-dbl", name: "Spamhaus DBL", status: "clean" },
    { id: "surbl", name: "SURBL", status: "clean" },
  ],
  ipLists: [{ ip: "142.250.27.27", lists: [{ id: "spamcop", name: "SpamCop", status: "clean" }] }],
  registeredAt: "2020-01-15T00:00:00.000Z",
  firstSeenHours: null,
  mtaSts: false,
  bimi: false,
};

describe("scoreDomain", () => {
  it("scores a fully authenticated clean domain 100 / Grade A", () => {
    const res = scoreDomain(healthyFacts, new Date("2026-12-11T00:00:00Z"));
    expect(res.score).toBe(100);
    expect(res.grade).toBe("A");
    expect(res.checks.filter((c) => c.fix)).toHaveLength(0);
  });

  it("penalizes SPF > 10 lookups, missing DMARC and domain blacklist hits", () => {
    const res = scoreDomain(
      {
        ...healthyFacts,
        spfLookups: 12,
        dmarcRecords: [],
        domainLists: [{ id: "spamhaus-dbl", name: "Spamhaus DBL", status: "listed" }],
      },
      new Date("2026-12-11T00:00:00Z"),
    );
    expect(res.score).toBeLessThan(70);
    expect(res.checks.find((c) => c.id === "spf")?.status).toBe("fail");
    expect(res.checks.find((c) => c.id === "dmarc")?.status).toBe("fail");
    expect(res.checks.find((c) => c.id === "blacklists")?.status).toBe("fail");
  });
});
