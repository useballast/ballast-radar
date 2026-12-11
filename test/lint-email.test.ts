import { describe, expect, it } from "vitest";
import { checkSpintax, lintEmail, splitSubjectAndBody } from "../src/lint-email.js";

describe("checkSpintax", () => {
  it("counts valid variations while ignoring {{merge_tags}}", () => {
    expect(checkSpintax("{Hi|Hey|Hello} {{first_name}}, {quick question|curious} about {{company}}.")).toEqual({
      ok: true,
      variations: 6,
      errors: [],
    });
  });

  it("catches unclosed, nested and single-brace errors", () => {
    expect(checkSpintax("{Hi|Hey")).toMatchObject({ ok: false });
    expect(checkSpintax("{Hi|{Hey|Yo}}")).toMatchObject({ ok: false });
    expect(checkSpintax("Hi {first_name}")).toMatchObject({ ok: false });
  });
});

describe("lintEmail", () => {
  it("marks a clean short cold email as ready", () => {
    const raw = `Subject: Quick question on outbound\n\n{Hi|Hey} {{first_name}},\n\nNoticed {{company}} is hiring two SDRs. Happy to share how we keep domains out of spam.\n\nWorth a quick look? If not relevant, just reply no and I won't follow up.`;
    const { subject, body } = splitSubjectAndBody(raw);
    const report = lintEmail({ subject, body });
    expect(report.verdict).toBe("ready");
    expect(report.spintaxVariations).toBe(2);
  });

  it("flags fake Re:, link shorteners, spam phrases and broken tags", () => {
    const report = lintEmail({
      subject: "Re: FREE GUARANTEED OFFER!!!",
      body: "Click here https://bit.ly/deal for 100% free access [FIRST_NAME] {{company",
    });
    expect(report.verdict).toBe("fix");
    expect(report.checks.find((c) => c.id === "subject")?.status).toBe("fail");
    expect(report.checks.find((c) => c.id === "links")?.status).toBe("fail");
    expect(report.checks.find((c) => c.id === "syntax")?.status).toBe("fail");
  });
});
