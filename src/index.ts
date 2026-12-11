export { checkDomain, type CheckOptions, type CheckSource, type DomainReport } from "./check-domain.js";
export {
  classifyMx,
  COMMON_DKIM_SELECTORS,
  dnsblCatalog,
  interpretDnsbl,
  interpretZrd,
  isDmarc,
  isSpamhausResolverBlocked,
  isSpf,
  normalizeDomain,
  normalizeSelector,
  parseDkim,
  parseDmarc,
  parseSpf,
  reverseIpv4,
  zrdZone,
} from "./dns-parse.js";
export { gradeFor, scoreDomain, SPF_LOOKUP_LIMIT, WEIGHTS, YOUNG_DOMAIN_DAYS, type CheckRow, type DomainFacts, type DomainScore, type Grade } from "./domain-score.js";
export { checkSpintax, lintEmail, splitSubjectAndBody, type LintCheck, type LintReport } from "./lint-email.js";
