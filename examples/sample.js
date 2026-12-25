// Sample JavaScript file showing governed and problematic suppressions.

// Valid, governed security waiver:
// nosemgrep: javascript.lang.security.audit.sqli -- parameterized upstream (exp:2027-03-01, SEC-101, @alice)
const safeQuery = "SELECT 1";

// Expired security waiver (triggers error):
// nosemgrep: javascript.lang.security.detect-child-process -- temporary script (exp:2026-01-15)
const oldNote = "expired example";

// Blanket lint suppression (triggers warning):
// eslint-disable-next-line
const noisy = safeQuery + oldNote;

// File-wide / rule-specific example:
// eslint-disable-next-line no-console -- CLI sample output
console.log(noisy);
