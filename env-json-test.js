try {
  require("dotenv").config();
} catch (_) {}

const raw = process.env.IMAP_ACCOUNTS_JSON;

if (!raw) {
  console.error("IMAP_ACCOUNTS_JSON is not set");
  process.exit(1);
}

function tryFix(str) {
  let s = str.trim();

  // Strip markdown link syntax [text](url) -> url
  s = s.replace(/\[([^\]]*)\]\(([^)]*)\)/g, "$2");

  // Replace smart/curly quotes with straight quotes
  s = s.replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"');

  // Replace single-quoted strings with double-quoted
  // Only replace outer string delimiters (not apostrophes inside words)
  s = s.replace(/'([^'\\]*(\\.[^'\\]*)*)'/g, '"$1"');

  // Remove trailing commas before ] or }
  s = s.replace(/,\s*([\]}])/g, "$1");

  // Quote unquoted keys: { key: value } -> { "key": value }
  s = s.replace(/([{,]\s*)([a-zA-Z_][a-zA-Z0-9_]*)(\s*:)/g, '$1"$2"$3');

  return s;
}

let parsed;
let fixed = false;

try {
  parsed = JSON.parse(raw);
} catch (e) {
  console.warn("IMAP_ACCOUNTS_JSON is not valid JSON, attempting to fix...");
  const attempt = tryFix(raw);
  try {
    parsed = JSON.parse(attempt);
    fixed = true;
    console.log("\nFixed JSON:\n" + JSON.stringify(parsed, null, 2));
    console.log("\nSet this as your IMAP_ACCOUNTS_JSON value.");
  } catch (e2) {
    console.error("Could not auto-fix. Original error:", e.message);
    console.error("After fix attempt:", e2.message);
    process.exit(1);
  }
}

if (!fixed) {
  console.log("IMAP_ACCOUNTS_JSON is valid JSON.");
  console.log(JSON.stringify(parsed, null, 2));
}
