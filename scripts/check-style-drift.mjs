#!/usr/bin/env node
// Style-drift gate for the web panel.
//
// The token file exists so that a colour decision is made once. This script is
// what makes that true after the first busy day: application code may use
// semantic classes only, and any Tailwind palette class, hex literal or rgb()
// outside the copied token file fails the build.
//
// Allowlist is narrow and explicit — inline SVG art, <meta name="theme-color">
// and chart series are the only legitimate places for a raw colour today.
//
// Usage: node scripts/check-style-drift.mjs

import { readdirSync, readFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const web = join(root, "web");

const PALETTE = /\b(?:bg|text|border|ring|outline|from|via|to|fill|stroke|shadow|divide|placeholder|accent|caret|decoration)-(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-\d{2,3}\b/;
const HEX = /#[0-9a-fA-F]{3,8}\b/;
const RGB = /\brgba?\(/;

// Files the gate reads. Anything else (the token file itself, generated
// artifacts) is out of scope by definition.
const SOURCE = /\.(tsx?|jsx?|css|html)$/;
const SKIP = [/^src\/styles\/tokens\.css$/, /^dist\//, /^node_modules\//];

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (entry === "node_modules" || entry === "dist" || entry === ".git") continue;
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

const failures = [];

for (const file of walk(web)) {
  const rel = relative(web, file).replaceAll("\\", "/");
  if (!SOURCE.test(rel) || SKIP.some((re) => re.test(rel))) continue;
  const lines = readFileSync(file, "utf8").split("\n");
  lines.forEach((line, i) => {
    const where = `web/${rel}:${i + 1}`;
    if (PALETTE.test(line)) failures.push(`${where}  palette class  ${line.trim()}`);
    if (HEX.test(line) && !/(?:name="theme-color"|url\(|content=)/.test(line))
      failures.push(`${where}  hex literal    ${line.trim()}`);
    if (RGB.test(line)) failures.push(`${where}  rgb()          ${line.trim()}`);
  });
}

// The copy must be exactly the bytes the Design repository published.
const pinFile = join(root, "DESIGN_PIN");
try {
  const pinned = readFileSync(pinFile, "utf8").trim().split(/\s+/)[0];
  const actual = execFileSync("sha256sum", [join(web, "src/styles/tokens.css")], {
    encoding: "utf8",
  }).trim().split(/\s+/)[0];
  if (pinned !== actual) {
    failures.push(
      `DESIGN_PIN mismatch: pinned ${pinned.slice(0, 12)}…, copied file is ${actual.slice(0, 12)}… ` +
        "— re-copy tokens.css from the Design repository and update the pin in the same commit",
    );
  }
} catch (err) {
  failures.push(`DESIGN_PIN could not be verified: ${err.message}`);
}

if (failures.length) {
  console.error(`style drift: ${failures.length} problem(s)\n`);
  for (const f of failures) console.error(`  ${f}`);
  console.error(
    "\nUse the semantic tokens (bg-card, text-muted-foreground, border-border, …)." +
      "\nA genuinely new colour belongs in Design/tokens/tokens.css, not here.",
  );
  process.exit(1);
}

console.log("style drift: none — semantic tokens only, DESIGN_PIN matches");
