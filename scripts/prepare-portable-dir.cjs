"use strict";

/**
 * Prepare a packaged Windows unpacked directory for zero-pollution USB portable mode.
 *
 * Usage:
 *   node scripts/prepare-portable-dir.cjs [targetDir]
 *
 * Defaults to `release/win-unpacked`. Creates `portable.flag` and an empty
 * `data/` directory beside `Netcatty.exe` so launching it from a USB drive keeps
 * all userData, cache, logs, temp files, and AES-256-GCM encrypted credentials
 * strictly inside `<targetDir>/data`.
 */

const fs = require("node:fs");
const path = require("node:path");

const targetArg = process.argv[2] || path.join("release", "win-unpacked");
const targetDir = path.resolve(process.cwd(), targetArg);

if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
  console.error(`[prepare-portable-dir] Directory not found: ${targetDir}`);
  console.error("Build the unpacked Windows app first (e.g. npm run pack:win-x64 or npm run pack:dir).");
  process.exit(1);
}

const flagPath = path.join(targetDir, "portable.flag");
const dataDir = path.join(targetDir, "data");

fs.writeFileSync(
  flagPath,
  "Netcatty portable mode marker. All data, cache, logs, and temp files are stored in ./data.\n",
  "utf8",
);
fs.mkdirSync(dataDir, { recursive: true });

console.log(`[prepare-portable-dir] Portable mode enabled in: ${targetDir}`);
console.log(`  - Created: ${flagPath}`);
console.log(`  - Ensured: ${dataDir}`);
