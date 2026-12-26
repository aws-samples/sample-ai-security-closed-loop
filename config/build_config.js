// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0
// Build config.json from the console model defaults + the v0.1 scope + per-environment overrides.
// usage: node config/build_config.js <out.json> [overrides.json]
// Overrides default to config/overrides.json (not committed; copy config/overrides.example.json).
// The same config.json can be produced or edited in the console (console/console.html → 导出 config.json).
const path = require("path"), fs = require("fs");
const M = require(path.join(__dirname, "..", "console", "model.js"));
const c = M.defaults();

// scope: identity and access management + CloudTrail activity detection + GuardDuty threat detection
for (const id of Object.keys(c.ingestion.sources)) c.ingestion.sources[id] = false;
Object.assign(c.ingestion.sources, {config: true, cspm_iam: true, aa_ext: true, aa_unused: true, idc_scan: true, iam_scan: true, ct_detect: true, gd: true, exposure_scan: true});
c.ingestion.params.ct_detect.aggregate = false;   // aggregate rules need CloudTrail Lake (not in v0.1)

const ovPath = process.argv[3] || path.join(__dirname, "overrides.json");
if (fs.existsSync(ovPath)) {
  const merged = M.merge(c, JSON.parse(fs.readFileSync(ovPath, "utf8")));
  Object.assign(c, merged);
} else {
  console.warn(`no overrides file (${ovPath}): using defaults — unregistered accounts are treated as production, no DevOps Agent space`);
}

fs.writeFileSync(process.argv[2], JSON.stringify(c, null, 1));
console.log("config:", process.argv[2], "validation:", M.validate(c).map(v => v[0]).join(",") || "ok");
