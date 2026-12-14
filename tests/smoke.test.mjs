import assert from "node:assert";
import { existsSync, readFileSync } from "node:fs";
const required = [".gitignore","LICENSE","CONTRIBUTING.md","CODE_OF_CONDUCT.md","SECURITY.md","CHANGELOG.md",".env.example",".editorconfig",".prettierrc.json","eslint.config.js",".github/CODEOWNERS",".github/workflows/ci.yml"];
for (const f of required) assert.ok(existsSync(f), `missing ${f}`);
const readme = readFileSync("README.md","utf8");
assert.ok(readme.includes("https://auth.productbyronee.me"), "README must link the individual live app URL");
assert.ok(readme.includes("Full Executive Portfolio"), "README must keep portfolio separate");
assert.ok(!readme.includes("roneemedhi" + "@gmail.com"), "no personal email in README");
console.log("admin-auth-service smoke tests passed");
