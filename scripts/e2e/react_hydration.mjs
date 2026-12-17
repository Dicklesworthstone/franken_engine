// Use an external install of react@18.3.1, react-dom@18.3.1 and Playwright
// with Chromium. No packages or browser assets are fetched by this test.
// NODE_ENV=production REACT_REFERENCE_ROOT=/path/to/node_modules \
//   node scripts/e2e/react_hydration.mjs /path/to/frankenctl
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

assert.equal(process.env.NODE_ENV, "production");
assert.ok(process.env.REACT_REFERENCE_ROOT && process.argv[2], "Supply React modules and frankenctl");
const modules = resolve(process.env.REACT_REFERENCE_ROOT);
const work = mkdtempSync(join(tmpdir(), "franken-hydration-"));
console.log("Hydration fixtures", work);
symlinkSync(modules, join(work, "node_modules"), "dir");
const require = createRequire(join(work, "oracle.cjs"));
const React = require("react");
const server = require("react-dom/server");
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright");
assert.equal(React.version, "18.3.1");
assert.equal(server.version, React.version);
assert.equal(require("react-dom/package.json").version, React.version);

const app = join(work, "app");
mkdirSync(app);
const entry = join(app, "form.mjs");
writeFileSync(entry, `
import React, { useId } from "react";
import { Field } from "./field.mjs";
export default function Form() {
  return React.createElement("section", { id: useId() }, null, React.createElement(Field));
}
`);
writeFileSync(join(app, "field.mjs"), `
import React from "react";
export function Field() {
  const id = React.useId();
  const [clicked, setClicked] = React.useState(false);
  return React.createElement("div", null,
    React.createElement("label", { htmlFor: id }, "Field"),
    React.createElement("input", { id }),
    React.createElement("button", { onClick: () => setClicked(true) }, clicked ? id : "Show ID"));
}
`);

const origin = "https://app.test";
function invoke(target, source, outDir, extraArgs = []) {
  const result = spawnSync(resolve(process.argv[2]), [
    "react", "build", "--entry", source, "--target", target,
    "--external", "react=" + origin + "/react.mjs",
    "--external", "react-dom/client=" + origin + "/client.mjs",
    ...extraArgs,
    "--out-dir", outDir,
    "--trace-id", "hydration", "--decision-id", "form", "--policy-id", "test",
  ], { encoding: "utf8", timeout: 60_000 });
  assert.ifError(result.error);
  return result;
}

function successfulReport(result) {
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.blocked, false);
  assert.equal(report.diagnostic.error_code, "OK");
  return report;
}

function build(target) {
  return successfulReport(invoke(target, entry, join(work, target)));
}

// Exercise the emitted .js specifier in a TypeScript dependency two edges
// away from the TSX entry. Neither the entry nor the re-export changes.
function buildArticle(name, candidates, failure) {
  const project = join(work, name);
  mkdirSync(project);
  const source = join(project, "article.tsx");
  writeFileSync(source, `
import { label } from "./data.ts";
export default function Article() { return <article>{label}</article>; }
`);
  writeFileSync(join(project, "data.ts"), 'export { label } from "./label.js";');
  for (const [file, value] of Object.entries(candidates)) {
    writeFileSync(join(project, file), `export const label: string = ${JSON.stringify(value)};`);
  }
  const outDir = join(project, "dist");
  const result = invoke("hydration", source, outDir, ["--external", "react/jsx-runtime=" + origin + "/jsx.mjs"]);
  if (failure) {
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, failure);
    assert.equal(existsSync(outDir), false);
    return;
  }
  const { build_directory, hydration_build } = successfulReport(result);
  const expected = server.renderToString(React.createElement("article", null, candidates["label.ts"]));
  assert.equal(readFileSync(join(build_directory, "ssr-output.html"), "utf8"), expected);
  return hydration_build;
}

buildArticle("missing", {}, /FE-REACT-BUILD-MISSING/);
buildArticle("ambiguous", { "label.ts": "One", "label.tsx": "Two" }, /FE-REACT-BUILD-AMBIGUOUS/);
const first = buildArticle("first", { "label.ts": "One" });
const second = buildArticle("second", { "label.ts": "Two & three" });
const bySource = build => Object.fromEntries(build.client.modules.map(m => [m.source_path, m]));
const before = bySource(first);
const after = bySource(second);
for (const path of ["article.tsx", "data.ts"]) {
  assert.deepEqual(before[path].source_hash, after[path].source_hash);
}
assert.notDeepEqual(before["label.ts"].output_hash, after["label.ts"].output_hash);
for (const key of ["ssr_graph_hash", "client_graph_hash", "hydration_hash"]) {
  assert.notDeepEqual(first[key], second[key], key);
}

const broken = join(app, "broken.mjs");
writeFileSync(broken, 'export default function Form() { throw new Error("unavailable form"); }');
const { default: Broken } = await import(pathToFileURL(broken));
assert.throws(() => server.renderToString(React.createElement(Broken)), /unavailable form/);
const denied = join(app, "denied.ts");
writeFileSync(denied, 'export default function Form() { return hostcall<"fs:read">("unavailable"); }');
for (const [source, reason] of [
  [broken, /FE-REACT-SSR-EXECUTION: .*unavailable form/],
  [denied, /FE-REACT-SSR-EXECUTION: .*capability denied: fs:read/],
]) {
  const failedDir = join(work, "failed-" + basename(source));
  const failed = invoke("hydration", source, failedDir);
  assert.equal(failed.status, 2, failed.stderr);
  assert.match(failed.stderr, reason);
  assert.equal(existsSync(failedDir), false, "failed render published a partial build");
}

const { default: Form } = await import(pathToFileURL(entry));
const expected = server.renderToString(React.createElement(Form));
const client = build("client");
assert.equal(client.build.modules.length, 2);
for (const { source_path, asset_path, source_map } of client.build.modules) {
  const map = readFileSync(join(client.build_directory, asset_path + ".map"), "utf8");
  assert.equal(map, source_map);
  assert.deepEqual(JSON.parse(map).sourcesContent, [readFileSync(join(app, source_path), "utf8")]);
}
const ssr = build("ssr");
assert.equal(readFileSync(join(ssr.build_directory, "ssr-output.html"), "utf8"), expected);
const report = build("hydration");
assert.deepEqual(build("hydration"), report);
assert.deepEqual(report.hydration_build.client, client.build);
assert.deepEqual(report.hydration_build.ssr, ssr.ssr_build);
const output = name => readFileSync(join(report.build_directory, name), "utf8");
assert.equal(output("ssr-output.html"), expected);
assert.equal(report.hydration_build.ssr.rendered_html, expected);

// A previous, incomplete publication cannot be reused as a successful build.
const partial = join(work, "partial");
const incomplete = join(partial, basename(report.build_directory));
mkdirSync(incomplete, { recursive: true });
writeFileSync(join(incomplete, "index.html"), output("index.html"));
const retry = invoke("hydration", entry, partial);
assert.equal(retry.status, 2, retry.stderr);
assert.match(retry.stderr, /existing React build .* is incomplete/);
assert.equal(existsSync(join(incomplete, "hydration-manifest.json")), false);

// Serve the published files verbatim. The two import-map targets expose
// the pinned browser distributions through the exports the app imports.
const assets = new Map([
  ["/react.mjs", "export default window.React; export const { createElement, useId } = window.React;"],
  ["/client.mjs", "window.original = document.querySelector('input'); export const hydrateRoot = window.ReactDOM.hydrateRoot;"],
  ["/hydration-bootstrap.mjs", output("hydration-bootstrap.mjs")],
]);
for (const { asset_path } of report.hydration_build.client.modules) {
  const code = output(asset_path);
  assert.equal(code, readFileSync(join(client.build_directory, asset_path), "utf8"));
  assets.set("/" + asset_path, code);
}
const distributions = ["react", "react-dom"].map(name =>
  readFileSync(join(modules, name, "umd", name + ".production.min.js"), "utf8")
).join("\n");
const published = output("index.html");
const marker = '<script id="__FRANKEN_HYDRATION_DATA__" type="application/json">';
const start = published.indexOf(marker) + marker.length;
const end = published.indexOf("</script>", start);
assert.ok(start >= marker.length && end > start);
const original = JSON.parse(published.slice(start, end));
const graphMismatch = "Hydration payload graph hashes do not match client bootstrap";
const metadataMismatch = "Hydration payload metadata does not match client bootstrap";
const containerMismatch = "Hydration container hash mismatch: DOM does not match manifest";
const changes = [
  ["client_graph_hash", original.ssr_graph_hash, graphMismatch],
  ["ssr_graph_hash", original.html_hash, graphMismatch],
  ["html_hash", original.client_graph_hash, graphMismatch],
  ["hydration_hash", original.html_hash, containerMismatch],
  ["schema_version", "other", metadataMismatch],
  ["container_id", "other", metadataMismatch],
  ["entry_asset", original.bootstrap_asset, metadataMismatch],
  ["bootstrap_asset", original.entry_asset, metadataMismatch],
  ["rendered_root_kind", "named_app", metadataMismatch],
  ["rendered_element_count", original.rendered_element_count + 1, metadataMismatch],
  ["invalid_hash_pair", "z".repeat(64), containerMismatch],
];
const refusals = [];
const browser = await chromium.launch();
try {
  for (const [field, replacement] of [[null], ...changes]) {
    const page = await browser.newPage({
      userAgent: "franken_engine-agent (+https://github.com/Dicklesworthstone/franken_engine)",
    });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.addInitScript({ content: distributions });
    let html = published;
    if (field === "invalid_hash_pair") {
      html = published.replaceAll(original.hydration_hash, replacement);
      assert.equal(html.split(replacement).length, 3);
    } else if (field) {
      assert.notEqual(original[field], replacement, field);
      html = published.slice(0, start) +
        JSON.stringify({ ...original, [field]: replacement }) + published.slice(end);
    }
    await page.route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort();
      if (url.pathname === "/") return route.fulfill({ contentType: "text/html", body: html });
      if (!assets.has(url.pathname)) return route.abort();
      return route.fulfill({ contentType: "text/javascript", body: assets.get(url.pathname) });
    });
    await page.goto(origin);
    // The production UMD file shipped in react-dom@18.3.1 embeds its build revision.
    assert.deepEqual(await page.evaluate(() => [React.version, ReactDOM.version]),
      ["18.3.1", "18.3.1-next-f1338f8080-20240426"]);
    const button = page.locator("button");
    await button.click();
    if (field) {
      // An exception after hydration is too late. Rejected pages keep
      // the original server DOM with no live click handler.
      refusals.push([field, errors.slice(), await button.textContent(),
        await page.evaluate(() => window.original === document.querySelector("input"))]);
    } else {
      // The click reveals the client hook result. DOM attributes alone can
      // still contain the original server ID after a hydration mismatch.
      await page.waitForFunction(() => document.querySelector("button").textContent === window.original.id);
      assert.ok(await page.evaluate(() =>
        window.original === document.querySelector("input") &&
        document.querySelector("label").control === window.original));
      assert.deepEqual(errors, []);
    }
    await page.close();
  }
  assert.deepEqual(refusals, changes.map(([field, , error]) => [field, [error], "Show ID", true]));
  console.log("PASS", React.version, browser.version(), expected, "rejected", refusals.length);
} finally {
  await browser.close();
}
