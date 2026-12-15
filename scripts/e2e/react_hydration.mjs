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
function invoke(target, source, outDir) {
  const result = spawnSync(resolve(process.argv[2]), [
    "react", "build", "--entry", source, "--target", target,
    "--external", "react=" + origin + "/react.mjs",
    "--external", "react-dom/client=" + origin + "/client.mjs",
    "--out-dir", outDir,
    "--trace-id", "hydration", "--decision-id", "form", "--policy-id", "test",
  ], { encoding: "utf8", timeout: 60_000 });
  assert.ifError(result.error);
  return result;
}

function build(target) {
  const result = invoke(target, entry, join(work, target));
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.blocked, false);
  assert.equal(report.diagnostic.error_code, "OK");
  return report;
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
const browser = await chromium.launch();
try {
  for (const mismatch of [false, true]) {
    const page = await browser.newPage({
      userAgent: "franken_engine-agent (+https://github.com/Dicklesworthstone/franken_engine)",
    });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.addInitScript({ content: distributions });
    let html = output("index.html");
    if (mismatch) {
      html = html.replace('"client_graph_hash":"', '"client_graph_hash":"wrong-');
      assert.notEqual(html, output("index.html"));
    }
    await page.route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) return route.abort();
      if (url.pathname === "/") return route.fulfill({ contentType: "text/html", body: html });
      if (!assets.has(url.pathname)) return route.abort();
      return route.fulfill({ contentType: "text/javascript", body: assets.get(url.pathname) });
    });
    const rejection = mismatch && page.waitForEvent("pageerror");
    await page.goto(origin);
    // The production UMD file shipped in react-dom@18.3.1 embeds its build revision.
    assert.deepEqual(await page.evaluate(() => [React.version, ReactDOM.version]),
      ["18.3.1", "18.3.1-next-f1338f8080-20240426"]);
    if (mismatch) {
      await rejection;
      assert.deepEqual(errors, ["Hydration payload graph hashes do not match client bootstrap"]);
    } else {
      await page.locator("button").click();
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
  console.log("PASS", React.version, browser.version(), expected);
} finally {
  await browser.close();
}
