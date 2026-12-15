// Use an external install of react@18.3.1, react-dom@18.3.1 and Playwright
// with Chromium. No packages or browser assets are fetched by this test.
// NODE_ENV=production REACT_REFERENCE_ROOT=/path/to/node_modules \
//   node scripts/e2e/react_hydration.mjs /path/to/frankenctl
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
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
function build() {
  const result = spawnSync(resolve(process.argv[2]), [
    "react", "build", "--entry", entry, "--target", "hydration",
    "--external", "react=" + origin + "/react.mjs",
    "--external", "react-dom/client=" + origin + "/client.mjs",
    "--out-dir", join(work, "dist"),
    "--trace-id", "hydration", "--decision-id", "form", "--policy-id", "test",
  ], { encoding: "utf8", timeout: 60_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.blocked, false);
  return report;
}

const { default: Form } = await import(pathToFileURL(entry));
const expected = server.renderToString(React.createElement(Form));
const report = build();
assert.deepEqual(build(), report);
const output = name => readFileSync(join(report.build_directory, name), "utf8");
assert.equal(output("ssr-output.html"), expected);
assert.equal(report.hydration_build.ssr.rendered_html, expected);

// Serve the published files verbatim. The two import-map targets expose
// the pinned browser distributions through the exports the app imports.
const assets = new Map([
  ["/react.mjs", "export default window.React; export const useId = window.React.useId;"],
  ["/client.mjs", "window.original = document.querySelector('input'); export const hydrateRoot = window.ReactDOM.hydrateRoot;"],
  ["/hydration-bootstrap.mjs", output("hydration-bootstrap.mjs")],
]);
for (const { asset_path } of report.hydration_build.client.modules) {
  assets.set("/" + asset_path, output(asset_path));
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
    await page.goto(origin);
    assert.deepEqual(await page.evaluate(() => [React.version, ReactDOM.version]), ["18.3.1", "18.3.1"]);
    if (mismatch) {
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
