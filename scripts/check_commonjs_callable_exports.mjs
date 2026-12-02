#!/usr/bin/env node
// Run the same CommonJS/ESM source trees used by the canonical native tests.
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';

const fixtures = JSON.parse(readFileSync(
    new URL('../crates/franken-engine/tests/fixtures/commonjs_callable_exports.json', import.meta.url),
    'utf8',
));
let passed = 0;
for (const fixture of fixtures) {
    const root = mkdtempSync(join(tmpdir(), 'franken-cjs-callable-'));
    try {
        for (const [name, source] of Object.entries(fixture.files)) {
            const path = join(root, name);
            mkdirSync(dirname(path), { recursive: true });
            writeFileSync(path, source);
        }
        const result = spawnSync(process.execPath, [join(root, 'entry.mjs')], {
            encoding: 'utf8',
            timeout: 15000,
        });
        assert.equal(result.error, undefined, fixture.name);
        assert.equal(result.status, 0, fixture.name + ': ' + result.stderr);
        assert.deepEqual(
            result.stdout.trimEnd().split(/\r?\n/),
            fixture.expected,
            fixture.name,
        );
        passed++;
        console.log('PASS ' + fixture.name);
    } finally {
        if (process.env.FRANKEN_KEEP_FIXTURES === '1') {
            console.log('KEPT ' + root);
        } else {
            rmSync(root, { recursive: true, force: true });
        }
    }
}
console.log(passed + '/' + fixtures.length + ' CommonJS callable export fixtures passed on ' + process.version);
