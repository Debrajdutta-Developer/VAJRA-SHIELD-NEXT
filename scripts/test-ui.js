#!/usr/bin/env node
/**
 * VAJRA-SHIELD-NEXT — Frontend Accessibility & Component Contract Tests
 */

const fs = require('fs');
const path = require('path');
const assert = require('assert');

const rootDir = path.resolve(__dirname, '..');
const indexHtmlPath = path.join(rootDir, 'vajra_shield', 'web', 'index.html');
const cssPath = path.join(rootDir, 'vajra_shield', 'web', 'static', 'css', 'dashboard.css');
const jsPath = path.join(rootDir, 'vajra_shield', 'web', 'static', 'js', 'app.js');

console.log('[VAJRA UI TEST] Running UI component, structure, and accessibility checks...');

let passed = 0;
let total = 0;

function runTest(name, fn) {
  total++;
  try {
    fn();
    console.log(`  ✓ PASS: ${name}`);
    passed++;
  } catch (err) {
    console.error(`  ✗ FAIL: ${name} -> ${err.message}`);
  }
}

const html = fs.readFileSync(indexHtmlPath, 'utf8');
const css = fs.readFileSync(cssPath, 'utf8');
const js = fs.readFileSync(jsPath, 'utf8');

// 1. Accessibility tests
runTest('WCAG 2.1 AA: Page has lang="en" attribute on root html', () => {
  assert.match(html, /<html\s+lang=["']en["']/i);
});

runTest('WCAG 2.1 AA: Responsive viewport meta tag configured', () => {
  assert.match(html, /<meta\s+name=["']viewport["']\s+content=["'][^"']*width=device-width[^"']*["']/i);
});

runTest('WCAG 2.1 AA: Skip-to-content navigation link present', () => {
  assert.match(html, /class=["'][^"']*skip-link[^"']*["']/i);
});

runTest('Accessibility: Interactive forms have associated labels or aria-label attributes', () => {
  assert.match(html, /<label\s+for=/i);
  assert.match(html, /aria-label=/i);
});

runTest('Accessibility: Dynamic alert feeds have aria-live regions', () => {
  assert.match(html, /aria-live=["']polite["']|aria-live=["']assertive["']/i);
});

// 2. CSS & Responsive Design
runTest('CSS: Theme variables define high contrast dark/light palette', () => {
  assert.ok(css.includes('--bg-primary'), 'missing --bg-primary');
  assert.ok(css.includes('--text-primary'), 'missing --text-primary');
  assert.ok(css.includes('--status-critical'), 'missing --status-critical');
});

runTest('CSS: Mobile media query breakpoints present', () => {
  assert.match(css, /@media\s*\(\s*max-width:\s*\d+px\s*\)/i);
});

// 3. JavaScript Client Contracts
runTest('JS: Client script includes CSRF protection header handler', () => {
  assert.ok(js.includes('X-CSRF-Token') || js.includes('csrf') || js.includes('Authorization'), 'missing auth/csrf headers');
});

runTest('JS: Client script handles API error responses safely', () => {
  assert.ok(js.includes('catch(') || js.includes('.catch('), 'missing error handling');
});

console.log(`\n[VAJRA UI TEST RESULTS] Passed: ${passed}/${total}`);
if (passed !== total) {
  process.exit(1);
}
console.log('[VAJRA UI TEST] All UI tests completed successfully.');
process.exit(0);
