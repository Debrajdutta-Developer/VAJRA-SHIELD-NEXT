#!/usr/bin/env node
/**
 * VAJRA-SHIELD-NEXT — Linter for JS, HTML, and JSON rules
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const rootDir = path.resolve(__dirname, '..');
console.log('[VAJRA LINT] Checking JavaScript scripts and JSON detection rules...');

let errors = 0;

// Lint JS files with vm.Script syntax check
const jsFiles = [
  path.join(rootDir, 'scripts', 'build.js'),
  path.join(rootDir, 'scripts', 'test-ui.js'),
  path.join(rootDir, 'scripts', 'lint.js'),
  path.join(rootDir, 'scripts', 'test-db.js'),
  path.join(rootDir, 'scripts', 'test-storage.js'),
  path.join(rootDir, 'vajra_shield', 'web', 'static', 'js', 'app.js')
];

for (const f of jsFiles) {
  if (fs.existsSync(f)) {
    try {
      const content = fs.readFileSync(f, 'utf8');
      new vm.Script(content, { filename: path.basename(f) });
      console.log(`  ✓ Syntax OK: ${path.relative(rootDir, f)}`);
    } catch (err) {
      console.error(`  ✗ Syntax Error in ${f}: ${err.message}`);
      errors++;
    }
  }
}

// Lint JSON rules
const rulesDir = path.join(rootDir, 'rules');
if (fs.existsSync(rulesDir)) {
  const ruleFiles = fs.readdirSync(rulesDir).filter(f => f.endsWith('.json'));
  for (const rf of ruleFiles) {
    const fullPath = path.join(rulesDir, rf);
    try {
      const data = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
      if (!data.id || !data.name || !data.severity) {
        console.error(`  ✗ Rule missing required keys (id, name, severity): ${rf}`);
        errors++;
      } else {
        console.log(`  ✓ Valid Rule JSON: ${rf}`);
      }
    } catch (err) {
      console.error(`  ✗ Invalid JSON in ${rf}: ${err.message}`);
      errors++;
    }
  }
}

if (errors > 0) {
  console.error(`[VAJRA LINT FAILED] Found ${errors} linting error(s).`);
  process.exit(1);
}

console.log('[VAJRA LINT SUCCESS] All files passed linting checks.');
process.exit(0);
