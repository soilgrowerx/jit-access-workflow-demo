import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const engineDir = resolve('docs/engine');
const files = ['schema.js', 'policy.js', 'jit_executor.js'];

const body = files
  .map((file) => {
    const raw = readFileSync(resolve(engineDir, file), 'utf8');
    return raw
      .split('\n')
      .filter((line) => !line.startsWith('import '))
      .map((line) => line.replace(/^export\s+/, ''))
      .join('\n');
  })
  .join('\n\n');

const wrapped = `// Generated from src/*.ts via npm run build:pages. Do not edit manually.
(function (global) {
  'use strict';
${body}
  global.JitEngine = {
    BREAK_GLASS_TARGETS,
    validateAccessRequest,
    evaluateAccessPolicy,
    JitWorkflowExecutor,
  };
})(typeof window !== 'undefined' ? window : globalThis);
`;

writeFileSync(resolve(engineDir, 'bundle.js'), wrapped, 'utf8');
console.log('Wrote docs/engine/bundle.js');
