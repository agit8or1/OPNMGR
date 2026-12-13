// ESLint (3.94.0): the recommended rule set on first-party JavaScript. Browser scripts are classic scripts sharing
// the page's globals; the tools in scripts/ run on Node. The tree is clean, so CI fails on any finding. JavaScript
// inside PHP pages is not linted (see docs/CODE_ASSURANCE.md, remaining exceptions).
import js from '@eslint/js';
import globals from 'globals';

export default [
  {
    ignores: ['vendor/**', 'node_modules/**', 'backups/**', '.archive/**', 'assets/vendor/**', 'downloads/**',
              'lib/**', 'plugin/**', '**/*.min.js', '.phpstan-cache/**'],
  },
  js.configs.recommended,
  {
    files: ['assets/js/**/*.js', 'js/**/*.js'],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: 'script',
      globals: { ...globals.browser, bootstrap: 'readonly', Chart: 'readonly', L: 'readonly', GridStack: 'readonly', opnmgrConfirm: 'readonly', opnmgrEvery: 'readonly' },
    },
  },
  {
    // Puppeteer tools: Node, plus browser globals for the callbacks they run inside the page (page.evaluate).
    files: ['scripts/**/*.js', 'tools/**/*.js'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'commonjs', globals: { ...globals.node, ...globals.browser } },
  },
  {
    // Storage access is wrapped in try/catch with an intentionally empty catch (private windows, blocked storage).
    // Unused `catch (e)` bindings are kept for older-browser compatibility in the classic scripts.
    rules: { 'no-empty': ['error', { allowEmptyCatch: true }], 'no-unused-vars': ['error', { caughtErrors: 'none' }] },
  },
  {
    files: ['eslint.config.mjs', 'scripts/**/*.mjs'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { ...globals.node } },
  },
];
