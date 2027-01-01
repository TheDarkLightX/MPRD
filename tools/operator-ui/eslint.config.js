import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'
import { defineConfig, globalIgnores } from 'eslint/config'

export default defineConfig([
  globalIgnores(['dist']),
  {
    files: ['**/*.{ts,tsx}'],
    extends: [
      js.configs.recommended,
      tseslint.configs.recommended,
      reactHooks.configs.flat.recommended,
      reactRefresh.configs.vite,
    ],
    languageOptions: {
      ecmaVersion: 2020,
      globals: globals.browser,
    },
  },
  // The kernel emitter writes unconditional guards and negated invariants
  // literally. Keep reporting these patterns without hand-editing generated IR.
  {
    files: ['src/generated/autopilotKernel.ts', 'src/generated/circuitBreakerKernel.ts', 'src/generated/ui_mode_adaptive_gates.ts'],
    rules: { 'no-constant-condition': 'warn' },
  },
  {
    files: ['src/generated/decision_token_anti_replay_race.ts', 'src/generated/ui_trust_anchor_fingerprints_only.ts'],
    rules: { 'no-extra-boolean-cast': 'warn' },
  },
])
