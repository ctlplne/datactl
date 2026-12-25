import js from "@eslint/js";
import jsxA11y from "eslint-plugin-jsx-a11y";
import react from "eslint-plugin-react";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

const onlySrc = (configs) => configs.map((c) => ({ ...c, files: ["src/**/*.{ts,tsx}"] }));

export default tseslint.config(
  { ignores: ["node_modules/**", "dist/**", ".artifacts/**", "test-results/**", "playwright-report/**", "src/lib/api.gen.ts"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  // The React and accessibility rules apply to the console itself; the browser tests are plain scripts.
  ...onlySrc([react.configs.flat.recommended, react.configs.flat["jsx-runtime"], reactHooks.configs.flat.recommended, jsxA11y.flatConfigs.recommended]),
  {
    settings: { react: { version: "detect" } },
    languageOptions: { ecmaVersion: "latest", sourceType: "module", globals: { ...globals.browser, ...globals.node } },
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "no-restricted-syntax": ["error", { selector: "CallExpression[callee.name='eval']", message: "eval is blocked by the content security policy." }],
    },
  },
  {
    files: ["src/**/*.{ts,tsx}"],
    rules: {
      "react/prop-types": "off",
      "react-hooks/set-state-in-effect": "off",
      // Every user-facing string comes from the message catalogue.
      "react/jsx-no-literals": ["error", { noStrings: false, allowedStrings: ["·", "/", "(", ")", ":", "-", "–", "—", "%", "+", ",", ".", "×", "…", "|", "•", "→", "#"], ignoreProps: true }],
    },
  },
  { files: ["**/*.test.{ts,tsx}", "src/test/**"], rules: { "react/jsx-no-literals": "off" } },
);
