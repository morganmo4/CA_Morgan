import js from "@eslint/js";
import globals from "globals";
import pluginSecurity from "eslint-plugin-security";
import { defineConfig } from "eslint/config";

export default defineConfig([
  {
    files: ["**/*.{js,mjs,cjs}"],
    plugins: { js, security: pluginSecurity },
    extends: ["js/recommended", pluginSecurity.configs.recommended],
    languageOptions: {
      globals: {
        ...globals.browser,
        ...globals.node,
      },
    },
    rules: {
      // Fail the build on critical security patterns:
      "security/detect-eval-with-expression": "error",
      "security/detect-child-process": "error",
      //"security/detect-non-literal-fs-filename": "warn",
      "security/detect-object-injection": "warn",
    },
  },
]);

