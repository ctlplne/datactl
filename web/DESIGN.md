# datactl console design rules

The console belongs to the studio family: warm paper, warm white surfaces, one forest green for action, mint for focus, gold only for caution. Light is the default; dark is complete. It is written for someone who has never seen the product and runs the infrastructure for a living.

## Where things live

| What | Where |
|---|---|
| Tokens (colour, type, radius, motion) and the form control and table styles | `src/index.css` (`:root`, `.dark`, `@theme`) |
| Primitives: Button, Field, Input, Select, Card, Badge, Skeleton, RadioOption, ScrollRegion | `src/components/ui.tsx` |
| Dialogs on the native `<dialog>` element | `src/components/Dialog.tsx` |
| States: Banner, EmptyState, ErrorState, InlineError, Denied, NeedsRole, skeletons | `src/components/feedback.tsx` |
| Tables, times, status badges, one time secrets | `src/components/data.tsx`, `OneTimeSecret.tsx` |
| The one API client, step up and re-sign-in recovery | `src/lib/api.ts`, `src/auth/prompts.tsx` |
| Generated API types (never edited) | `src/lib/api.gen.ts`, `arrays.gen.ts` from `api/openapi.json` |
| Every user-facing string | `src/i18n/en/*.ts`, read with `t()` and `tn()` |
| Policy document model used by the rule builder | `src/lib/policyDoc.ts` |

## Rules

1. **Colour is a token.** Use `bg-primary`, `text-muted-foreground`, `border-border` and friends. Forest means "act and identify". Mint is focus and nothing else. Gold (`caution`) marks something that needs care, never decoration. A second call to action colour does not exist.
2. **Type.** Sora for the interface. DM Mono only for machine data: identifiers, addresses, fingerprints, SQL, policy text. Syne only for the wordmark. Sentence case everywhere. No exclamation marks, no marketing words.
3. **Say what happens before it happens.** Before a change: the consequence in plain language, how many things it touches, and how to undo it. Destructive actions confirm, in a dialog that names the thing. Secrets are shown once, in a dialog that cannot be closed until the person says they copied it.
4. **Unknown is never clean.** Coverage states (inspected, sampled, unreadable, encrypted, unsupported, out of date, missing) are separate words and separate colours, never one number. Where a value would be expected, the console says it never holds values.
5. **Every state is designed.** Loading keeps the shape of the page (skeletons, no spinner lines). Empty states say what the thing is and the first step. Errors say what failed, who can fix it and carry the request ID. Denied states name the permission and the roles that carry it (`Denied`, `NeedsRole`); navigation shows closed areas with a lock instead of hiding them. Offline, conflict (409 keeps the form) and a session that ended in the middle of a form are handled by the client, not by each screen.
6. **Forms survive failure.** A failed request never clears what was typed. Validation runs before the request for things the console can know (zod for first run, invitation and password forms); the server's field messages are shown for the rest.
7. **Lists are cursor pages.** Filters live in the address. "Show more" appends a page; the footer says how many are loaded. Tables scroll inside a focusable region and keep their first column in view; columns drop out below `sm`, `md` and `lg`, never the first one.
8. **Time.** Shown in the viewer's zone, with the UTC time in the tooltip (`<Time>`), and relative where freshness matters.
9. **Accessibility is the baseline (WCAG 2.2 AA).** One `h1` per page that takes focus when the route changes; landmarks; labels from `Field`; focus ring from the global `:focus-visible` rule; live regions for progress and toasts; reduced motion honoured globally; contrast checked in both themes by axe in the browser tests on every screen. Charts have the equivalent list next to them.
10. **No remote anything.** The content security policy allows only this origin: no inline script or style attribute in HTML, no eval, fonts and icons are files in the bundle. Inline `style` is set through the DOM only for computed widths of bars.
11. **Strings are catalogue keys.** `react/jsx-no-literals` fails the lint on text in JSX. Plural pairs end `_one` and `_other`. A test fails on a key defined twice.

## Checks

`npm run check` checks generated types and runs strict TypeScript, ESLint (including jsx-a11y) and the unit tests. `npm run e2e` builds the binaries, starts a real server and the lab estate, and drives Chromium through the flows, including axe checks in both themes. The cross-browser spec also runs Firefox and WebKit.

Set `E2E_SCREENSHOTS=1` to capture screens at 375, 390, 768 and 1440 pixels in both themes. The sign-in spec also captures its own screenshots on normal runs. Set `E2E_SCREENSHOT_DIR` to a separate directory for each candidate to keep prior evidence. Both suites default to `web/.artifacts/`. Capture only reviewed screen states with invented data. Browser traces and automatic failure captures can include live test sessions or one-time tokens and stay disabled. The CI console job retains only the selected sign-in images on failure.
