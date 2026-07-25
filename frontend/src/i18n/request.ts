/**
 * Per-request i18n configuration for next-intl.
 *
 * Single-locale (Spanish) non-routing setup: the locale is hard-coded to `es`
 * and the message catalog is the one bundled `messages/es.json`. There is no
 * URL prefix, no `[locale]` segment, and no middleware/proxy — every page
 * resolves strings through this catalog.
 *
 * `createNextIntlPlugin('./src/i18n/request.ts')` in `next.config.ts` invokes
 * this module at build time so the catalog is baked into server and client
 * bundles (no runtime fetch, no FOUC).
 */

import { getRequestConfig } from "next-intl/server";

export default getRequestConfig(async () => {
  const locale = "es";

  return {
    locale,
    // Dynamic import avoids JSON module typing issues and matches the
    // next-intl documented pattern for the non-routing setup.
    messages: (await import(`../../messages/${locale}.json`)).default,
  };
});