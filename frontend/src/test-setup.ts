import "@testing-library/jest-dom/vitest";
import { vi } from "vitest";

// next-intl is mocked globally so component tests can render without a
// provider and assert on stable, copy-independent translation keys.
//
// `useTranslations("Namespace")` returns a `t` whose result is the
// fully-qualified key ("Namespace.key"), so tests survive future
// re-translations. Variable interpolation (ICU plurals, {name}, {count}) is
// intentionally dropped — the catalog test (es.test.ts) covers message
// shape, while component tests verify the right key is wired up.
vi.mock("next-intl", () => ({
  useTranslations: (namespace?: string) =>
    (key: string) => (namespace ? `${namespace}.${key}` : key),
  NextIntlClientProvider: ({ children }: { children: React.ReactNode }) =>
    children,
}));