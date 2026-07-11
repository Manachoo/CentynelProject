/**
 * Empty state for the audit history — shown on `/scans` when the user has no
 * scans yet. Renders a friendly mini-onboarding with a CTA linking back to
 * the scan form (`/`) so new users are guided to their first audit.
 */

import Link from "next/link";

export function EmptyHistory() {
  return (
    <div className="text-center py-16 px-6 max-w-md mx-auto">
      <div
        className="text-6xl mb-6 select-none"
        aria-hidden="true"
      >
        🔍
      </div>
      <h2 className="text-2xl font-bold mb-3">No audit history yet</h2>
      <p className="text-gray-400 mb-8">
        Run your first security audit to see repository findings, severity
        breakdowns, and downloadable reports here.
      </p>
      <Link
        href="/"
        className="inline-block bg-primary text-primary-foreground px-6 py-3 rounded font-medium hover:bg-primary/90 transition-colors"
      >
        Start your first audit
      </Link>
    </div>
  );
}