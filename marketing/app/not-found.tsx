import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Page not found — Basyrix",
  robots: { index: false, follow: true },
};

export default function NotFound() {
  return (
    <main className="status-page">
      <p className="status-code">404</p>
      <h1>This decision path doesn&apos;t exist.</h1>
      <p>
        The page you asked for has moved or was never here. Everything Basyrix
        does is reachable from the homepage.
      </p>
      <div className="status-actions">
        <Link className="button button-primary" href="/">Back to Basyrix <span>→</span></Link>
        <a className="button button-secondary" href="mailto:hello@basyrix.com?subject=Broken%20link%20on%20basyrix.com">Report a broken link</a>
      </div>
    </main>
  );
}
