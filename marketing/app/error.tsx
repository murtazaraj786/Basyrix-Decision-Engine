"use client";

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <main className="status-page">
      <p className="status-code">Error</p>
      <h1>This page failed to load.</h1>
      <p>
        Something went wrong on our side while rendering basyrix.com. Try again,
        and if it keeps happening, let us know
        {error.digest ? <> and quote reference <code>{error.digest}</code></> : null}.
      </p>
      <div className="status-actions">
        <button className="button button-primary" type="button" onClick={reset}>Try again <span>↻</span></button>
        <a className="button button-secondary" href="mailto:hello@basyrix.com?subject=basyrix.com%20error">Contact us</a>
      </div>
    </main>
  );
}
