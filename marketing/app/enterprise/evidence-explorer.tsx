"use client";

import { useRef, useState, type KeyboardEvent } from "react";

export type EvidenceView = {
  label: string;
  heading: string;
  copy: string;
  src: string;
  alt: string;
  caption: string;
  clip?: "hyper-automation" | "policy-council" | "decision-fabric";
};

export function EvidenceExplorer({ name, label, views }: { name: string; label: string; views: readonly EvidenceView[] }) {
  const [active, setActive] = useState(0);
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);

  function handleKeys(event: KeyboardEvent<HTMLButtonElement>, current: number) {
    let next: number;
    if (event.key === "ArrowRight") next = (current + 1) % views.length;
    else if (event.key === "ArrowLeft") next = (current - 1 + views.length) % views.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = views.length - 1;
    else return;
    event.preventDefault();
    setActive(next);
    buttons.current[next]?.focus();
  }

  return (
    <div className="evidence-explorer">
      <div className="evidence-tabs" role="tablist" aria-label={label}>
        {views.map((view, index) => <button
          key={view.label}
          id={`${name}-tab-${index}`}
          type="button"
          role="tab"
          aria-selected={active === index}
          aria-controls={`${name}-view-${index}`}
          tabIndex={active === index ? 0 : -1}
          ref={(button) => { buttons.current[index] = button; }}
          onClick={() => setActive(index)}
          onKeyDown={(event) => handleKeys(event, index)}
        >{view.label}</button>)}
      </div>
      {views.map((view, index) => (
        <div key={view.label} id={`${name}-view-${index}`} role="tabpanel" aria-labelledby={`${name}-tab-${index}`} tabIndex={0} hidden={index !== active}>
          {index === active && <div className="evidence-grid">
            <div className="evidence-copy">
              <h3>{view.heading}</h3>
              <p>{view.copy}</p>
              {view.clip && <details className="showcase-recording"><summary>Watch the recording</summary>
                <video controls playsInline muted preload="none" poster={view.src} aria-label={`Silent recording: ${view.alt}`}>
                  <source src={`/product/${view.clip}.webm`} type="video/webm" /><source src={`/product/${view.clip}.mp4`} type="video/mp4" />
                </video>
              </details>}
            </div>
            <figure className="showcase-frame">
              <div className="showcase-frame-top"><span aria-hidden="true" /><span>Product screen</span></div>
              <a className="showcase-image-link" href={view.src} target="_blank" rel="noopener noreferrer" aria-label={`View full-size screenshot (opens in a new tab): ${view.alt}`}>
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src={view.src} alt={view.alt} loading="lazy" decoding="async" />
              </a>
              <figcaption><span>{view.caption}</span><a href={view.src} target="_blank" rel="noopener noreferrer" aria-label={`Open full-size screenshot (new tab): ${view.alt}`}>Full size</a></figcaption>
            </figure>
          </div>}
        </div>
      ))}
    </div>
  );
}
