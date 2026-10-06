"use client";

import { useEffect } from "react";

// Shared by the Basyrix Shield home page and the enterprise page.
export function MotionController() {
  useEffect(() => {
    // No scroll fade-ins and no cursor-following tilt/glow (CLAUDE.md design
    // rules 12 and 13); only the scroll-progress bar and the cinematic scene
    // index are driven from here.
    document.documentElement.classList.add("motion-ready");

    const cinematic = document.querySelector<HTMLElement>(".cinematic-sequence");
    let scrollFrame = 0;
    const updateScroll = () => {
      cancelAnimationFrame(scrollFrame);
      scrollFrame = requestAnimationFrame(() => {
        const available = document.documentElement.scrollHeight - window.innerHeight;
        const progress = available > 0 ? window.scrollY / available : 0;
        document.documentElement.style.setProperty(
          "--page-progress",
          progress.toFixed(4),
        );

        if (cinematic) {
          const bounds = cinematic.getBoundingClientRect();
          const travel = Math.max(cinematic.offsetHeight - window.innerHeight, 1);
          const cinematicProgress = Math.min(
            1,
            Math.max(0, -bounds.top / travel),
          );
          const scene = Math.min(3, Math.floor(cinematicProgress * 4));
          cinematic.style.setProperty(
            "--cinematic-progress",
            cinematicProgress.toFixed(4),
          );
          cinematic.dataset.scene = String(scene);
        }
      });
    };

    window.addEventListener("scroll", updateScroll, { passive: true });
    updateScroll();

    return () => {
      window.removeEventListener("scroll", updateScroll);
      cancelAnimationFrame(scrollFrame);
      document.documentElement.classList.remove("motion-ready");
    };
  }, []);

  return <div className="scroll-progress" aria-hidden="true" />;
}

export function Logo({ href = "#top" }: { href?: string }) {
  return (
    <a className="brand" href={href} aria-label="Basyrix home">
      {/* The canonical mark is intentionally served as a direct static asset. */}
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img
        className="brand-logo"
        src="/basyrix-logo.png"
        alt=""
        width="56"
        height="64"
      />
      <span>Basyrix</span>
    </a>
  );
}
