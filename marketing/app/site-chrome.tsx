"use client";

import { useEffect } from "react";

// Shared by the Basyrix Shield home page and the enterprise page.
export function MotionController() {
  useEffect(() => {
    const revealItems = Array.from(
      document.querySelectorAll<HTMLElement>("[data-reveal]"),
    );
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    document.documentElement.classList.add("motion-ready");

    if (reducedMotion.matches) {
      revealItems.forEach((item) => item.classList.add("is-visible"));
      return () => document.documentElement.classList.remove("motion-ready");
    }

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -8% 0px" },
    );
    revealItems.forEach((item) => observer.observe(item));

    const product = document.querySelector<HTMLElement>(".hero-product");
    const onPointerMove = (event: PointerEvent) => {
      if (!product) return;
      const bounds = product.getBoundingClientRect();
      const x = (event.clientX - bounds.left) / bounds.width - 0.5;
      const y = (event.clientY - bounds.top) / bounds.height - 0.5;
      product.style.setProperty("--panel-rotate-x", `${y * -3.5}deg`);
      product.style.setProperty("--panel-rotate-y", `${x * 4.5}deg`);
      product.style.setProperty("--glow-x", `${(x + 0.5) * 100}%`);
      product.style.setProperty("--glow-y", `${(y + 0.5) * 100}%`);
    };
    const onPointerLeave = () => {
      product?.style.setProperty("--panel-rotate-x", "0deg");
      product?.style.setProperty("--panel-rotate-y", "0deg");
      product?.style.setProperty("--glow-x", "78%");
      product?.style.setProperty("--glow-y", "28%");
    };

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

    product?.addEventListener("pointermove", onPointerMove);
    product?.addEventListener("pointerleave", onPointerLeave);
    window.addEventListener("scroll", updateScroll, { passive: true });
    updateScroll();

    return () => {
      observer.disconnect();
      product?.removeEventListener("pointermove", onPointerMove);
      product?.removeEventListener("pointerleave", onPointerLeave);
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
