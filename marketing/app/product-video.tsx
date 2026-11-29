"use client";

import { useEffect, useRef, type VideoHTMLAttributes } from "react";

// Looping product clips recorded from the real apps by scripts/capture-product-media.mjs.
// They play only while on screen, and never for people who asked for reduced motion:
// those viewers get the poster frame, which is a still of the same moment.
export type ProductClip = "decision-fabric" | "hyper-automation" | "secops-monitor" | "policy-council" | "godseye";

type Props = {
  name: ProductClip;
  alt: string;
  eager?: boolean;
  /** Set false when a parent cycles clips on `onEnded`. */
  loop?: boolean;
} & Omit<VideoHTMLAttributes<HTMLVideoElement>, "children">;

export function ProductVideo({ name, alt, eager = false, loop = true, ...rest }: Props) {
  const ref = useRef<HTMLVideoElement>(null);
  const first = useRef(true);

  // Switching clips swaps the <source> children, which the browser ignores until load().
  useEffect(() => {
    const video = ref.current;
    if (!video) return;
    if (first.current) { first.current = false; return; }
    video.load();
    if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) video.play().catch(() => {});
  }, [name]);

  useEffect(() => {
    const video = ref.current;
    if (!video) return;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
    let visible = false;
    const sync = () => {
      if (visible && !reduced.matches) video.play().catch(() => {});
      else video.pause();
    };
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    }, { threshold: 0.2 });
    observer.observe(video);
    reduced.addEventListener("change", sync);
    return () => {
      observer.disconnect();
      reduced.removeEventListener("change", sync);
    };
  }, []);

  return (
    <video
      ref={ref}
      muted
      loop={loop}
      playsInline
      preload={eager ? "auto" : "metadata"}
      poster={`/product/${name}.jpg`}
      width={1440}
      height={900}
      aria-label={alt}
      {...rest}
    >
      <source src={`/product/${name}.webm`} type="video/webm" />
      <source src={`/product/${name}.mp4`} type="video/mp4" />
    </video>
  );
}
