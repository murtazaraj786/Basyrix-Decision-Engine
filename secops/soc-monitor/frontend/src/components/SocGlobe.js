import { jsx as _jsx } from "react/jsx-runtime";
import { useEffect, useMemo, useRef } from "react";
function colorForSeverity(severity) {
    if (severity === "critical")
        return "#ff5f68";
    if (severity === "high")
        return "#ff9a4f";
    if (severity === "medium")
        return "#f2d675";
    return "#57cc99";
}
export function SocGlobe({ points }) {
    const containerRef = useRef(null);
    const globeRef = useRef(null);
    const globePoints = useMemo(() => points.map((p) => ({
        ...p,
        size: p.severity === "critical" ? 0.78 : p.severity === "high" ? 0.6 : p.severity === "medium" ? 0.48 : 0.4,
        color: colorForSeverity(p.severity)
    })), [points]);
    useEffect(() => {
        let mounted = true;
        async function init() {
            if (!containerRef.current || globeRef.current)
                return;
            const module = await import("globe.gl");
            const GlobeFactory = module.default;
            if (!mounted || !containerRef.current)
                return;
            const globe = GlobeFactory()(containerRef.current)
                .backgroundColor("rgba(0,0,0,0)")
                .globeImageUrl("https://unpkg.com/three-globe/example/img/earth-dark.jpg")
                .bumpImageUrl("https://unpkg.com/three-globe/example/img/earth-topology.png")
                .atmosphereColor("#5db9ff")
                .atmosphereAltitude(0.18)
                .pointAltitude("size")
                .pointColor("color")
                .pointRadius(0.2)
                .pointResolution(10)
                .pointsData(globePoints)
                .pointLabel((d) => `<strong>${d.severity.toUpperCase()}</strong><br/>${d.title}<br/><small>${d.source}</small>`);
            const width = containerRef.current.clientWidth;
            const height = containerRef.current.clientHeight;
            globe.width(width).height(height);
            globe.controls().autoRotate = true;
            globe.controls().autoRotateSpeed = 0.45;
            globeRef.current = globe;
        }
        void init();
        return () => {
            mounted = false;
            if (globeRef.current) {
                globeRef.current.pauseAnimation?.();
                globeRef.current = null;
            }
            if (containerRef.current) {
                containerRef.current.innerHTML = "";
            }
        };
    }, [globePoints]);
    useEffect(() => {
        const globe = globeRef.current;
        if (!globe)
            return;
        globe.pointsData(globePoints);
    }, [globePoints]);
    useEffect(() => {
        const el = containerRef.current;
        const globe = globeRef.current;
        if (!el || !globe)
            return;
        const onResize = () => {
            globe.width(el.clientWidth).height(el.clientHeight);
        };
        window.addEventListener("resize", onResize);
        return () => window.removeEventListener("resize", onResize);
    }, []);
    return _jsx("div", { ref: containerRef, className: "soc-globe", "aria-label": "SOC 3D globe" });
}
