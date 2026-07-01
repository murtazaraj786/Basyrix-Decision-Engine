import { jsx as _jsx } from "react/jsx-runtime";
import { useEffect, useMemo, useRef } from "react";
import maplibregl from "maplibre-gl";
import "maplibre-gl/dist/maplibre-gl.css";
const mapStyle = {
    version: 8,
    sources: {
        osm: {
            type: "raster",
            tiles: ["https://tile.openstreetmap.org/{z}/{x}/{y}.png"],
            tileSize: 256,
            attribution: "© OpenStreetMap contributors"
        }
    },
    layers: [
        {
            id: "osm",
            type: "raster",
            source: "osm"
        }
    ]
};
export function SocMap({ points }) {
    const mapContainerRef = useRef(null);
    const mapRef = useRef(null);
    const featureCollection = useMemo(() => ({
        type: "FeatureCollection",
        features: points.map((point) => ({
            type: "Feature",
            properties: {
                id: point.id,
                title: point.title,
                source: point.source,
                severity: point.severity
            },
            geometry: {
                type: "Point",
                coordinates: [point.lng, point.lat]
            }
        }))
    }), [points]);
    useEffect(() => {
        if (!mapContainerRef.current || mapRef.current)
            return;
        const map = new maplibregl.Map({
            container: mapContainerRef.current,
            style: mapStyle,
            center: [20, 20],
            zoom: 1.35,
            maxZoom: 7
        });
        map.addControl(new maplibregl.NavigationControl({ visualizePitch: true }), "top-right");
        map.on("load", () => {
            map.addSource("soc-events", {
                type: "geojson",
                data: featureCollection
            });
            map.addLayer({
                id: "soc-events-circles",
                type: "circle",
                source: "soc-events",
                paint: {
                    "circle-radius": ["match", ["get", "severity"], "critical", 10, "high", 8, "medium", 7, 6],
                    "circle-color": ["match", ["get", "severity"], "critical", "#ff5f68", "high", "#ff9a4f", "medium", "#f2d675", "#57cc99"],
                    "circle-opacity": 0.92,
                    "circle-stroke-color": "#0b1d27",
                    "circle-stroke-width": 2
                }
            });
            map.addLayer({
                id: "soc-events-glow",
                type: "circle",
                source: "soc-events",
                paint: {
                    "circle-radius": ["match", ["get", "severity"], "critical", 18, "high", 15, "medium", 13, 11],
                    "circle-color": ["match", ["get", "severity"], "critical", "#ff5f68", "high", "#ff9a4f", "medium", "#f2d675", "#57cc99"],
                    "circle-opacity": 0.22
                }
            }, "soc-events-circles");
            map.on("click", "soc-events-circles", (event) => {
                const feature = event.features?.[0];
                if (!feature)
                    return;
                const coordinates = feature.geometry.coordinates.slice();
                const severity = String(feature.properties?.severity ?? "unknown");
                const source = String(feature.properties?.source ?? "unknown");
                const title = String(feature.properties?.title ?? "SOC event");
                new maplibregl.Popup({ closeButton: false, offset: 14 })
                    .setLngLat(coordinates)
                    .setHTML(`<strong>${severity.toUpperCase()}</strong><br/>${title}<br/><small>${source}</small>`)
                    .addTo(map);
            });
            map.on("mouseenter", "soc-events-circles", () => {
                map.getCanvas().style.cursor = "pointer";
            });
            map.on("mouseleave", "soc-events-circles", () => {
                map.getCanvas().style.cursor = "";
            });
        });
        mapRef.current = map;
        return () => {
            map.remove();
            mapRef.current = null;
        };
    }, [featureCollection]);
    useEffect(() => {
        const map = mapRef.current;
        if (!map)
            return;
        const source = map.getSource("soc-events");
        if (source) {
            source.setData(featureCollection);
        }
        if (points.length === 0)
            return;
        const bounds = new maplibregl.LngLatBounds();
        points.forEach((point) => bounds.extend([point.lng, point.lat]));
        map.fitBounds(bounds, {
            padding: 50,
            maxZoom: 4,
            duration: 900
        });
    }, [featureCollection, points]);
    return _jsx("div", { ref: mapContainerRef, className: "soc-map", "aria-label": "SOC world map" });
}
