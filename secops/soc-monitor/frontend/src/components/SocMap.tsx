import { useEffect, useMemo, useRef } from "react";
import * as maplibregl from "maplibre-gl";
import type { GeoJSONSource } from "maplibre-gl";
import type * as GeoJSON from "geojson";
import "maplibre-gl/dist/maplibre-gl.css";

type MapPoint = {
  id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  lat: number;
  lng: number;
  source: string;
};

type SocMapProps = {
  points: MapPoint[];
};

const mapStyle: maplibregl.StyleSpecification = {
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

export function SocMap({ points }: SocMapProps) {
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);

  const featureCollection = useMemo(
    () => ({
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
    }),
    [points]
  );

  useEffect(() => {
    if (!mapContainerRef.current || mapRef.current) return;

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
        data: featureCollection as GeoJSON.FeatureCollection
      });

      map.addLayer({
        id: "soc-events-circles",
        type: "circle",
        source: "soc-events",
        paint: {
          "circle-radius": ["match", ["get", "severity"], "critical", 10, "high", 8, "medium", 7, 6],
          "circle-color": ["match", ["get", "severity"], "critical", "#EF4444", "high", "#F59E0B", "medium", "#f2d675", "#10B981"],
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
          "circle-color": ["match", ["get", "severity"], "critical", "#EF4444", "high", "#F59E0B", "medium", "#f2d675", "#10B981"],
          "circle-opacity": 0.22
        }
      },
      "soc-events-circles");

      map.on("click", "soc-events-circles", (event) => {
        const feature = event.features?.[0];
        if (!feature) return;

        const coordinates = (feature.geometry as GeoJSON.Point).coordinates.slice() as [number, number];
        const severity = String(feature.properties?.severity ?? "unknown");
        const source = String(feature.properties?.source ?? "unknown");
        const title = String(feature.properties?.title ?? "SOC event");

        const content = document.createElement("div");
        const heading = document.createElement("strong");
        heading.textContent = severity.toUpperCase();
        const detail = document.createElement("small");
        detail.textContent = source;
        content.append(heading, document.createElement("br"), document.createTextNode(title), document.createElement("br"), detail);

        new maplibregl.Popup({ closeButton: false, offset: 14 })
          .setLngLat(coordinates)
          .setDOMContent(content)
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
    if (!map) return;

    const source = map.getSource("soc-events") as GeoJSONSource | undefined;
    if (source) {
      source.setData(featureCollection as GeoJSON.FeatureCollection);
    }

    if (points.length === 0) return;

    const bounds = new maplibregl.LngLatBounds();
    points.forEach((point) => bounds.extend([point.lng, point.lat]));

    map.fitBounds(bounds, {
      padding: 50,
      maxZoom: 4,
      duration: 900
    });
  }, [featureCollection, points]);

  return <div ref={mapContainerRef} className="soc-map" aria-label="SOC world map" />;
}
