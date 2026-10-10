import * as Cesium from "cesium";
// A self-hosted public-domain Earth texture keeps the globe usable before a
// licensed Google connection is configured. No third-party fallback tile host.
export function createDefaultMapSources({ googleTileset = null } = {}) {
  const nasa = {
    descriptor: { id: "esri-imagery", label: "Basyrix Earth", shortLabel: "EARTH", kind: "imagery", requiresIon: false },
    available: true,
    imagery: () => Cesium.SingleTileImageryProvider.fromUrl("/earth.jpg", { credit: "NASA Blue Marble, public domain" }),
    terrain: { id: "ellipsoid", create: async () => ({ provider: new Cesium.EllipsoidTerrainProvider() }) },
  };
  return {
    defaultId: googleTileset ? "photoreal" : "esri-imagery",
    unknownId: "esri-imagery", recoveryId: null,
    state: { hasCesiumIonToken: false },
    sources: [nasa, {
      descriptor: { id: "photoreal", label: "Google 3D", shortLabel: "3D", kind: "photoreal", requiresIon: false },
      available: Boolean(googleTileset), tileset: googleTileset,
      unavailableReason: "Google 3D connection is not configured or is unavailable",
    }],
  };
}
