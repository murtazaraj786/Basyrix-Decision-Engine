package com.basyrix.spyshield

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File

class OfflineMapCatalogueTest {
    private fun file(region: OfflineRoadPack.Region): File =
        listOf("src/main/assets","app/src/main/assets").map { File(it,"maps/${region.id}/roads.brm.gz") }.first { it.isFile }

    @Test fun exactCatalogueFullBytesAndPublicGeographicCoverage() {
        val packs=OfflineRoadPack.Region.entries.associateWith { region ->
            file(region).inputStream().use { OfflineRoadPack.verified(it,region) }
        }
        val uk=packs.getValue(OfflineRoadPack.Region.UK)
        // Public city centres used as synthetic map test locations, not a user's position.
        assertTrue(uk.near(51.50,-0.12,50_000.0).any { it.kind>=2 }) // London
        assertTrue(uk.near(54.60,-5.93,50_000.0).any { it.kind>=2 }) // Belfast
        assertTrue(uk.near(55.95,-3.19,50_000.0).any { it.kind>=2 }) // Edinburgh
        assertTrue(uk.near(51.48,-3.18,50_000.0).any { it.kind>=2 }) // Cardiff
        assertTrue(uk.near(35.68,139.69,50_000.0).isEmpty())
        val world=packs.getValue(OfflineRoadPack.Region.WORLD)
        for ((lat,lon) in listOf(51.5 to -0.12,54.6 to -5.93,35.68 to 139.69,-33.87 to 151.21,40.71 to -74.0))
            assertTrue("global overview",world.near(lat,lon,180_000.0).isNotEmpty())
        assertTrue(world.near(0.0,-140.0,10_000.0).isEmpty())
        assertEquals(42292,packs.getValue(OfflineRoadPack.Region.MAURITIUS).roads.size)
    }

    @Test fun importRejectsMismatchTruncationTrailingOversizeAndCorruption() {
        val region=OfflineRoadPack.Region.UK
        val bytes=file(region).readBytes()
        val variants=listOf(bytes.copyOf(bytes.size-1),bytes+byteArrayOf(0),ByteArray(bytes.size),
            bytes.copyOf().also { it[100]=(it[100].toInt() xor 1).toByte() },
            file(OfflineRoadPack.Region.MAURITIUS).readBytes())
        for (invalid in variants) assertTrue(runCatching {
            OfflineRoadPack.verified(ByteArrayInputStream(invalid),region)
        }.isFailure)
    }

    @Test fun aaptDecodedAssetsMatchCatalogueWhileImportsStayGzipOnly() {
        for (region in OfflineRoadPack.Region.entries) {
            val compressed = file(region).readBytes()
            val decoded = java.util.zip.GZIPInputStream(ByteArrayInputStream(compressed)).use { it.readBytes() }
            assertEquals(region.decodedBytes, decoded.size)
            val actual = OfflineRoadPack.verifiedDecoded(ByteArrayInputStream(decoded), region)
            val canonical = OfflineRoadPack.verified(ByteArrayInputStream(compressed), region)
            assertEquals(region.count, actual.roads.size)
            assertEquals(canonical.roads.size, actual.roads.size)
            actual.roads.zip(canonical.roads).forEach { (a,b) ->
                assertEquals(a.kind,b.kind); assertEquals(a.name,b.name); assertArrayEquals(a.points,b.points)
            }
            for (invalid in listOf(compressed, decoded.copyOf(decoded.size-1), decoded+byteArrayOf(0),
                decoded.copyOf().also { it[100]=(it[100].toInt() xor 1).toByte() })) {
                assertTrue(runCatching { OfflineRoadPack.verifiedDecoded(ByteArrayInputStream(invalid),region) }.isFailure)
            }
            assertTrue(runCatching { OfflineRoadPack.verified(ByteArrayInputStream(decoded),region) }.isFailure)
        }
    }

    @Test fun selectionUsesLocalCatalogueAndStopsGpsBeforeImport() {
        val root=listOf(File("src/main"),File("app/src/main")).first { it.isDirectory }
        val activity=File(root,"java/com/basyrix/spyshield/OwnLocationActivity.kt").readText()
        assertTrue(activity.contains("private fun chooseFile() {\n        stopView("))
        assertTrue(activity.contains("private fun selectPack(region: OfflineRoadPack.Region?) {\n        stopView("))
        assertTrue(activity.contains("Intent.ACTION_OPEN_DOCUMENT"))
        assertTrue(activity.contains("DocumentsContract.isDocumentUri"))
        assertTrue(activity.contains("generation == packGeneration"))
        for (forbidden in listOf("takePersistableUriPermission","HttpURLConnection","https://","location.latitude, location.longitude, region"))
            assertFalse(forbidden,activity.contains(forbidden))
        assertTrue(OfflineRoadPack.Region.UK.minimumHalfWidthM>=8000)
        assertTrue(OfflineRoadPack.Region.WORLD.minimumHalfWidthM>=32000)
    }
}
