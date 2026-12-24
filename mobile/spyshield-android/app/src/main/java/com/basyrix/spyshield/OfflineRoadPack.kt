package com.basyrix.spyshield

import android.content.res.AssetManager
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import kotlin.math.PI
import kotlin.math.cos

/** Compact public road/coastline geometry. Only bytes pinned by the signed APK catalogue are accepted; no tile requests,
 * geocoder, URL, viewport telemetry or device position is passed to its loader. */
internal class OfflineRoadPack private constructor(val roads: List<Road>, val sourceDate: String) {
    data class Road(val kind: Int, val name: String, val points: IntArray,
                    val minLat: Int, val maxLat: Int, val minLon: Int, val maxLon: Int)
    fun near(lat: Double, lon: Double, radiusM: Double): List<Road> {
        val dLat = radiusM / 111195.0 * 100_000
        val dLon = dLat / cos(lat * PI / 180).coerceAtLeast(0.01)
        val a = lat * 100_000; val b = lon * 100_000
        fun intersects(road: Road, centre: Double) = road.minLon <= centre+dLon && road.maxLon >= centre-dLon
        return roads.filter {
            it.minLat <= a+dLat && it.maxLat >= a-dLat &&
                (intersects(it,b) || intersects(it,b-36_000_000) || intersects(it,b+36_000_000))
        }
    }

    /** Reviewed, signed-APK catalogue. Import files are accepted only by exact pinned bytes;
         * an imported file never controls title, hash, bounds, attribution or format. */
    enum class Region(val id: String, val title: String, val mapTitle: String, val attribution: String,
                          val sourceDate: String, val bytes: Int, val sha256: String, val count: Int,
                          val decodedBytes: Int, val decodedSha256: String,
                          val minimumHalfWidthM: Double, val maximumHalfWidthM: Double) {
            MAURITIUS("mauritius", "Mauritius · roads", "Mauritius roads", "© OpenStreetMap contributors",
                "2026-12-23", 936860, "1e664e4652a64e8d79e0b928a76821ddce673f41b31d87d20b184d87961251f5", 42292, 1373988, "5b9ba2d5b5d24b5602f3307066d023c4bef88bd1da85cf4df463c4ed3e2bf4ac", 125.0, 8000.0),
            UK("uk", "UK + Ireland · overview", "UK + Ireland · overview", "Made with Natural Earth",
                "roads v5.0.0", 78508, "639251b51748c26723a36bc161481ca18eaf98ea1cf2bd23a3b1529a42c89394", 730, 86281, "f734070cd619079618c83c1d20768900aadcd81abfa5a1cf1fb6318e6000eba6", 8000.0, 128000.0),
            WORLD("world", "Worldwide · overview", "World · major roads overview", "Made with Natural Earth",
                "roads v5.0.0", 634798, "ea002780ab2bccea8308fe9cf02c245d09a88376b0e5efdcc724461031c4a6b2", 13221, 1888639, "01832eb204d6aa070739ed53f2f04f6255a2d169611322253831990071d90dc8", 32000.0, 512000.0)
        }
    companion object {
        // AAPT decodes .gz sources and strips their suffix while packaging APK/AAB assets.
        // A separate pin authenticates those exact BRM1 bytes. File imports still require gzip.
        fun load(assets: AssetManager, region: Region): OfflineRoadPack =
            assets.open("maps/${region.id}/roads.brm").use { verifiedDecoded(it, region) }

        private fun readVerified(input: InputStream, size: Int, sha256: String): ByteArray {
            check(size in 1..2_000_000)
            val bytes = ByteArray(size)
            DataInputStream(input).readFully(bytes)
            check(input.read() == -1)
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
            check(digest == sha256)
            return bytes
        }

        fun verified(input: InputStream, region: Region): OfflineRoadPack {
            val bytes = readVerified(input, region.bytes, region.sha256)
            val pack = parse(ByteArrayInputStream(bytes), region.sourceDate)
            check(pack.roads.size == region.count)
            return pack
        }

        internal fun verifiedDecoded(input: InputStream, region: Region): OfflineRoadPack {
            val bytes = readVerified(input, region.decodedBytes, region.decodedSha256)
            val pack = parseDecoded(ByteArrayInputStream(bytes), region.sourceDate)
            check(pack.roads.size == region.count)
            return pack
        }

        fun parse(input: InputStream, sourceDate: String): OfflineRoadPack =
            GZIPInputStream(input).use { parseDecoded(it, sourceDate) }

        private fun parseDecoded(input: InputStream, sourceDate: String): OfflineRoadPack {
            val results = mutableListOf<Road>()
            var totalPoints = 0
            DataInputStream(input.buffered()).use { body ->
                val magic = ByteArray(4); body.readFully(magic); check(magic.decodeToString() == "BRM1")
                val count = body.readInt(); check(count in 1..100_000)
                fun delta(): Int {
                    var n = 0; var shift = 0
                    repeat(5) {
                        val b = body.readUnsignedByte()
                        if (shift == 28) check(b and 0xf0 == 0)
                        n = n or ((b and 127) shl shift)
                        if (b and 128 == 0) return (n ushr 1) xor -(n and 1)
                        shift += 7
                    }
                    error("Invalid road coordinate delta")
                }
                repeat(count) {
                    val kind = body.readUnsignedByte(); check(kind in 0..4)
                    val nameLen = body.readUnsignedShort(); check(nameLen <= 96)
                    val n = body.readUnsignedShort(); check(n in 2..65535)
                    totalPoints += n; check(totalPoints <= 2_000_000)
                    val label = ByteArray(nameLen); body.readFully(label)
                    val name = label.decodeToString(throwOnInvalidSequence = true).filterNot(Char::isISOControl)
                    val points = IntArray(n * 2)
                    var lat = body.readInt(); var lon = body.readInt()
                    var minLat = lat; var maxLat = lat; var minLon = lon; var maxLon = lon
                    for (i in 0 until n) {
                        if (i > 0) { lat = Math.addExact(lat, delta()); lon = Math.addExact(lon, delta()) }
                        check(lat in -9_000_000..9_000_000 && lon in -18_000_000..18_000_000)
                        points[2*i] = lat; points[2*i+1] = lon
                        minLat = minOf(minLat, lat); maxLat = maxOf(maxLat, lat)
                        minLon = minOf(minLon, lon); maxLon = maxOf(maxLon, lon)
                    }
                    results.add(Road(kind, name, points, minLat, maxLat, minLon, maxLon))
                }
                check(body.read() == -1)
            }
            return OfflineRoadPack(results, sourceDate)
        }
    }
}
