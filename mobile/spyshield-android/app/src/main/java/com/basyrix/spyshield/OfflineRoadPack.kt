package com.basyrix.spyshield

import android.content.res.AssetManager
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import kotlin.math.PI
import kotlin.math.cos
import org.json.JSONObject

/** Compact public road/coastline geometry. Only bundled APK assets are accepted; no tile requests,
 * geocoder, URL, viewport telemetry or device position is passed to its loader. */
internal class OfflineRoadPack private constructor(val roads: List<Road>, val sourceDate: String) {
    data class Road(val kind: Int, val name: String, val points: IntArray,
                    val minLat: Int, val maxLat: Int, val minLon: Int, val maxLon: Int)
    fun near(lat: Double, lon: Double, radiusM: Double): List<Road> {
        val dLat = radiusM / 111195.0 * 100_000
        val dLon = dLat / cos(lat * PI / 180).coerceAtLeast(0.01)
        val a = lat * 100_000; val b = lon * 100_000
        return roads.filter { it.minLat <= a+dLat && it.maxLat >= a-dLat && it.minLon <= b+dLon && it.maxLon >= b-dLon }
    }

    companion object {
        private const val ROOT = "maps/mauritius/"
        fun load(assets: AssetManager): OfflineRoadPack {
            val metadata = assets.open(ROOT + "metadata.json").bufferedReader().use { JSONObject(it.readText()) }
            check(metadata.getString("asset") == "roads.brm.gz")
            val expected = metadata.getInt("compressed_bytes")
            check(expected in 1..2_000_000)
            val input = assets.open(ROOT + "roads.brm.gz").use {
                val bytes = ByteArray(expected)
                DataInputStream(it).readFully(bytes)
                check(it.read() == -1)
                bytes
            }
            val digest = MessageDigest.getInstance("SHA-256").digest(input).joinToString("") { "%02x".format(it.toInt() and 255) }
            check(digest == metadata.getString("compressed_sha256"))
            val pack = parse(ByteArrayInputStream(input), metadata.getString("source_replication_timestamp"))
            check(pack.roads.size == metadata.getInt("line_count"))
            return pack
        }

        fun parse(input: InputStream, sourceDate: String): OfflineRoadPack {
            val results = mutableListOf<Road>()
            var totalPoints = 0
            DataInputStream(GZIPInputStream(input).buffered()).use { body ->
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
                    val name = label.decodeToString().filterNot(Char::isISOControl)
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
