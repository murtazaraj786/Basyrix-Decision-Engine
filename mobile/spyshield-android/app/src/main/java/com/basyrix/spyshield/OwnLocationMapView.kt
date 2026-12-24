package com.basyrix.spyshield

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.view.View
import kotlin.math.hypot
import kotlin.math.min

/** Offline north-up view of the latest own GPS fix. The centre is that fix, never a sample marker.
 * No location is retained after setFix(null). Roads are public bundled vector geometry. */
internal class OwnLocationMapView(context: Context) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var current: OwnLocationSession.Fix? = null
    private var pack: OfflineRoadPack? = null
    private var region: OfflineRoadPack.Region? = null
    private var halfWidthM = 500.0
    private val bg = Color.parseColor("#101923")
    private val grid = Color.parseColor("#273848")
    private val ink = Color.parseColor("#D6E9F8")
    private val cyan = Color.parseColor("#37C3EC")
    init { contentDescription = "Offline own-device location map. No data shared." }
    fun setPack(value: OfflineRoadPack?, selected: OfflineRoadPack.Region?) {
        pack = value; region = selected
        halfWidthM = when (selected) {
            OfflineRoadPack.Region.UK -> 32000.0
            OfflineRoadPack.Region.WORLD -> 128000.0
            else -> 500.0
        }
        invalidate()
    }
    fun setFix(value: OwnLocationSession.Fix?) { if (current != value) { current = value; invalidate() } }
    fun zoom(inside: Boolean) {
        halfWidthM = (halfWidthM * if (inside) 0.5 else 2.0).coerceIn(region?.minimumHalfWidthM ?: 125.0, region?.maximumHalfWidthM ?: 8000.0); invalidate()
    }
    private fun dp(n: Float) = n * resources.displayMetrics.density
    private fun line(canvas: Canvas, text: String, x: Float, y: Float, colour: Int, size: Float = 12f) {
        paint.style = Paint.Style.FILL; paint.color = colour; paint.textSize = dp(size)
        canvas.drawText(text, x, y, paint)
    }
    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.drawColor(bg)
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val fix = current
        if (fix == null) {
            line(canvas, "No current GPS position", dp(12f), h/2, ink, 16f); return
        }
        val cx = w/2; val cy = h/2
        val pixelsPerM = min(w,h) / (2*halfWidthM).toFloat()
        val reach = hypot(w/2.0,h/2.0)/pixelsPerM
        val roads = pack?.near(fix.lat,fix.lon,reach) ?: emptyList()
        val gridM = when {
            halfWidthM <= 250 -> 50.0
            halfWidthM <= 1000 -> 100.0
            halfWidthM <= 4000 -> 500.0
            halfWidthM <= 8000 -> 1000.0
            halfWidthM <= 32000 -> 5000.0
            halfWidthM <= 128000 -> 20000.0
            else -> 100000.0
        }
        val step = (gridM*pixelsPerM).toFloat()
        paint.color=grid; paint.strokeWidth=dp(0.7f); paint.style=Paint.Style.STROKE
        var x = cx % step
        while (x < w) { canvas.drawLine(x,0f,x,h,paint); x+=step }
        var y = cy % step
        while (y < h) { canvas.drawLine(0f,y,w,y,paint); y+=step }
        // Draw coastlines/minor roads first; larger routes on top.
        val labelNames = mutableSetOf<String>()
        val labelRects = mutableListOf<RectF>()
        for (road in roads.sortedBy { it.kind }) {
            if (halfWidthM >= 4000 && road.kind == 1) continue
            val path=Path()
            var midX=0f;var midY=0f; var priorX=0f
            for (i in 0 until road.points.size/2) {
                val (east,north)=OwnLocationProjection.offset(road.points[2*i]/100_000.0,road.points[2*i+1]/100_000.0,fix.lat,fix.lon)
                val px = cx + (east*pixelsPerM).toFloat()
                val py = cy - (north*pixelsPerM).toFloat()
                if (i == 0 || kotlin.math.abs(px-priorX)>pixelsPerM*10_000_000) path.moveTo(px,py) else path.lineTo(px,py)
                priorX=px
                if (i==road.points.size/4) { midX=px;midY=py }
            }
            paint.style=Paint.Style.STROKE
            paint.color=when (road.kind) { 0 -> Color.parseColor("#427FA4"); 4 -> Color.parseColor("#F4C36B"); 3 -> Color.parseColor("#D1C094"); 2 -> Color.parseColor("#7590A6"); else -> Color.parseColor("#557188") }
            paint.strokeWidth=dp(when (road.kind) { 4 -> 3f; 3 -> 2.3f; 2 -> 1.6f; else -> 1f })
            canvas.drawPath(path,paint)
            if (labelNames.size<12 && (halfWidthM<=1000 || region == OfflineRoadPack.Region.UK && halfWidthM<=32000) && (road.kind>=2 || halfWidthM<=250 && road.kind==1) &&
                road.name.isNotBlank() && road.name !in labelNames) {
                val label=road.name.take(24)
                paint.textSize=dp(10f)
                val rect=RectF(midX-dp(2f),midY-dp(12f),midX+paint.measureText(label)+dp(2f),midY+dp(3f))
                if (rect.left>=dp(8f) && rect.right<=w-dp(8f) && rect.top>=dp(28f) && rect.bottom<=h-dp(42f) &&
                    labelRects.none { RectF.intersects(it,rect) }) {
                    paint.style=Paint.Style.FILL;paint.color=Color.argb(215,16,25,35);canvas.drawRect(rect,paint)
                    line(canvas,label,midX,midY,ink,10f)
                    labelNames.add(road.name);labelRects.add(rect)
                }
            }
        }
        val radius=(fix.accuracyM*pixelsPerM).coerceAtMost(hypot(w,h)*2)
        paint.style=Paint.Style.FILL; paint.color=Color.argb(40,55,195,236);canvas.drawCircle(cx,cy,radius,paint)
        paint.style=Paint.Style.STROKE;paint.color=cyan;paint.strokeWidth=dp(1.5f);canvas.drawCircle(cx,cy,radius,paint)
        paint.style=Paint.Style.FILL;paint.color=Color.WHITE;canvas.drawCircle(cx,cy,dp(7f),paint)
        paint.color=cyan;canvas.drawCircle(cx,cy,dp(5f),paint)
        val scale=step
        paint.color=ink;paint.strokeWidth=dp(2f)
        canvas.drawLine(dp(12f),h-dp(28f),dp(12f)+scale,h-dp(28f),paint)
        line(canvas,"${gridM.toInt()} m",dp(12f),h-dp(34f),ink)
        line(canvas,"N ↑",w-dp(40f),dp(20f),ink)
        line(canvas,if (roads.isNotEmpty()) region?.mapTitle ?: "Offline map" else if (pack == null) "Coordinate grid" else "Coordinate grid · no map coverage",dp(12f),dp(20f),ink)
        if (roads.isNotEmpty()) line(canvas,(region?.attribution ?: "")+" · "+(pack?.sourceDate ?: ""),dp(12f),h-dp(8f),ink,10f)
    }
}
