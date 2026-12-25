package dev.subnetra.subnetra

import android.app.KeyguardManager
import android.appwidget.AppWidgetManager
import android.content.ComponentName
import android.content.Context
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import java.io.OutputStream

/** Settings, the home screen widget's numbers and the PDF report. */
object Extras {
    private fun prefs(context: Context) =
        context.getSharedPreferences("extras", Context.MODE_PRIVATE)

    fun locked(context: Context) = prefs(context).getBoolean("lock", false)

    fun setLocked(context: Context, on: Boolean) =
        prefs(context).edit().putBoolean("lock", on).apply()

    fun secure(context: Context) =
        context.getSystemService(KeyguardManager::class.java).isDeviceSecure

    /** Keeps what the widget shows, and redraws it. */
    fun widget(context: Context, high: Int, medium: Int, about: String) {
        prefs(context).edit()
            .putInt("high", high)
            .putInt("medium", medium)
            .putString("about", about)
            .apply()
        val manager = AppWidgetManager.getInstance(context)
        val ids = manager.getAppWidgetIds(ComponentName(context, RiskWidget::class.java))
        RiskWidget.draw(context, manager, ids)
    }

    fun counts(context: Context): Triple<Int, Int, String?> = prefs(context).let {
        Triple(it.getInt("high", 0), it.getInt("medium", 0), it.getString("about", null))
    }

    /** Plain text on A4 pages, wrapping long lines. */
    fun writePdf(text: String, out: OutputStream) {
        val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            textSize = 10f
            typeface = Typeface.MONOSPACE
        }
        val lines = text.split("\n").flatMap { line ->
            if (line.isEmpty()) listOf("") else buildList {
                var rest = line
                while (rest.isNotEmpty()) {
                    val count = paint.breakText(rest, true, 515f, null).coerceAtLeast(1)
                    add(rest.take(count))
                    rest = rest.drop(count)
                }
            }
        }
        val document = PdfDocument()
        try {
            lines.chunked(54).forEachIndexed { index, part ->
                val page = document.startPage(
                    PdfDocument.PageInfo.Builder(595, 842, index + 1).create()
                )
                part.forEachIndexed { row, line ->
                    page.canvas.drawText(line, 40f, 50f + row * 14f, paint)
                }
                document.finishPage(page)
            }
            document.writeTo(out)
        } finally {
            document.close()
        }
    }
}
