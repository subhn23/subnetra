package dev.subnetra.subnetra

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews

/** High and medium risk counts from the last scan. Names no device. */
class RiskWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) =
        draw(context, manager, ids)

    companion object {
        fun draw(context: Context, manager: AppWidgetManager, ids: IntArray) {
            val (high, medium, about) = Extras.counts(context)
            val views = RemoteViews(context.packageName, R.layout.widget)
            val scanned = about != null
            views.setTextViewText(R.id.high, if (scanned) "$high High" else "Subnetra")
            views.setTextViewText(R.id.medium, if (scanned) "$medium Medium" else "")
            views.setTextViewText(R.id.about, about ?: "Scan a network to begin")
            views.setOnClickPendingIntent(
                R.id.widget,
                PendingIntent.getActivity(
                    context, 0,
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE
                )
            )
            manager.updateAppWidget(ids, views)
        }
    }
}
