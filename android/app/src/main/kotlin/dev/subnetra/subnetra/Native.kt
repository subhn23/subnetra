package dev.subnetra.subnetra

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import java.net.Inet4Address

/** What both the screen and the background scan need from Android. */
object Native {
    fun route(context: Context): Map<String, Any>? {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        // The Wi-Fi or Ethernet link, even when a VPN is the active network.
        val network = manager.allNetworks.firstOrNull {
            val c = manager.getNetworkCapabilities(it) ?: return@firstOrNull false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        } ?: return null
        val link = manager.getLinkProperties(network) ?: return null
        val gateway = link.routes.firstOrNull {
            it.isDefaultRoute && it.gateway is Inet4Address
        }?.gateway?.hostAddress ?: ""
        return mapOf(
            "gateway" to gateway,
            "dns" to link.dnsServers.mapNotNull { it.hostAddress }
        )
    }

    /** The size of the Wi-Fi or Ethernet subnet, such as 24. */
    fun prefix(context: Context): Int? {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val network = manager.allNetworks.firstOrNull {
            val c = manager.getNetworkCapabilities(it) ?: return@firstOrNull false
            !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
        } ?: return null
        return manager.getLinkProperties(network)?.linkAddresses
            ?.firstOrNull { it.address is Inet4Address }?.prefixLength
    }

    fun allowed(context: Context) = Build.VERSION.SDK_INT < 33 ||
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED

    fun show(context: Context, title: String, text: String) {
        if (!allowed(context)) return
        val manager = context.getSystemService(NotificationManager::class.java)
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(
                    "devices", "New devices", NotificationManager.IMPORTANCE_HIGH
                )
            )
            Notification.Builder(context, "devices")
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(context)
        }
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        manager.notify(
            1,
            builder.setSmallIcon(R.drawable.ic_alert)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
        )
    }
}
