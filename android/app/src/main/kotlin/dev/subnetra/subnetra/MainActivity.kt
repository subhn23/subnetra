package dev.subnetra.subnetra

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.net.Inet4Address

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/alerts")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "prepare" -> askPermission()
                    "show" -> show(call.argument("title")!!, call.argument("text")!!)
                    else -> return@setMethodCallHandler result.notImplemented()
                }
                result.success(null)
            }
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/network")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "route" -> result.success(route())
                    "wifi" -> wifi(result)
                    "bssid" -> result.success(bssid())
                    else -> result.notImplemented()
                }
            }
    }

    private var wifiResult: MethodChannel.Result? = null

    private fun route(): Map<String, Any>? {
        val manager = getSystemService(ConnectivityManager::class.java)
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

    // Android hides the real value without location permission.
    @Suppress("DEPRECATION")
    private fun bssid(): String? {
        val permission = Manifest.permission.ACCESS_FINE_LOCATION
        if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) return null
        val manager = applicationContext.getSystemService(WifiManager::class.java)
        return manager.connectionInfo?.bssid?.takeIf { it != "02:00:00:00:00:00" }
    }

    private fun wifi(result: MethodChannel.Result) {
        val permission = Manifest.permission.ACCESS_FINE_LOCATION
        if (checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED) {
            result.success(capabilities())
        } else if (wifiResult == null) {
            wifiResult = result
            requestPermissions(
                arrayOf(permission, Manifest.permission.ACCESS_COARSE_LOCATION), 2
            )
        } else {
            result.success(null)
        }
    }

    // Null if location is off, or the connected access point is not listed.
    @Suppress("DEPRECATION")
    private fun capabilities(): String? {
        val manager = applicationContext.getSystemService(WifiManager::class.java)
        val bssid = manager.connectionInfo?.bssid ?: return null
        return manager.scanResults.firstOrNull { it.BSSID == bssid }?.capabilities
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != 2) return
        val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
        wifiResult?.success(if (granted) capabilities() else null)
        wifiResult = null
    }

    private fun allowed() = Build.VERSION.SDK_INT < 33 ||
        checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED

    private fun askPermission() {
        if (Build.VERSION.SDK_INT >= 33 && !allowed()) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    private fun show(title: String, text: String) {
        if (!allowed()) return
        val manager = getSystemService(NotificationManager::class.java)
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(
                    "devices", "New devices", NotificationManager.IMPORTANCE_HIGH
                )
            )
            Notification.Builder(this, "devices")
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        manager.notify(
            1,
            builder.setSmallIcon(R.drawable.ic_alert)
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
        )
    }
}
