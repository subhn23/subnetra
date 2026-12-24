package dev.subnetra.subnetra

import android.Manifest
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/alerts")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "prepare" -> askPermission()
                    "show" -> Native.show(
                        this, call.argument("title")!!, call.argument("text")!!
                    )
                    else -> return@setMethodCallHandler result.notImplemented()
                }
                result.success(null)
            }
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/job")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "schedule" -> ScanJob.schedule(this, call.arguments as Boolean)
                    "scanning" -> ScanJob.scanning = call.arguments as Boolean
                    else -> return@setMethodCallHandler result.notImplemented()
                }
                result.success(null)
            }
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/network")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "route" -> result.success(Native.route(this))
                    "wifi" -> wifi(result)
                    "current" -> result.success(current())
                    else -> result.notImplemented()
                }
            }
    }

    private var wifiResult: MethodChannel.Result? = null

    // Android hides these without location permission.
    @Suppress("DEPRECATION")
    private fun current(): Map<String, String?>? {
        val permission = Manifest.permission.ACCESS_FINE_LOCATION
        if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) return null
        val manager = applicationContext.getSystemService(WifiManager::class.java)
        val info = manager.connectionInfo ?: return null
        val bssid = info.bssid?.takeIf { it != "02:00:00:00:00:00" } ?: return null
        val ssid = info.ssid?.removeSurrounding("\"")
            ?.takeIf { it.isNotEmpty() && it != "<unknown ssid>" } ?: return null
        return mapOf("ssid" to ssid, "bssid" to bssid, "capabilities" to capabilities())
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

    private fun askPermission() {
        if (Build.VERSION.SDK_INT >= 33 && !Native.allowed(this)) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
    }

    override fun onResume() {
        super.onResume()
        ScanJob.visible = true
        ScanJob.current?.stop()
    }

    override fun onPause() {
        ScanJob.visible = false
        super.onPause()
    }
}
