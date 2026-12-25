package dev.subnetra.subnetra

import android.Manifest
import android.app.KeyguardManager
import android.content.ActivityNotFoundException
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.CancellationSignal
import java.io.IOException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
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
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/tools")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "share" -> {
                        share(call.argument("subject")!!, call.argument("text")!!)
                        result.success(null)
                    }
                    "start" -> startMonitor(result)
                    "stop" -> {
                        DnsMonitorService.current?.shutdown()
                        result.success(null)
                    }
                    "status" -> result.success(DnsMonitorService.status())
                    else -> result.notImplemented()
                }
            }
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/network")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "route" -> result.success(Native.route(this))
                    "wifi" -> wifi(result)
                    "current" -> result.success(current())
                    "prefix" -> result.success(Native.prefix(this))
                    else -> result.notImplemented()
                }
            }
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "subnetra/extras")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "open" -> result.success(open(call.arguments as String))
                    "pdf" -> savePdf(call.argument("name")!!, call.argument("text")!!, result)
                    "lockEnabled" -> result.success(Extras.locked(this) && Extras.secure(this))
                    "lockAvailable" -> result.success(Extras.secure(this))
                    "setLock" -> {
                        Extras.setLocked(this, call.arguments as Boolean)
                        hideFromRecents()
                        result.success(null)
                    }
                    "unlock" -> unlock(result)
                    "widget" -> {
                        Extras.widget(
                            this, call.argument("high")!!, call.argument("medium")!!,
                            call.argument("about")!!
                        )
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }
        hideFromRecents()
    }

    /** A locked app should not show its lists in the recent apps either. */
    private fun hideFromRecents() {
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(!Extras.locked(this))
    }

    /** Only web addresses are opened, in the browser. */
    private fun open(url: String): Boolean {
        val uri = Uri.parse(url)
        if (uri.scheme != "http" && uri.scheme != "https") return false
        return try {
            startActivity(Intent(Intent.ACTION_VIEW, uri))
            true
        } catch (e: ActivityNotFoundException) {
            false
        }
    }

    private var pdfResult: MethodChannel.Result? = null
    private var pdfText = ""

    /** The user picks where the report goes. */
    private fun savePdf(name: String, text: String, result: MethodChannel.Result) {
        if (pdfResult != null) return result.success(false)
        pdfResult = result
        pdfText = text
        val create = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/pdf")
            .putExtra(Intent.EXTRA_TITLE, name)
        try {
            startActivityForResult(create, 4)
        } catch (e: ActivityNotFoundException) {
            finishPdf(false)
        }
    }

    private fun finishPdf(saved: Boolean?) {
        pdfResult?.success(saved)
        pdfResult = null
        pdfText = ""
    }

    private var unlockResult: MethodChannel.Result? = null

    /** Fingerprint, face or the phone's own screen lock. */
    private fun unlock(result: MethodChannel.Result) {
        // With no screen lock left there is nothing to ask for.
        if (!Extras.secure(this)) return result.success(true)
        if (unlockResult != null) return result.success(false)
        unlockResult = result
        if (Build.VERSION.SDK_INT >= 29) {
            val builder = BiometricPrompt.Builder(this).setTitle("Unlock Subnetra")
            if (Build.VERSION.SDK_INT >= 30) {
                builder.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_WEAK or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setDeviceCredentialAllowed(true)
            }
            builder.build().authenticate(
                CancellationSignal(), mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        r: BiometricPrompt.AuthenticationResult?
                    ) = finishUnlock(true)

                    override fun onAuthenticationError(code: Int, message: CharSequence?) =
                        finishUnlock(false)
                }
            )
        } else {
            val manager = getSystemService(KeyguardManager::class.java)
            @Suppress("DEPRECATION")
            val ask = manager.createConfirmDeviceCredentialIntent("Unlock Subnetra", null)
            if (ask == null) finishUnlock(true) else startActivityForResult(ask, 5)
        }
    }

    private fun finishUnlock(ok: Boolean) {
        unlockResult?.success(ok)
        unlockResult = null
    }

    private var wifiResult: MethodChannel.Result? = null
    private var vpnResult: MethodChannel.Result? = null

    private fun share(subject: String, text: String) {
        val send = Intent(Intent.ACTION_SEND)
            .setType("text/plain")
            .putExtra(Intent.EXTRA_SUBJECT, subject)
            .putExtra(Intent.EXTRA_TEXT, text)
        startActivity(Intent.createChooser(send, subject))
    }

    /** Android asks the user before any app may set up a VPN. */
    private fun startMonitor(result: MethodChannel.Result) {
        val consent = VpnService.prepare(this)
        if (consent == null) {
            result.success(launchMonitor())
        } else if (vpnResult == null) {
            vpnResult = result
            startActivityForResult(consent, 3)
        } else {
            result.success("Already asking.")
        }
    }

    // Null when started, otherwise why not.
    private fun launchMonitor(): String? {
        val dns = (Native.route(this)?.get("dns") as? List<*>)
            ?.filterIsInstance<String>()
            ?.firstOrNull { !it.contains(':') }
            ?: return "No IPv4 DNS server found. Connect to Wi-Fi first."
        startService(
            Intent(this, DnsMonitorService::class.java).putExtra("dns", dns)
        )
        return null
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 5) return finishUnlock(resultCode == RESULT_OK)
        if (requestCode == 4) {
            val uri = data?.data
            // Null means the user backed out.
            if (resultCode != RESULT_OK || uri == null) return finishPdf(null)
            val saved = try {
                contentResolver.openOutputStream(uri)?.use { Extras.writePdf(pdfText, it) } != null
            } catch (e: IOException) {
                false
            }
            return finishPdf(saved)
        }
        if (requestCode != 3) return
        vpnResult?.success(
            if (resultCode == RESULT_OK) launchMonitor() else "Permission refused."
        )
        vpnResult = null
    }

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
