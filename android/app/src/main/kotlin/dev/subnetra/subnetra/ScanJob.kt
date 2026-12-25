package dev.subnetra.subnetra

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import io.flutter.FlutterInjector
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.embedding.engine.dart.DartExecutor
import io.flutter.plugin.common.MethodChannel

/** Runs the Dart function `backgroundScan` without a screen. */
class ScanJob : JobService() {
    private var engine: FlutterEngine? = null

    override fun onStartJob(params: JobParameters): Boolean {
        // The screen owns the saved results while it is open or scanning.
        if (visible || scanning) return false
        val loader = FlutterInjector.instance().flutterLoader()
        loader.startInitialization(applicationContext)
        loader.ensureInitializationComplete(applicationContext, null)
        val started = FlutterEngine(applicationContext)
        engine = started
        current = this

        MethodChannel(started.dartExecutor.binaryMessenger, "subnetra/alerts")
            .setMethodCallHandler { call, result ->
                if (call.method == "show") {
                    Native.show(this, call.argument("title")!!, call.argument("text")!!)
                }
                result.success(null)
            }
        MethodChannel(started.dartExecutor.binaryMessenger, "subnetra/network")
            .setMethodCallHandler { call, result ->
                if (call.method == "route") {
                    result.success(Native.route(this))
                } else {
                    result.success(null)
                }
            }
        MethodChannel(started.dartExecutor.binaryMessenger, "subnetra/extras")
            .setMethodCallHandler { call, result ->
                if (call.method == "widget") {
                    Extras.widget(
                        this, call.argument("high")!!, call.argument("medium")!!,
                        call.argument("about")!!
                    )
                }
                result.success(null)
            }
        MethodChannel(started.dartExecutor.binaryMessenger, "subnetra/job")
            .setMethodCallHandler { _, result ->
                result.success(null)
                stop()
                jobFinished(params, false)
            }
        started.dartExecutor.executeDartEntrypoint(
            DartExecutor.DartEntrypoint(loader.findAppBundlePath(), "backgroundScan")
        )
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        stop()
        return false
    }

    fun stop() {
        engine?.destroy()
        engine = null
        current = null
    }

    companion object {
        private const val ID = 1
        var visible = false
        var scanning = false
        var current: ScanJob? = null

        /** Hourly at most, on unmetered networks. Android picks the moment. */
        fun schedule(context: Context, on: Boolean) {
            val scheduler = context.getSystemService(JobScheduler::class.java)
            if (!on) {
                scheduler.cancel(ID)
            } else if (scheduler.getPendingJob(ID) == null) {
                scheduler.schedule(
                    JobInfo.Builder(ID, ComponentName(context, ScanJob::class.java))
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
                        .setPeriodic(60 * 60 * 1000L)
                        .setPersisted(true)
                        .build()
                )
            }
        }
    }
}
