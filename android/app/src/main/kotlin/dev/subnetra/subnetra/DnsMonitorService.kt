package dev.subnetra.subnetra

import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * A VPN that carries only DNS. The phone is told its DNS server is an address
 * inside the tunnel; each question is noted and passed on to the real server.
 * No other traffic comes here, and nothing is written to storage.
 */
class DnsMonitorService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    @Volatile private var running = false

    // The DNS server belongs to the Wi-Fi it came from. If that goes, stop
    // rather than leave the phone asking a server it cannot reach.
    private val wifiWatch = object : ConnectivityManager.NetworkCallback() {
        override fun onLost(network: Network) = shutdown()
    }
    private var watching = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val server = intent?.getStringExtra("dns")
        if (server == null || running) return START_NOT_STICKY
        val opened = Builder()
            .setSession("Subnetra DNS monitor")
            .addAddress("10.111.222.2", 32)
            .addDnsServer("10.111.222.1")
            .addRoute("10.111.222.1", 32)
            .establish() ?: return START_NOT_STICKY
        synchronized(names) { names.clear() }
        tunnel = opened
        running = true
        current = this
        getSystemService(ConnectivityManager::class.java).registerNetworkCallback(
            NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build(),
            wifiWatch
        )
        watching = true
        Thread { serve(opened, server) }.start()
        return START_NOT_STICKY
    }

    private fun serve(tun: ParcelFileDescriptor, server: String) {
        // A small pool, dropping the oldest question if swamped.
        val pool = ThreadPoolExecutor(
            4, 4, 0, TimeUnit.SECONDS, ArrayBlockingQueue(64),
            ThreadPoolExecutor.DiscardOldestPolicy()
        )
        val input = FileInputStream(tun.fileDescriptor)
        val output = FileOutputStream(tun.fileDescriptor)
        val wait = StructPollfd().apply {
            fd = tun.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        val packet = ByteArray(32767)
        try {
            val upstream = InetAddress.getByName(server)
            while (running) {
                if (Os.poll(arrayOf(wait), 500) <= 0) continue
                val length = input.read(packet)
                if (length <= 0) continue
                val query = DnsPackets.parse(packet, length) ?: continue
                DnsPackets.name(query.payload)?.let { note(it) }
                pool.execute { forward(query, upstream, output) }
            }
        } catch (_: Exception) {
            // The tunnel was closed or failed: stop cleanly below.
        } finally {
            pool.shutdownNow()
            shutdown()
        }
    }

    private fun forward(
        query: DnsPackets.Query, server: InetAddress, output: FileOutputStream
    ) {
        try {
            DatagramSocket().use { socket ->
                // Keeps the real question out of the tunnel.
                protect(socket)
                socket.soTimeout = 4000
                socket.connect(server, 53)
                socket.send(DatagramPacket(query.payload, query.payload.size))
                val answer = DatagramPacket(ByteArray(4096), 4096)
                socket.receive(answer)
                val reply = DnsPackets.reply(
                    query, answer.data.copyOf(answer.length)
                )
                synchronized(output) { output.write(reply) }
            }
        } catch (_: IOException) {
            // The app asking will retry.
        }
    }

    @Synchronized
    fun shutdown() {
        running = false
        if (watching) {
            watching = false
            getSystemService(ConnectivityManager::class.java)
                .unregisterNetworkCallback(wifiWatch)
        }
        try {
            tunnel?.close()
        } catch (_: IOException) {
        }
        tunnel = null
        if (current === this) current = null
        stopSelf()
    }

    // Another VPN took over, or the user disconnected from system settings.
    override fun onRevoke() = shutdown()

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    companion object {
        var current: DnsMonitorService? = null

        // Name to times asked, oldest dropped past 500. Memory only.
        private val names = object : LinkedHashMap<String, Int>(64, 0.75f, true) {
            override fun removeEldestEntry(e: MutableMap.MutableEntry<String, Int>) =
                size > 500
        }

        private fun note(name: String) = synchronized(names) {
            names[name.lowercase()] = (names[name.lowercase()] ?: 0) + 1
        }

        fun status(): Map<String, Any> = synchronized(names) {
            mapOf("running" to (current != null), "names" to HashMap(names))
        }
    }
}
