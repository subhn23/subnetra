package dev.subnetra.subnetra

/** The little IPv4 and UDP handling the DNS monitor needs. */
object DnsPackets {
    data class Query(
        val source: ByteArray,
        val destination: ByteArray,
        val sourcePort: Int,
        val payload: ByteArray
    )

    private fun u16(b: ByteArray, at: Int) =
        ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)

    private fun put16(b: ByteArray, at: Int, value: Int) {
        b[at] = (value shr 8).toByte()
        b[at + 1] = value.toByte()
    }

    /** A DNS question in an IPv4 UDP packet, or null for anything else. */
    fun parse(packet: ByteArray, length: Int): Query? {
        if (length < 28 || (packet[0].toInt() shr 4) != 4) return null
        val header = (packet[0].toInt() and 0x0f) * 4
        if (header < 20 || packet[9].toInt() != 17 || length < header + 8) return null
        // Fragments are not reassembled.
        if ((u16(packet, 6) and 0x3fff) != 0) return null
        if (u16(packet, header + 2) != 53) return null
        val udp = u16(packet, header + 4)
        if (udp < 8 || header + udp > length) return null
        return Query(
            packet.copyOfRange(12, 16),
            packet.copyOfRange(16, 20),
            u16(packet, header),
            packet.copyOfRange(header + 8, header + udp)
        )
    }

    /** The name asked about, printable characters only. */
    fun name(dns: ByteArray): String? {
        var at = 12
        val name = StringBuilder()
        while (at < dns.size) {
            val size = dns[at].toInt() and 0xff
            if (size == 0) return name.toString().ifEmpty { null }
            // Questions do not use compression.
            if (size > 63 || at + 1 + size > dns.size || name.length > 253) return null
            if (name.isNotEmpty()) name.append('.')
            for (i in at + 1..at + size) {
                val c = dns[i].toInt() and 0xff
                name.append(if (c in 33..126) c.toChar() else '?')
            }
            at += size + 1
        }
        return null
    }

    /** The reply packet: the query's addresses swapped round. */
    fun reply(query: Query, dns: ByteArray): ByteArray {
        val packet = ByteArray(28 + dns.size)
        packet[0] = 0x45
        put16(packet, 2, packet.size)
        packet[8] = 64
        packet[9] = 17
        query.destination.copyInto(packet, 12)
        query.source.copyInto(packet, 16)
        var sum = 0
        for (i in 0 until 20 step 2) sum += u16(packet, i)
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum shr 16)
        put16(packet, 10, sum.inv() and 0xffff)
        put16(packet, 20, 53)
        put16(packet, 22, query.sourcePort)
        put16(packet, 24, 8 + dns.size)
        // A UDP checksum of zero means "none" over IPv4.
        dns.copyInto(packet, 28)
        return packet
    }
}
