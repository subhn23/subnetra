package dev.subnetra.subnetra

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DnsPacketsTest {
    private val question = ByteArray(12) + byteArrayOf(7) + "example".toByteArray() +
        byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0, 0, 1, 0, 1)

    private fun packet(port: Int = 53): ByteArray {
        val p = ByteArray(28 + question.size)
        p[0] = 0x45
        p[9] = 17
        byteArrayOf(10, 0, 0, 2).copyInto(p, 12)
        byteArrayOf(10, 0, 0, 1).copyInto(p, 16)
        p[20] = 0x30
        p[21] = 0x39
        p[23] = port.toByte()
        p[25] = (8 + question.size).toByte()
        question.copyInto(p, 28)
        return p
    }

    @Test
    fun readsAQuestion() {
        val p = packet()
        val query = DnsPackets.parse(p, p.size)!!
        assertEquals(12345, query.sourcePort)
        assertEquals("example.com", DnsPackets.name(query.payload))
    }

    @Test
    fun ignoresOtherAndBrokenPackets() {
        val p = packet()
        assertNull(DnsPackets.parse(packet(80), p.size))
        assertNull(DnsPackets.parse(p, 30))
        assertNull(DnsPackets.name(question.copyOf(15)))
        assertNull(DnsPackets.name(ByteArray(12)))
    }

    @Test
    fun repliesTheOtherWayWithAValidChecksum() {
        val p = packet()
        val reply = DnsPackets.reply(DnsPackets.parse(p, p.size)!!, byteArrayOf(1, 2))
        assertEquals(1, reply[15].toInt())
        assertEquals(2, reply[19].toInt())
        assertEquals(53, reply[21].toInt())
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((reply[i].toInt() and 0xff) shl 8) or (reply[i + 1].toInt() and 0xff)
        }
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum shr 16)
        assertEquals(0xffff, sum)
    }
}
