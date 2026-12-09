package com.safescan.apkguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DexStringExtractorTest {
    @Test
    fun extractsAsciiStringFromDexStringIdTable() {
        val expected = "https://api.telegram.org/bot123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890/sendDocument"
        val payload = expected.toByteArray(Charsets.UTF_8)
        val dataOffset = 0x74
        val fileSize = dataOffset + 1 + payload.size + 1
        val dex = ByteArray(fileSize)
        byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte(), '0'.code.toByte(), '3'.code.toByte(), '9'.code.toByte(), 0).copyInto(dex)
        putU32(dex, 32, fileSize)
        putU32(dex, 36, 0x70)
        putU32(dex, 56, 1)
        putU32(dex, 60, 0x70)
        putU32(dex, 0x70, dataOffset)
        dex[dataOffset] = payload.size.toByte()
        payload.copyInto(dex, dataOffset + 1)
        dex[fileSize - 1] = 0

        val strings = DexStringExtractor.extract(dex)

        assertEquals(listOf(expected), strings)
    }

    @Test
    fun rejectsInvalidOrTruncatedDexHeaders() {
        assertTrue(DexStringExtractor.extract(ByteArray(128)).isEmpty())
        val malformed = ByteArray(0x74)
        byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte(), '0'.code.toByte(), '3'.code.toByte(), '9'.code.toByte(), 0).copyInto(malformed)
        putU32(malformed, 32, malformed.size)
        putU32(malformed, 36, 0x70)
        putU32(malformed, 56, 1)
        putU32(malformed, 60, 0x70)
        assertTrue(DexStringExtractor.extract(malformed).isEmpty())
    }

    private fun putU32(bytes: ByteArray, offset: Int, value: Int) {
        repeat(4) { index -> bytes[offset + index] = (value ushr (8 * index)).toByte() }
    }
}
