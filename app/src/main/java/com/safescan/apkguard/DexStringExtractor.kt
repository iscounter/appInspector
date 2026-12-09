package com.safescan.apkguard

import java.nio.charset.Charset

/**
 * Reads the DEX string-id table and returns the actual string constants.
 * This is more reliable than searching the raw binary DEX blob, where string
 * boundaries and offsets are otherwise unknown. It never loads or executes code.
 */
internal object DexStringExtractor {
    private const val HEADER_SIZE = 0x70
    private const val STRING_IDS_SIZE_OFFSET = 56
    private const val STRING_IDS_OFFSET_OFFSET = 60
    private const val MAX_STRING_IDS = 250_000
    private const val MAX_STRING_BYTES = 32 * 1024
    private val latin1: Charset = Charsets.ISO_8859_1

    fun extract(bytes: ByteArray): List<String> {
        if (!hasDexMagic(bytes) || bytes.size < HEADER_SIZE) return emptyList()

        val fileSize = readU32(bytes, 32) ?: return emptyList()
        val headerSize = readU32(bytes, 36) ?: return emptyList()
        if (headerSize != HEADER_SIZE.toLong() || fileSize !in HEADER_SIZE.toLong()..bytes.size.toLong()) {
            return emptyList()
        }

        val stringCount = readU32(bytes, STRING_IDS_SIZE_OFFSET) ?: return emptyList()
        val stringIdsOffset = readU32(bytes, STRING_IDS_OFFSET_OFFSET) ?: return emptyList()
        if (stringCount == 0L || stringCount > MAX_STRING_IDS) return emptyList()
        val tableBytes = stringCount * 4L
        if (stringIdsOffset < HEADER_SIZE || stringIdsOffset + tableBytes > fileSize) return emptyList()

        val strings = ArrayList<String>(minOf(stringCount, 8192L).toInt())
        var consumedStringBytes = 0L
        for (index in 0 until stringCount.toInt()) {
            val itemOffset = stringIdsOffset + index.toLong() * 4L
            val dataOffset = readU32(bytes, itemOffset.toInt()) ?: continue
            if (dataOffset < HEADER_SIZE || dataOffset >= fileSize) continue

            val dataStart = skipUleb128(bytes, dataOffset.toInt(), fileSize.toInt()) ?: continue
            val stringEnd = findTerminator(bytes, dataStart, fileSize.toInt(), MAX_STRING_BYTES) ?: continue
            val length = stringEnd - dataStart
            if (length <= 0 || consumedStringBytes + length > 24L * 1024L * 1024L) continue

            val value = String(bytes, dataStart, length, latin1)
            consumedStringBytes += length
            if (value.isNotBlank()) strings += value
        }
        return strings
    }

    private fun hasDexMagic(bytes: ByteArray): Boolean =
        bytes.size >= 8 && bytes[0] == 'd'.code.toByte() && bytes[1] == 'e'.code.toByte() &&
            bytes[2] == 'x'.code.toByte() && bytes[3] == '\n'.code.toByte() && bytes[7] == 0.toByte()

    private fun readU32(bytes: ByteArray, offset: Int): Long? {
        if (offset < 0 || offset > bytes.size - 4) return null
        return (bytes[offset].toLong() and 0xff) or
            ((bytes[offset + 1].toLong() and 0xff) shl 8) or
            ((bytes[offset + 2].toLong() and 0xff) shl 16) or
            ((bytes[offset + 3].toLong() and 0xff) shl 24)
    }

    /** Skip the UTF-16 length prefix; DEX string data itself is NUL-terminated MUTF-8. */
    private fun skipUleb128(bytes: ByteArray, start: Int, limit: Int): Int? {
        var cursor = start
        repeat(5) { index ->
            if (cursor >= limit || cursor >= bytes.size) return null
            val value = bytes[cursor++].toInt() and 0xff
            if (value and 0x80 == 0) return cursor
            if (index == 4) return null
        }
        return null
    }

    private fun findTerminator(bytes: ByteArray, start: Int, limit: Int, maxBytes: Int): Int? {
        if (start !in 0 until minOf(limit, bytes.size)) return null
        val end = minOf(limit, bytes.size, start + maxBytes)
        for (index in start until end) {
            if (bytes[index] == 0.toByte()) return index
        }
        return null
    }
}
