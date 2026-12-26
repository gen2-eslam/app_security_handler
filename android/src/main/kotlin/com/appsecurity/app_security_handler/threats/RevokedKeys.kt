package com.appsecurity.app_security_handler.threats

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit
import kotlin.math.min

/**
 * Google's list of attestation keys that leaked or are broken.
 *
 * It is downloaded at most once a day and kept in [cache].
 */
internal class RevokedKeys(
    private val cache: File,
    private val download: () -> String = ::downloadFromGoogle,
    private val now: () -> Long = System::currentTimeMillis,
) {
    /**
     * Whether the list has one of these certificate serial numbers. Null if it
     * does not, but the list is missing or too old to be sure.
     */
    @Synchronized
    fun containsAny(serials: List<BigInteger>): Boolean? {
        var revoked = readCache()
        if (revoked == null || cacheAge() !in 0 until REFRESH_AFTER) {
            revoked = refresh() ?: revoked
        }
        if (revoked == null) return null
        // The list has some numbers with only the digits 0 to 9. They are
        // hexadecimal too.
        if (serials.any { it.toString(16) in revoked }) return true
        return if (cacheAge() in 0 until TRUST_FOR) false else null
    }

    // Negative if the clock was turned back since the download.
    private fun cacheAge() = now() - cache.lastModified()

    private fun readCache(): Set<String>? =
        try {
            parse(cache.readText())
        } catch (_: IOException) {
            null
        } catch (_: JSONException) {
            null
        }

    /** Null if there is no good answer. The old list is kept then. */
    private fun refresh(): Set<String>? =
        try {
            val text = download()
            val revoked = parse(text)
            // Renamed when complete, so that the cache is never half written.
            val partial = File("${cache.path}.new")
            partial.writeText(text)
            partial.setLastModified(now())
            if (partial.renameTo(cache)) revoked else null
        } catch (_: IOException) {
            null
        } catch (_: JSONException) {
            null
        } catch (_: SecurityException) {
            // The app has no INTERNET permission.
            null
        }

    companion object {
        private const val ADDRESS = "https://android.googleapis.com/attestation/status"
        private const val TIMEOUT_MS = 4_000

        /** Far more than the list needs, which is about 200 KB. */
        private const val MAX_BYTES = 5_000_000

        /** Google asks for this in the Cache-Control header. */
        private val REFRESH_AFTER = TimeUnit.DAYS.toMillis(1)
        private val TRUST_FOR = TimeUnit.DAYS.toMillis(7)

        /** Every entry counts, whether it is revoked or suspended. */
        private fun parse(text: String): Set<String> {
            val revoked = JSONObject(text).getJSONObject("entries").keys().asSequence().toSet()
            if (revoked.isEmpty()) throw JSONException("The list is empty")
            return revoked
        }

        private fun downloadFromGoogle(): String {
            val connection = URL(ADDRESS).openConnection() as HttpURLConnection
            try {
                connection.connectTimeout = TIMEOUT_MS
                connection.readTimeout = TIMEOUT_MS
                // The default one names the device's model.
                connection.setRequestProperty("User-Agent", "Android")
                if (connection.responseCode != HttpURLConnection.HTTP_OK) {
                    throw IOException("HTTP ${connection.responseCode}")
                }
                return connection.inputStream.use { it.readAtMost(MAX_BYTES) }.decodeToString()
            } finally {
                connection.disconnect()
            }
        }

        private fun InputStream.readAtMost(limit: Int): ByteArray {
            val bytes = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (true) {
                val count = read(buffer, 0, min(buffer.size, limit + 1 - bytes.size()))
                if (count < 0) return bytes.toByteArray()
                bytes.write(buffer, 0, count)
                if (bytes.size() > limit) throw IOException("The list is too large")
            }
        }
    }
}
