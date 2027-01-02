package com.appsecurity.app_security_handler.ipc

import android.net.Uri
import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder

/**
 * An address that is allowed: this scheme and host, and [path] with everything below it.
 *
 * Without a [host] it only allows addresses that have none, such as `tel:` and `mailto:`.
 * It does not look at the query. Check that where you use it, for a link with the
 * `DeepLinkPolicy` in Dart.
 */
class UriRule private constructor(
    private val scheme: String,
    private val host: String?,
    private val path: String,
    /** Null: the address must not name one. */
    private val port: Int?,
    private val fromAnyOtherApp: Boolean,
) {
    @JvmOverloads
    constructor(scheme: String, host: String?, path: String = "/", port: Int? = null) :
        this(scheme, host, path, port, false)

    private fun reasons(
        uri: URI,
        isOwnAuthority: (String) -> Boolean,
    ): Set<RejectionReason> {
        if (!uri.scheme.equals(scheme, ignoreCase = true)) return setOf(RejectionReason.SCHEME)
        val authority = uri.rawAuthority
        // Java finds no host in a name with an underscore, which a provider can have.
        val name = uri.host ?: authority
        return buildSet {
            val isHostAllowed =
                when {
                    fromAnyOtherApp -> authority != null && !isOwnAuthority(authority)
                    else -> name.equals(host, ignoreCase = true)
                }
            if (!isHostAllowed) add(RejectionReason.HOST)
            if (uri.port != (port ?: -1)) add(RejectionReason.PORT)
            if (host != null && !isInPath(uri)) add(RejectionReason.PATH)
        }
    }

    /** Compares whole folders, so that `/pay` does not allow `/payments`. */
    private fun isInPath(uri: URI): Boolean {
        val wanted = path.split('/').filter(String::isNotEmpty)
        // Split before decoding, so that an encoded slash does not make a folder.
        val actual = uri.rawPath.orEmpty().split('/').filter(String::isNotEmpty).map(::decode)
        return actual.take(wanted.size) == wanted
    }

    companion object {
        private const val MAX_LENGTH = 2048

        /**
         * A `content:` address of any other app, such as a picture that the user shares. One
         * of this app is refused: with it, another app could make this one read and send its
         * own private files.
         */
        @JvmStatic
        fun contentOfOtherApps(): UriRule = UriRule("content", null, "/", null, true)

        internal fun check(
            uri: Uri,
            rules: List<UriRule>,
            isOwnAuthority: (String) -> Boolean,
        ): Set<RejectionReason> {
            val text = uri.toString()
            val parsed = if (text.length > MAX_LENGTH) null else parse(text)
            // An app can send an address in parts that do not match its text.
            if (parsed != null &&
                (parsed.scheme != uri.scheme ||
                    parsed.rawAuthority.orEmpty() != uri.encodedAuthority.orEmpty() ||
                    parsed.rawPath.orEmpty() != uri.encodedPath.orEmpty())
            ) {
                return setOf(RejectionReason.MALFORMED)
            }
            return check(text, rules, isOwnAuthority)
        }

        /** The reasons of the rule that fits best. Empty if one allows it. */
        internal fun check(
            text: String,
            rules: List<UriRule>,
            isOwnAuthority: (String) -> Boolean = { false },
        ): Set<RejectionReason> {
            if (text.length > MAX_LENGTH) return setOf(RejectionReason.TOO_LONG)
            val uri = parse(text) ?: return setOf(RejectionReason.MALFORMED)
            if (uri.rawAuthority?.contains('@') == true) return setOf(RejectionReason.USER_INFO)
            // Android decodes it before it looks for a provider: an encoded name of this app
            // would look like that of another one.
            if (uri.rawAuthority?.contains('%') == true) return setOf(RejectionReason.MALFORMED)
            val decoded = decode(uri.rawPath.orEmpty())
            if (decoded.any { it < ' ' || it == '\u007f' } ||
                decoded.split('/', '\\').any { it == "." || it == ".." }
            ) {
                return setOf(RejectionReason.PATH)
            }
            val answers = rules.map { it.reasons(uri, isOwnAuthority) }
            return answers.minWithOrNull(
                compareBy({ RejectionReason.SCHEME in it }, { it.size }),
            ) ?: setOf(RejectionReason.SCHEME)
        }

        /** Null for a relative address and for one that Java and Android can read differently. */
        private fun parse(text: String): URI? =
            try {
                URI(text).takeIf { it.isAbsolute }
            } catch (_: URISyntaxException) {
                null
            }

        /** `android.net.Uri` can do it too, but not in unit tests. A plus sign stays one. */
        private fun decode(text: String): String =
            URLDecoder.decode(text.replace("+", "%2B"), "UTF-8")
    }
}
