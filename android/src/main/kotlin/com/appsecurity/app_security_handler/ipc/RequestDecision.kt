package com.appsecurity.app_security_handler.ipc

/** What came from outside. The names are those of `RequestKind` in Dart. */
enum class RequestKind(internal val wireName: String) {
    /** An intent or a broadcast. */
    EXTERNAL_REQUEST("externalRequest"),

    /** Another app that called a service or a provider. */
    CALLER("caller"),
}

/** Why a request was rejected. The names are those of `RejectionReason` in Dart. */
enum class RejectionReason(internal val wireName: String) {
    /** It cannot be read, or can be read in more than one way. */
    MALFORMED("malformed"),
    TOO_LONG("tooLong"),
    SCHEME("scheme"),
    USER_INFO("userInfo"),
    HOST("host"),
    PORT("port"),
    PATH("path"),
    ACTION("action"),
    CATEGORY("category"),
    COMPONENT("component"),
    MIME_TYPE("mimeType"),
    UNKNOWN_EXTRA("unknownExtra"),
    INVALID_EXTRA("invalidExtra"),

    /** It gives access to files of an app. */
    URI_PERMISSION("uriPermission"),

    /** Who sent it is known, and not allowed. */
    CALLER("caller"),

    /** Android does not say who sent it. */
    CALLER_UNKNOWN("callerUnknown"),
}

/**
 * Whether the app should go on with a request from outside. An allowed one only has the
 * expected form: still ask for the login and the confirmation that the screen needs.
 */
class RequestDecision internal constructor(
    val kind: RequestKind,
    /** Every rule that it breaks. Empty if it is allowed. */
    val reasons: Set<RejectionReason>,
) {
    val isAllowed: Boolean get() = reasons.isEmpty()

    override fun equals(other: Any?): Boolean =
        other is RequestDecision && other.kind == kind && other.reasons == reasons

    override fun hashCode(): Int = 31 * kind.hashCode() + reasons.hashCode()

    /** Has nothing from the request, so that it can be logged. */
    override fun toString(): String =
        "RequestDecision(${kind.wireName}: " +
            (if (isAllowed) "allowed" else reasons.joinToString { it.wireName }) + ")"

    internal fun toMap(): Map<String, Any> =
        mapOf("kind" to kind.wireName, "reasons" to reasons.map { it.wireName })
}
