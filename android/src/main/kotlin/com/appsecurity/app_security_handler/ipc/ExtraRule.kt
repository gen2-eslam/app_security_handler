package com.appsecurity.app_security_handler.ipc

import android.net.Uri
import android.os.Parcelable

/** What an extra of an intent must be. */
class ExtraRule private constructor(
    internal val type: Class<*>,
    internal val isRequired: Boolean,
    private val check: (Any, (String) -> Boolean) -> Set<RejectionReason>,
) {
    /** Null is an extra of another type, or without a value. */
    internal fun reasons(
        value: Any?,
        isOwnAuthority: (String) -> Boolean,
    ): Set<RejectionReason> =
        if (type.isInstance(value)) check(value!!, isOwnAuthority) else INVALID

    companion object {
        private val INVALID = setOf(RejectionReason.INVALID_EXTRA)

        private fun rule(
            type: Class<*>,
            required: Boolean,
            isValid: (Any) -> Boolean = { true },
        ) = ExtraRule(type, required) { value, _ -> if (isValid(value)) emptySet() else INVALID }

        /** A text. Read it with `getCharSequenceExtra`, because it can have a format. */
        @JvmStatic
        @JvmOverloads
        fun text(
            maxLength: Int = 1000,
            pattern: Regex? = null,
            required: Boolean = false,
        ): ExtraRule =
            rule(CharSequence::class.java, required) {
                val text = it as CharSequence
                text.length <= maxLength && pattern?.matches(text) != false
            }

        @JvmStatic
        @JvmOverloads
        fun boolean(required: Boolean = false): ExtraRule =
            rule(Boolean::class.javaObjectType, required)

        @JvmStatic
        @JvmOverloads
        fun int(
            range: IntRange,
            required: Boolean = false,
        ): ExtraRule = rule(Int::class.javaObjectType, required) { it as Int in range }

        @JvmStatic
        @JvmOverloads
        fun long(
            range: LongRange,
            required: Boolean = false,
        ): ExtraRule = rule(Long::class.javaObjectType, required) { it as Long in range }

        @JvmStatic
        @JvmOverloads
        fun uri(
            rules: List<UriRule>,
            required: Boolean = false,
        ): ExtraRule =
            ExtraRule(Uri::class.java, required) { value, isOwnAuthority ->
                UriRule.check(value as Uri, rules, isOwnAuthority)
            }

        /**
         * An object of this class. Nothing in it is checked. For an `Intent` in an intent,
         * never start it before [IntentPolicy.forward] allowed it.
         */
        @JvmStatic
        @JvmOverloads
        fun parcelable(
            type: Class<out Parcelable>,
            required: Boolean = false,
        ): ExtraRule {
            require(!type.isInterface) { "It would allow every class." }
            return rule(type, required)
        }
    }
}

/** What the `ClipData` of an intent can have. Android adds one to everything that is shared. */
class ClipRule
    @JvmOverloads
    constructor(
        internal val uris: List<UriRule>,
        internal val maxItems: Int = 1,
        internal val maxTextLength: Int = 1000,
    )
