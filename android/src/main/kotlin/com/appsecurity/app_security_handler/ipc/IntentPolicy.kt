package com.appsecurity.app_security_handler.ipc

import android.content.ClipData
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Parcelable

/** An intent that the app may start, or null, and why. */
class ForwardedIntent internal constructor(
    val decision: RequestDecision,
    val intent: Intent?,
)

/**
 * Checks an intent from outside before the app uses it. What is not named here is rejected.
 *
 * It is not automatic: call [check] first in an exported activity, service or receiver. It
 * does not know who sent the intent, because Android does not say so.
 */
class IntentPolicy internal constructor(
    private val actions: Set<String>,
    private val data: List<UriRule>,
    private val mimeTypes: Set<String>,
    private val categories: Set<String>,
    private val extras: Map<String, ExtraRule>,
    private val removeUnknownExtras: Boolean,
    private val clipData: ClipRule?,
    private val allowUriPermissions: Boolean,
    private val sdkInt: Int,
) {
    /**
     * With [data] or [mimeTypes], the intent must have one of them. Without, it must have none.
     * A type can be `image` with `/` and a star for all pictures.
     *
     * [removeUnknownExtras] takes other extras out of the intent instead of rejecting it, for
     * example those that a browser adds to a link.
     *
     * [allowUriPermissions] lets the sender give access to a file with the intent, as sharing does.
     */
    @JvmOverloads
    constructor(
        actions: Set<String>,
        data: List<UriRule> = emptyList(),
        mimeTypes: Set<String> = emptySet(),
        categories: Set<String> = setOf(Intent.CATEGORY_DEFAULT),
        extras: Map<String, ExtraRule> = emptyMap(),
        removeUnknownExtras: Boolean = false,
        clipData: ClipRule? = null,
        allowUriPermissions: Boolean = false,
    ) : this(
        actions, data, mimeTypes, categories, extras, removeUnknownExtras, clipData,
        allowUriPermissions, Build.VERSION.SDK_INT,
    )

    /** Never throws because of what is in [intent]. */
    fun check(
        context: Context,
        intent: Intent?,
    ): RequestDecision =
        decide(intent) { read(context, it, mustBeOwn = true).reasons }

    /**
     * For an intent that came from outside and that the app should start, such as one in an
     * extra. Returns a new intent with only what this policy names, and for one of [targets].
     *
     * A part of this app that is not exported is always refused, also if it is in [targets]:
     * the sender could not open it either. The new intent has no flags. Android still lets the
     * target read a file in `EXTRA_STREAM` or the clip data of a sharing intent, so only allow
     * these with [UriRule.contentOfOtherApps].
     */
    fun forward(
        context: Context,
        intent: Intent?,
        targets: Set<ComponentName>,
    ): ForwardedIntent {
        var copy: Intent? = null
        val decision =
            decide(intent) { original ->
                val checked = read(context, original, mustBeOwn = false)
                if (checked.reasons.isNotEmpty()) return@decide checked.reasons
                val clean = copyOf(original, checked.extras)
                val target =
                    context.packageManager
                        .resolveActivity(clean, PackageManager.MATCH_DEFAULT_ONLY)
                        ?.activityInfo
                val name =
                    targets.find {
                        it.packageName == target?.packageName && it.className == target.name
                    }
                if (name == null || target?.exported != true) {
                    return@decide setOf(RejectionReason.COMPONENT)
                }
                // Otherwise Android would look for a target again when it starts.
                clean.component = name
                copy = clean
                emptySet()
            }
        return ForwardedIntent(decision, copy.takeIf { decision.isAllowed })
    }

    private class Checked(
        val reasons: Set<RejectionReason>,
        val extras: Map<String, Any>,
    )

    private fun decide(
        intent: Intent?,
        check: (Intent) -> Set<RejectionReason>,
    ): RequestDecision {
        val malformed = setOf(RejectionReason.MALFORMED)
        val reasons =
            try {
                if (intent == null) malformed else check(intent)
            } catch (_: RuntimeException) {
                // Reading an extra creates an object of a class that the sender chose.
                malformed
            } catch (_: LinkageError) {
                malformed
            } catch (_: StackOverflowError) {
                malformed
            }
        return RequestDecision(RequestKind.EXTERNAL_REQUEST, reasons)
    }

    private fun read(
        context: Context,
        intent: Intent,
        mustBeOwn: Boolean,
    ): Checked {
        val isOwnAuthority = { authority: String ->
            context.packageManager
                .resolveContentProvider(authority, PackageManager.MATCH_DISABLED_COMPONENTS)
                ?.packageName == context.packageName
        }
        val values = mutableMapOf<String, Any>()
        val reasons =
            buildSet {
                if (intent.action !in actions) add(RejectionReason.ACTION)
                if (intent.categories.orEmpty().any { it !in categories }) {
                    add(RejectionReason.CATEGORY)
                }
                // A selector decides who gets the intent, instead of what one sees in it.
                if (intent.selector != null) add(RejectionReason.COMPONENT)
                if (mustBeOwn &&
                    listOfNotNull(intent.`package`, intent.component?.packageName)
                        .any { it != context.packageName }
                ) {
                    add(RejectionReason.COMPONENT)
                }
                if (!allowUriPermissions && intent.flags and GRANT_FLAGS != 0) {
                    add(RejectionReason.URI_PERMISSION)
                }
                if (!isTypeAllowed(intent.type)) add(RejectionReason.MIME_TYPE)
                addAll(checkData(intent.data, isOwnAuthority))
                addAll(checkClip(intent.clipData, isOwnAuthority))
                addAll(checkExtras(intent, values, isOwnAuthority))
            }
        return Checked(reasons, values)
    }

    private fun isTypeAllowed(type: String?): Boolean {
        if (type == null) return mimeTypes.isEmpty()
        val plain = type.substringBefore(';').trim().lowercase()
        return mimeTypes.any {
            it == plain || it == "*/*" || (it.endsWith("/*") && plain.startsWith(it.dropLast(1)))
        }
    }

    private fun checkData(
        uri: Uri?,
        isOwnAuthority: (String) -> Boolean,
    ): Set<RejectionReason> =
        when {
            uri != null -> UriRule.check(uri, data, isOwnAuthority)
            data.isEmpty() -> emptySet()
            else -> setOf(RejectionReason.SCHEME)
        }

    private fun checkClip(
        clip: ClipData?,
        isOwnAuthority: (String) -> Boolean,
    ): Set<RejectionReason> {
        if (clip == null) return emptySet()
        val rule = clipData ?: return setOf(RejectionReason.UNKNOWN_EXTRA)
        if (clip.itemCount > rule.maxItems) return setOf(RejectionReason.INVALID_EXTRA)
        return buildSet {
            for (item in (0 until clip.itemCount).map(clip::getItemAt)) {
                item.uri?.let { addAll(UriRule.check(it, rule.uris, isOwnAuthority)) }
                if (item.intent != null ||
                    listOfNotNull(item.text, item.htmlText).any { it.length > rule.maxTextLength }
                ) {
                    add(RejectionReason.INVALID_EXTRA)
                }
            }
        }
    }

    private fun checkExtras(
        intent: Intent,
        values: MutableMap<String, Any>,
        isOwnAuthority: (String) -> Boolean,
    ): Set<RejectionReason> {
        val bundle = intent.extras
        // Only the names. Since Android 13 this does not create the objects of the sender.
        val names = bundle?.keySet().orEmpty().toSet()
        val unknown = names - extras.keys
        return buildSet {
            if (removeUnknownExtras) {
                unknown.forEach(intent::removeExtra)
            } else if (unknown.isNotEmpty()) {
                add(RejectionReason.UNKNOWN_EXTRA)
            }
            for ((name, rule) in extras) {
                if (bundle == null || name !in names) {
                    if (rule.isRequired) add(RejectionReason.INVALID_EXTRA)
                    continue
                }
                val value = valueOf(bundle, name, rule.type)
                addAll(rule.reasons(value, isOwnAuthority))
                if (value != null) values[name] = value
            }
        }
    }

    /**
     * Since Android 13 a getter with a class refuses another class before it creates the
     * object. That of Android 13 itself can fail for a Parcelable, so AndroidX does not use
     * it there either.
     */
    @Suppress("DEPRECATION")
    private fun valueOf(
        bundle: Bundle,
        name: String,
        type: Class<*>,
    ): Any? {
        val isReliable =
            sdkInt >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE ||
                (sdkInt == Build.VERSION_CODES.TIRAMISU &&
                    !Parcelable::class.java.isAssignableFrom(type))
        return if (isReliable) bundle.getParcelable(name, type) else bundle.get(name)
    }

    private fun copyOf(
        original: Intent,
        values: Map<String, Any>,
    ): Intent {
        val clean = Intent(original.action)
        clean.setDataAndType(original.data, original.type)
        original.categories?.forEach(clean::addCategory)
        clean.clipData = original.clipData
        clean.`package` = original.`package`
        clean.component = original.component
        for ((name, value) in values) {
            when (value) {
                is CharSequence -> clean.putExtra(name, value)
                is Boolean -> clean.putExtra(name, value)
                is Int -> clean.putExtra(name, value)
                is Long -> clean.putExtra(name, value)
                is Parcelable -> clean.putExtra(name, value)
            }
        }
        return clean
    }

    private companion object {
        const val GRANT_FLAGS =
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or
                Intent.FLAG_GRANT_PREFIX_URI_PERMISSION
    }
}
