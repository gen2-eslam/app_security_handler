package com.appsecurity.app_security_handler.clipboard

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import java.util.UUID

/** Copies a text that Android should not show, and removes it again. */
internal class SensitiveClipboard(
    private val clipboard: ClipboardManager,
    private val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    private var copiedId: String? = null

    fun copy(text: String) {
        val id = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText("", text)
        clip.description.extras =
            PersistableBundle().apply {
                // ClipDescription.EXTRA_IS_SENSITIVE, which needs Android 13 to compile
                // but is only a name.
                putBoolean("android.content.extra.IS_SENSITIVE", true)
                putString(ID, id)
            }
        clipboard.setPrimaryClip(clip)
        copiedId = id
    }

    /**
     * Removes the text of the last [copy], unless something else was copied.
     *
     * Returns false if Android does not let the app look, because it is not in
     * front. An empty clipboard looks the same.
     */
    fun clear(): Boolean {
        val id = copiedId ?: return true
        val description = clipboard.primaryClipDescription ?: return false
        if (isOurs(description, id)) {
            if (sdkInt >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
        copiedId = null
        return true
    }

    private fun isOurs(
        description: ClipDescription,
        id: String,
    ) = description.extras?.getString(ID) == id

    private companion object {
        const val ID = "app_security_handler.id"
    }
}
