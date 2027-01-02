package com.appsecurity.app_security_handler.threats

import android.content.Context
import android.content.pm.ApplicationInfo
import android.provider.Settings
import android.view.inputmethod.InputMethodManager
import com.appsecurity.app_security_handler.detectors.DetectionResult

/** The app of the keyboard that the user chose. */
internal data class Keyboard(
    val packageName: String,
    val isSystemApp: Boolean,
)

/**
 * Finds a keyboard that did not come with the system or from a trusted store. It
 * can read everything that the user types.
 */
internal class KeyboardDetector(
    /** Null if Android does not say. */
    private val readKeyboard: () -> Keyboard?,
    private val readInstaller: (String) -> String?,
    /** The hashes of the certificates of an app. */
    private val readCertificates: (String) -> Set<String>,
) : ConfigurableThreatDetector {
    override val id = "untrustedKeyboard"

    override fun check(config: Map<*, *>): DetectionResult {
        val keyboard = readKeyboard() ?: return unknown("noKeyboard")
        val stores = (config["androidStores"] as? List<*>).orEmpty() + GOOGLE_PLAY
        val trusted = TrustedApps(config["trustedKeyboards"])
        val name = keyboard.packageName
        val isTrusted =
            keyboard.isSystemApp || trusted.contains(name) { readCertificates(name) } ||
                readInstaller(name) in stores
        return resultOf(if (isTrusted) emptyList() else listOf("app:$name"))
    }

    companion object {
        private const val GOOGLE_PLAY = "com.android.vending"

        fun current(context: Context): Keyboard? {
            val id =
                Settings.Secure.getString(
                    context.contentResolver,
                    Settings.Secure.DEFAULT_INPUT_METHOD,
                )
            return context.getSystemService(InputMethodManager::class.java).inputMethodList
                .firstOrNull { it.id == id }
                ?.serviceInfo?.applicationInfo
                ?.let { Keyboard(it.packageName, it.flags and ApplicationInfo.FLAG_SYSTEM != 0) }
        }
    }
}
