package com.appsecurity.app_security_handler.threats

/**
 * A list of apps to accept, each as `package` or as `package:hash`.
 *
 * The hash is the base64 SHA-256 of a certificate that signed the app. Without one, any app with
 * that name is accepted, and anyone can give an app a name that the user has not installed yet.
 */
internal class TrustedApps(entries: Any?) {
    private val entries = (entries as? List<*>).orEmpty().filterIsInstance<String>().toSet()

    /** [readCertificates] is only called when a hash was given for this app. */
    fun contains(
        packageName: String,
        readCertificates: () -> Set<String>,
    ): Boolean =
        packageName in entries ||
            entries.any { it.startsWith("$packageName:") } &&
            readCertificates().any { "$packageName:$it" in entries }
}
