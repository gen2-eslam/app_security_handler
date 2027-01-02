package com.appsecurity.app_security_handler.threats

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.security.NetworkSecurityPolicy
import com.appsecurity.app_security_handler.detectors.DetectionResult

/** What the final manifest of the app says, with the parts that its packages added. */
internal data class AppSettings(
    val allowsBackup: Boolean,
    val allowsHttp: Boolean,
    /** The components that every other app can start or read, besides the launcher's. */
    val openComponents: List<String>,
)

/** Finds settings of the app that make it easier to attack. It is not about the user. */
internal class InsecureSettingsDetector(
    private val read: () -> AppSettings,
) : ConfigurableThreatDetector {
    override val id = "insecureSettings"

    override fun check(config: Map<*, *>): DetectionResult {
        val settings = read()
        val findings =
            buildList {
                if (settings.allowsBackup) add("backup")
                if (settings.allowsHttp) add("http")
                settings.openComponents.distinct().sorted().forEach { add("exported:$it") }
            }
        val accepted = (config["acceptedSettings"] as? List<*>).orEmpty()
        return resultOf(findings.filter { it !in accepted })
    }

    companion object {
        fun read(context: Context): AppSettings {
            val packages = context.packageManager
            val launcher =
                packages.queryIntentActivities(
                    Intent(Intent.ACTION_MAIN)
                        .addCategory(Intent.CATEGORY_LAUNCHER)
                        .setPackage(context.packageName),
                    0,
                ).map { it.activityInfo.name }
            val info =
                packages.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_ACTIVITIES or PackageManager.GET_RECEIVERS or
                        PackageManager.GET_SERVICES or PackageManager.GET_PROVIDERS,
                )
            val activities = (info.activities.orEmpty().toList() + info.receivers.orEmpty())
                .filter { it.exported && isOpenToAll(packages, it.permission) && it.name !in launcher }
            val services =
                info.services.orEmpty()
                    .filter { it.exported && isOpenToAll(packages, it.permission) }
            val providers =
                info.providers.orEmpty().filter {
                    it.exported &&
                        (isOpenToAll(packages, it.readPermission) ||
                            isOpenToAll(packages, it.writePermission))
                }
            return AppSettings(
                allowsBackup =
                    context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0,
                allowsHttp = NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted,
                openComponents = (activities + services + providers).map { it.name },
            )
        }

        /** Android gives a normal permission to every app that asks, without the user. */
        fun isOpenToAll(
            packages: PackageManager,
            permission: String?,
        ): Boolean =
            permission == null ||
                try {
                    packages.getPermissionInfo(permission, 0).protection ==
                        PermissionInfo.PROTECTION_NORMAL
                } catch (_: PackageManager.NameNotFoundException) {
                    false
                }
    }
}
