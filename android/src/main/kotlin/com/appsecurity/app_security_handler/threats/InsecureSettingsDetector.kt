package com.appsecurity.app_security_handler.threats

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.content.pm.ProviderInfo
import android.security.NetworkSecurityPolicy
import com.appsecurity.app_security_handler.detectors.DetectionResult

/** What the final manifest of the app says, with the parts that its packages added. */
internal data class AppSettings(
    val allowsBackup: Boolean,
    val allowsHttp: Boolean,
    /** The components that every other app can start or read, besides the launcher's. */
    val openComponents: List<String>,
    /** The providers that are protected, but not for all of their paths. */
    val openPaths: List<String> = emptyList(),
    /** Permissions of the app that protect a part of it, and that do not exist. */
    val undefinedPermissions: List<String> = emptyList(),
    /** Permissions that the app defines and that every other app gets. */
    val normalPermissions: List<String> = emptyList(),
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
                settings.openPaths.distinct().sorted().forEach { add("exportedPath:$it") }
                settings.undefinedPermissions.distinct().sorted()
                    .forEach { add("undefinedPermission:$it") }
                settings.normalPermissions.distinct().sorted()
                    .forEach { add("normalPermission:$it") }
            }
        val accepted = (config["acceptedSettings"] as? List<*>).orEmpty()
        return resultOf(findings.filter { it !in accepted })
    }

    companion object {
        fun read(context: Context): AppSettings =
            read(
                context,
                launcher =
                    context.packageManager.queryIntentActivities(
                        Intent(Intent.ACTION_MAIN)
                            .addCategory(Intent.CATEGORY_LAUNCHER)
                            .setPackage(context.packageName),
                        0,
                    ).map { it.activityInfo.name }.toSet(),
                allowsHttp = NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted,
            )

        fun read(
            context: Context,
            launcher: Set<String>,
            allowsHttp: Boolean,
        ): AppSettings {
            val packages = context.packageManager
            val info =
                packages.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_ACTIVITIES or PackageManager.GET_RECEIVERS or
                        PackageManager.GET_SERVICES or PackageManager.GET_PROVIDERS or
                        PackageManager.GET_PERMISSIONS,
                )
            // Without the parts that are turned off, which nobody can open.
            val activities = (info.activities.orEmpty().toList() + info.receivers.orEmpty())
                .filter { it.exported && it.name !in launcher }
            val services = info.services.orEmpty().filter { it.exported }
            val providers = info.providers.orEmpty().filter { it.exported }
            val (openProviders, protectedProviders) =
                providers.partition {
                    isOpenToAll(packages, it.readPermission) ||
                        isOpenToAll(packages, it.writePermission)
                }
            // Android lets a caller in with the permission of the provider or with that of the
            // path. A path without one keeps that of the provider.
            fun pathPermissions(provider: ProviderInfo) =
                provider.pathPermissions.orEmpty()
                    .flatMap { listOfNotNull(it.readPermission, it.writePermission) }
            val usedPermissions =
                activities.map { it.permission } + services.map { it.permission } +
                    providers.flatMap {
                        pathPermissions(it) + it.readPermission + it.writePermission
                    }
            return AppSettings(
                allowsBackup =
                    context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0,
                allowsHttp = allowsHttp,
                openComponents =
                    activities.filter { isOpenToAll(packages, it.permission) }.map { it.name } +
                        services.filter { isOpenToAll(packages, it.permission) }.map { it.name } +
                        openProviders.map { it.name },
                openPaths =
                    protectedProviders
                        .filter { pathPermissions(it).any { name -> isOpenToAll(packages, name) } }
                        .map { it.name },
                undefinedPermissions =
                    usedPermissions.filterNotNull().distinct().filter {
                        it.startsWith("${context.packageName}.") && !isDefined(packages, it)
                    },
                normalPermissions =
                    info.permissions.orEmpty()
                        .filter { it.protection == PermissionInfo.PROTECTION_NORMAL }
                        .map { it.name },
            )
        }

        /**
         * Nobody has a permission that does not exist, but the next app that is installed can
         * define it and get in. Only sure for a name of this app: Android also says that one
         * does not exist if it belongs to an app that this one cannot see.
         */
        private fun isDefined(
            packages: PackageManager,
            permission: String,
        ): Boolean =
            try {
                packages.getPermissionInfo(permission, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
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
