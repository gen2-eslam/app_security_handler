package com.appsecurity.lab.target

import android.content.Intent
import android.os.Bundle
import com.appsecurity.app_security_handler.ipc.IntentPolicy
import com.appsecurity.app_security_handler.ipc.UriRule
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/** A usual Flutter activity without a check. It gives the text of a link to Dart. */
open class PlainActivity : FlutterActivity() {
    private var channel: MethodChannel? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        channel =
            MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "lab").apply {
                setMethodCallHandler { _, result -> result.success(intent.dataString) }
            }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        channel?.invokeMethod("link", intent.dataString)
    }
}

/** As in doc/deep_link_security.md. */
class NoRouteActivity : PlainActivity() {
    override fun getInitialRoute(): String? = null
}

/** As in doc/android_ipc_security.md. */
class MainActivity : PlainActivity() {
    private val launch =
        IntentPolicy(
            actions = setOf(Intent.ACTION_MAIN),
            categories = setOf(Intent.CATEGORY_LAUNCHER, Intent.CATEGORY_DEFAULT),
            removeUnknownExtras = true,
        )
    private val links =
        IntentPolicy(
            actions = setOf(Intent.ACTION_VIEW),
            data = listOf(UriRule("ashlab", "orders")),
            categories = setOf(Intent.CATEGORY_DEFAULT, Intent.CATEGORY_BROWSABLE),
            removeUnknownExtras = true,
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before super, because Flutter reads the intent there.
        if (!isExpected(intent)) intent = Intent(this, MainActivity::class.java)
        super.onCreate(savedInstanceState)
    }

    override fun onNewIntent(intent: Intent) {
        if (isExpected(intent, "mainNewIntent")) super.onNewIntent(intent)
    }

    private fun isExpected(
        intent: Intent,
        entry: String = "main",
    ): Boolean {
        val policy = if (intent.action == Intent.ACTION_VIEW) links else launch
        return LabApp.report("decision", entry, policy.check(this, intent))
    }
}
