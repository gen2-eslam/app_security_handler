package com.appsecurity.app_security_handler.ipc

import android.content.ClipData
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import android.content.pm.ResolveInfo
import android.net.Uri
import android.os.BadParcelableException
import android.os.Bundle
import com.appsecurity.app_security_handler.ipc.RejectionReason.ACTION
import com.appsecurity.app_security_handler.ipc.RejectionReason.CATEGORY
import com.appsecurity.app_security_handler.ipc.RejectionReason.COMPONENT
import com.appsecurity.app_security_handler.ipc.RejectionReason.HOST
import com.appsecurity.app_security_handler.ipc.RejectionReason.INVALID_EXTRA
import com.appsecurity.app_security_handler.ipc.RejectionReason.MALFORMED
import com.appsecurity.app_security_handler.ipc.RejectionReason.MIME_TYPE
import com.appsecurity.app_security_handler.ipc.RejectionReason.SCHEME
import com.appsecurity.app_security_handler.ipc.RejectionReason.UNKNOWN_EXTRA
import com.appsecurity.app_security_handler.ipc.RejectionReason.URI_PERMISSION
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.Mockito.mock
import org.mockito.Mockito.mockConstruction
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertSame

/** The rules with a fake Android. How Android reads a real bundle needs a device. */
internal class IntentPolicyTest {
    private val packages = mock(PackageManager::class.java)
    private val context =
        mock(Context::class.java).also {
            `when`(it.packageManager).thenReturn(packages)
            `when`(it.packageName).thenReturn("my.app")
        }

    private fun policy(
        data: List<UriRule> = emptyList(),
        mimeTypes: Set<String> = emptySet(),
        extras: Map<String, ExtraRule> = emptyMap(),
        removeUnknownExtras: Boolean = false,
        clipData: ClipRule? = null,
        allowUriPermissions: Boolean = false,
        sdkInt: Int = 34,
    ) = IntentPolicy(
        setOf("open"), data, mimeTypes, setOf(Intent.CATEGORY_DEFAULT), extras,
        removeUnknownExtras, clipData, allowUriPermissions, sdkInt,
    )

    private fun intent(
        action: String? = "open",
        data: String? = null,
        type: String? = null,
        extras: Map<String, Any?>? = null,
        change: (Intent) -> Unit = {},
    ): Intent {
        val intent = mock(Intent::class.java)
        `when`(intent.action).thenReturn(action)
        val uri = data?.let(::uri)
        `when`(intent.data).thenReturn(uri)
        `when`(intent.type).thenReturn(type)
        val bundle = extras?.let(::bundle)
        `when`(intent.extras).thenReturn(bundle)
        change(intent)
        return intent
    }

    private fun uri(text: String): Uri {
        val parsed = URI(text)
        return mock(Uri::class.java).also {
            `when`(it.toString()).thenReturn(text)
            `when`(it.scheme).thenReturn(parsed.scheme)
            `when`(it.encodedAuthority).thenReturn(parsed.rawAuthority)
            `when`(it.encodedPath).thenReturn(parsed.rawPath)
        }
    }

    @Suppress("DEPRECATION")
    private fun bundle(values: Map<String, Any?>): Bundle =
        mock(Bundle::class.java) { call ->
            when (call.method.name) {
                "keySet" -> values.keys
                "get" -> values[call.getArgument(0)]
                // As Android does: null for another class.
                "getParcelable" ->
                    values[call.getArgument(0)]
                        .takeIf { (call.getArgument<Any>(1) as Class<*>).isInstance(it) }
                else -> null
            }
        }

    private fun IntentPolicy.reasons(intent: Intent?) = check(context, intent).reasons

    @Test
    fun `everything that is not named is rejected`() {
        val policy = policy()
        assertEquals(emptySet(), policy.reasons(intent()))
        assertEquals(setOf(MALFORMED), policy.reasons(null))
        assertEquals(setOf(ACTION), policy.reasons(intent(action = "other")))
        assertEquals(setOf(ACTION), policy.reasons(intent(action = null)))
        assertEquals(setOf(SCHEME), policy.reasons(intent(data = "https://a.test/")))
        assertEquals(setOf(MIME_TYPE), policy.reasons(intent(type = "text/plain")))
        assertEquals(setOf(UNKNOWN_EXTRA), policy.reasons(intent(extras = mapOf("a" to 1))))
        assertEquals(
            setOf(CATEGORY),
            policy.reasons(
                intent { `when`(it.categories).thenReturn(setOf(Intent.CATEGORY_BROWSABLE)) },
            ),
        )
        assertEquals(
            setOf(ACTION, MIME_TYPE),
            policy.reasons(intent(action = "other", type = "a/b")),
        )
    }

    @Test
    fun `a selector, another app and access to files are rejected`() {
        val selector = mock(Intent::class.java)
        assertEquals(
            setOf(COMPONENT),
            policy().reasons(intent { `when`(it.selector).thenReturn(selector) }),
        )
        assertEquals(
            setOf(COMPONENT),
            policy().reasons(intent { `when`(it.`package`).thenReturn("other.app") }),
        )
        val other = component("other.app", "A")
        assertEquals(
            setOf(COMPONENT),
            policy().reasons(intent { `when`(it.component).thenReturn(other) }),
        )
        val own = component("my.app", "A")
        assertEquals(emptySet(), policy().reasons(intent { `when`(it.component).thenReturn(own) }))
        for (flag in listOf(1, 2, 0x40, 0x80)) {
            val grant = intent { `when`(it.flags).thenReturn(flag) }
            assertEquals(setOf(URI_PERMISSION), policy().reasons(grant))
            assertEquals(emptySet(), policy(allowUriPermissions = true).reasons(grant))
        }
    }

    @Test
    fun `data and type are needed when they are named`() {
        val links = policy(data = listOf(UriRule("https", "shop.test")))
        assertEquals(emptySet(), links.reasons(intent(data = "https://shop.test/a")))
        assertEquals(setOf(HOST), links.reasons(intent(data = "https://evil.test/a")))
        assertEquals(setOf(SCHEME), links.reasons(intent()))

        val images = policy(mimeTypes = setOf("image/*", "text/plain"))
        assertEquals(emptySet(), images.reasons(intent(type = "IMAGE/png")))
        assertEquals(emptySet(), images.reasons(intent(type = "text/plain; charset=utf-8")))
        assertEquals(setOf(MIME_TYPE), images.reasons(intent(type = "images/png")))
        assertEquals(setOf(MIME_TYPE), images.reasons(intent(type = "*/*")))
        assertEquals(setOf(MIME_TYPE), images.reasons(intent()))
    }

    @Test
    fun `an extra needs the right type and value`() {
        val policy =
            policy(
                extras =
                    mapOf(
                        "id" to ExtraRule.int(1..9, required = true),
                        "name" to ExtraRule.text(maxLength = 3, pattern = Regex("[a-z]+")),
                        "on" to ExtraRule.boolean(),
                        "time" to ExtraRule.long(0L..5L),
                        "link" to ExtraRule.uri(listOf(UriRule("https", "shop.test"))),
                    ),
            )

        fun check(vararg extras: Pair<String, Any?>) =
            policy.reasons(intent(extras = mapOf("id" to 1, *extras)))
        assertEquals(emptySet(), check("name" to "abc", "on" to true, "time" to 5L))
        assertEquals(emptySet(), check("link" to uri("https://shop.test/a")))
        assertEquals(setOf(HOST), check("link" to uri("https://evil.test/a")))
        for (bad in listOf(
            "id" to 0, "id" to "1", "id" to 1L, "id" to null, "name" to "abcd", "name" to "a1",
            "name" to null, "on" to "true", "time" to 6L, "link" to "https://shop.test/a",
        )) {
            assertEquals(setOf(INVALID_EXTRA), check(bad), "$bad")
        }
        assertEquals(setOf(INVALID_EXTRA), policy.reasons(intent()))
        assertEquals(setOf(INVALID_EXTRA), policy.reasons(intent(extras = emptyMap())))
    }

    @Test
    fun `an intent in an intent must be named`() {
        val extras = mapOf("next" to mock(Intent::class.java))
        assertEquals(setOf(UNKNOWN_EXTRA), policy().reasons(intent(extras = extras)))
        val asText = policy(extras = mapOf("next" to ExtraRule.text()))
        assertEquals(setOf(INVALID_EXTRA), asText.reasons(intent(extras = extras)))
        val named = policy(extras = mapOf("next" to ExtraRule.parcelable(Intent::class.java)))
        assertEquals(emptySet(), named.reasons(intent(extras = extras)))
    }

    @Test
    fun `unknown extras can be taken out instead`() {
        val policy =
            policy(extras = mapOf("id" to ExtraRule.int(1..9)), removeUnknownExtras = true)
        val intent = intent(extras = mapOf("id" to 1, "route" to "/admin"))
        assertEquals(emptySet(), policy.reasons(intent))
        verify(intent).removeExtra("route")
        verify(intent, never()).removeExtra("id")
    }

    @Test
    fun `extras that cannot be read are malformed`() {
        for (error in listOf(
            BadParcelableException("x"), RuntimeException(ClassNotFoundException()),
            ExceptionInInitializerError(), StackOverflowError(),
        )) {
            val atNames = mock(Bundle::class.java)
            `when`(atNames.keySet()).thenThrow(error)
            val atValue =
                mock(Bundle::class.java) {
                    if (it.method.name == "keySet") setOf("a") else throw error
                }
            val policy = policy(extras = mapOf("a" to ExtraRule.text()))
            for (bundle in listOf(atNames, atValue)) {
                assertEquals(
                    setOf(MALFORMED),
                    policy.reasons(intent { `when`(it.extras).thenReturn(bundle) }),
                )
            }
        }
    }

    @Test
    fun `the getter with a class is used where it works`() {
        fun getter(
            sdkInt: Int,
            rule: ExtraRule,
        ): String {
            val calls = mutableListOf<String>()
            val bundle =
                mock(Bundle::class.java) {
                    calls += it.method.name
                    if (it.method.name == "keySet") setOf("a") else null
                }
            policy(extras = mapOf("a" to rule), sdkInt = sdkInt)
                .reasons(intent { `when`(it.extras).thenReturn(bundle) })
            return calls.last()
        }
        assertEquals("get", getter(32, ExtraRule.text()))
        assertEquals("getParcelable", getter(33, ExtraRule.text()))
        assertEquals("get", getter(33, ExtraRule.parcelable(Intent::class.java)))
        assertEquals("getParcelable", getter(34, ExtraRule.parcelable(Intent::class.java)))
    }

    private fun clip(vararg items: ClipData.Item) =
        mock(ClipData::class.java).also {
            `when`(it.itemCount).thenReturn(items.size)
            items.forEachIndexed { i, item -> `when`(it.getItemAt(i)).thenReturn(item) }
        }

    private fun item(
        uri: String? = null,
        text: String? = null,
        intent: Intent? = null,
    ): ClipData.Item {
        val address = uri?.let(::uri)
        return mock(ClipData.Item::class.java).also {
            `when`(it.uri).thenReturn(address)
            `when`(it.text).thenReturn(text)
            `when`(it.intent).thenReturn(intent)
        }
    }

    @Test
    fun `clip data is checked like the rest`() {
        val own = mock(ProviderInfo::class.java).also { it.packageName = "my.app" }
        `when`(
            packages.resolveContentProvider("my.files", PackageManager.MATCH_DISABLED_COMPONENTS),
        ).thenReturn(own)
        val policy =
            policy(clipData = ClipRule(listOf(UriRule.contentOfOtherApps()), maxTextLength = 3))

        fun check(
            policy: IntentPolicy,
            vararg items: ClipData.Item,
        ): Set<RejectionReason> {
            val clip = clip(*items)
            return policy.reasons(intent { `when`(it.clipData).thenReturn(clip) })
        }
        assertEquals(setOf(UNKNOWN_EXTRA), check(policy(), item(text = "a")))
        assertEquals(emptySet(), check(policy, item(uri = "content://other/1", text = "abc")))
        assertEquals(setOf(HOST), check(policy, item(uri = "content://my.files/1")))
        assertEquals(setOf(INVALID_EXTRA), check(policy, item(text = "abcd")))
        assertEquals(setOf(INVALID_EXTRA), check(policy, item(intent = mock(Intent::class.java))))
        assertEquals(setOf(INVALID_EXTRA), check(policy, item(), item()))
    }

    private fun component(
        packageName: String,
        className: String,
    ) = mock(ComponentName::class.java).also {
        `when`(it.packageName).thenReturn(packageName)
        `when`(it.className).thenReturn(className)
    }

    private fun resolveTo(
        packageName: String,
        name: String,
        exported: Boolean,
    ) {
        val found = mock(ResolveInfo::class.java)
        found.activityInfo =
            mock(ActivityInfo::class.java).also {
                it.packageName = packageName
                it.name = name
                it.exported = exported
            }
        `when`(packages.resolveActivity(any(), anyInt())).thenReturn(found)
    }

    @Test
    fun `only a named and exported target is started`() {
        val own = component("my.app", "Public")
        val hidden = component("my.app", "Hidden")
        val policy = policy(extras = mapOf("id" to ExtraRule.int(1..9)), removeUnknownExtras = true)
        mockConstruction(Intent::class.java).use { copies ->
            fun forward(
                intent: Intent = intent(extras = mapOf("id" to 1, "x" to 2)),
            ) = policy.forward(context, intent, setOf(own, hidden))

            // Nothing can open it.
            assertEquals(setOf(COMPONENT), forward().decision.reasons)

            resolveTo("my.app", "Public", exported = true)
            val allowed = forward()
            assertEquals(emptySet(), allowed.decision.reasons)
            assertSame(copies.constructed().last(), allowed.intent)
            verify(allowed.intent!!).component = own
            verify(allowed.intent).putExtra("id", 1)
            verify(allowed.intent, never()).putExtra("x", 2)
            verify(allowed.intent, never()).addFlags(anyInt())

            for ((packageName, name, exported) in listOf(
                Triple("my.app", "Hidden", false),
                Triple("my.app", "Other", true),
                Triple("other.app", "Public", true),
            )) {
                resolveTo(packageName, name, exported)
                val rejected = forward()
                assertEquals(setOf(COMPONENT), rejected.decision.reasons)
                assertNull(rejected.intent)
            }

            resolveTo("my.app", "Public", exported = true)
            val grant = forward(intent { `when`(it.flags).thenReturn(1) })
            assertEquals(setOf(URI_PERMISSION), grant.decision.reasons)
            assertNull(grant.intent)
        }
    }
}
