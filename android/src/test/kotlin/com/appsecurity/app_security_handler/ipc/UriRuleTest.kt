package com.appsecurity.app_security_handler.ipc

import android.net.Uri
import com.appsecurity.app_security_handler.ipc.RejectionReason.HOST
import com.appsecurity.app_security_handler.ipc.RejectionReason.MALFORMED
import com.appsecurity.app_security_handler.ipc.RejectionReason.PATH
import com.appsecurity.app_security_handler.ipc.RejectionReason.PORT
import com.appsecurity.app_security_handler.ipc.RejectionReason.SCHEME
import com.appsecurity.app_security_handler.ipc.RejectionReason.TOO_LONG
import com.appsecurity.app_security_handler.ipc.RejectionReason.USER_INFO
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import kotlin.test.Test
import kotlin.test.assertEquals

internal class UriRuleTest {
    private fun check(
        text: String,
        vararg rules: UriRule = arrayOf(UriRule("https", "shop.test", "/pay")),
    ) = UriRule.check(text, rules.toList()) { it == "my.app.files" }

    @Test
    fun `only the named scheme, host, port and folder are allowed`() {
        assertEquals(emptySet(), check("https://shop.test/pay"))
        assertEquals(emptySet(), check("HTTPS://Shop.Test/pay/1?a=b#c"))
        assertEquals(setOf(SCHEME), check("http://shop.test/pay"))
        assertEquals(setOf(SCHEME), check("javascript:alert(1)"))
        assertEquals(setOf(HOST), check("https://shop.test.evil.test/pay"))
        assertEquals(setOf(HOST), check("https://evil-shop.test/pay"))
        assertEquals(setOf(HOST), check("https://shop.test./pay"))
        assertEquals(setOf(HOST, PATH), check("https:pay"))
        assertEquals(setOf(PORT), check("https://shop.test:8443/pay"))
        assertEquals(setOf(PATH), check("https://shop.test/payments"))
        assertEquals(setOf(PATH), check("https://shop.test/"))
        assertEquals(setOf(PATH), check("https://shop.test/pay%2Fadmin"))
        assertEquals(setOf(SCHEME), check("https://shop.test/pay", rules = emptyArray()))
        assertEquals(
            emptySet(),
            check("https://shop.test:8443/", UriRule("https", "shop.test", port = 8443)),
        )
    }

    @Test
    fun `an address that hides where it leads is rejected`() {
        assertEquals(setOf(USER_INFO), check("https://shop.test@evil.test/pay"))
        assertEquals(setOf(PATH), check("https://shop.test/pay/../admin"))
        assertEquals(setOf(PATH), check("https://shop.test/pay/%2e%2e/admin"))
        assertEquals(setOf(PATH), check("https://shop.test/pay/..%2Fadmin"))
        assertEquals(setOf(PATH), check("https://shop.test/pay/..%5Cadmin"))
        assertEquals(setOf(PATH), check("https://shop.test/pay/%00"))
        assertEquals(setOf(MALFORMED), check("https://evil.test\\@shop.test/pay"))
        assertEquals(setOf(MALFORMED), check("https://shop.test/pay x"))
        assertEquals(setOf(MALFORMED), check("https://shop.test/%zz"))
        assertEquals(setOf(MALFORMED), check("/pay"))
        assertEquals(setOf(MALFORMED), check(""))
        assertEquals(setOf(TOO_LONG), check("https://shop.test/pay/" + "a".repeat(2048)))
    }

    @Test
    fun `an address without a host needs a rule without one`() {
        assertEquals(emptySet(), check("tel:+123", UriRule("tel", null)))
        assertEquals(setOf(HOST), check("tel://evil.test", UriRule("tel", null)))
    }

    @Test
    fun `a shared file must not be one of this app`() {
        val rule = UriRule.contentOfOtherApps()
        assertEquals(emptySet(), check("content://other_app.files/a/primary%3ADCIM%2F1.jpg", rule))
        assertEquals(setOf(HOST), check("content://my.app.files/a", rule))
        // With the number of a user in front.
        assertEquals(setOf(USER_INFO), check("content://0@my.app.files/a", rule))
        // Android decodes the name before it opens the file.
        assertEquals(setOf(MALFORMED), check("content://my%2Eapp.files/a", rule))
        assertEquals(setOf(MALFORMED), check("content://0%40my.app.files/a", rule))
        assertEquals(setOf(HOST), check("content:my.app.files", rule))
        assertEquals(setOf(SCHEME), check("file:///data/data/my.app/secret", rule))
    }

    @Test
    fun `an address whose parts do not match its text is rejected`() {
        fun uri(
            authority: String?,
            path: String = "/pay",
        ) = mock(Uri::class.java).also {
            `when`(it.toString()).thenReturn("https://shop.test/pay")
            `when`(it.scheme).thenReturn("https")
            `when`(it.encodedAuthority).thenReturn(authority)
            `when`(it.encodedPath).thenReturn(path)
        }
        val rules = listOf(UriRule("https", "shop.test"))
        assertEquals(emptySet(), UriRule.check(uri("shop.test"), rules) { false })
        assertEquals(setOf(MALFORMED), UriRule.check(uri("evil.test"), rules) { false })
        assertEquals(setOf(MALFORMED), UriRule.check(uri("shop.test", "/x"), rules) { false })
    }
}
