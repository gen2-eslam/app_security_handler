package com.appsecurity.app_security_handler.integrity

import com.google.android.gms.tasks.OnFailureListener
import com.google.android.gms.tasks.OnSuccessListener
import com.google.android.gms.tasks.Task
import com.google.android.play.core.integrity.StandardIntegrityException
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals

internal class PlayIntegrityTest {
    private var prepared = mutableListOf<Long>()
    private val hashes = mutableListOf<String>()
    private val answers = ArrayDeque<Task<String>>()
    private var prepareError: Exception? = null
    private val proofs = mutableListOf<Map<String, Any>>()
    private val errors = mutableListOf<Exception>()

    /** Real tasks need Android's main thread. */
    @Suppress("UNCHECKED_CAST")
    private fun <T> done(
        value: T?,
        error: Exception? = null,
    ): Task<T> {
        val task = mock(Task::class.java) as Task<T>
        `when`(task.addOnSuccessListener(any<OnSuccessListener<in T>>())).thenAnswer {
            if (error == null) it.getArgument<OnSuccessListener<T>>(0).onSuccess(value as T)
            task
        }
        `when`(task.addOnFailureListener(any())).thenAnswer {
            if (error != null) it.getArgument<OnFailureListener>(0).onFailure(error)
            task
        }
        return task
    }

    private fun failure(code: Int): StandardIntegrityException =
        mock(StandardIntegrityException::class.java).also { `when`(it.errorCode).thenReturn(code) }

    private fun integrity(sdkInt: Int = 33) =
        PlayIntegrity(
            prepare = { project ->
                prepared += project
                val source: TokenSource = { hash ->
                    hashes += hash
                    answers.removeFirst()
                }
                done(source, prepareError)
            },
            sdkInt = sdkInt,
            encode = Base64.getEncoder()::encodeToString,
        )

    private fun PlayIntegrity.ask(project: Long = 1) =
        request(project, "abc", proofs::add, errors::add)

    @Test
    fun `asks for a token with the hash of the challenge`() {
        answers.add(done<String>("token"))
        integrity().ask()
        // The SHA-256 of abc.
        assertEquals(listOf("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="), hashes)
        assertEquals(
            mapOf<String, Any>(
                "type" to "playIntegrity",
                "token" to "token",
                "provesBootloader" to true,
            ),
            proofs.single(),
        )
    }

    @Test
    fun `an old Android does not prove its bootloader`() {
        answers.add(done<String>("token"))
        integrity(sdkInt = 32).ask()
        assertEquals(false, proofs.single()["provesBootloader"])
    }

    @Test
    fun `prepares once for each project`() {
        repeat(3) { answers.add(done<String>("token")) }
        val integrity = integrity()
        integrity.ask()
        integrity.ask()
        assertEquals(listOf(1L), prepared)
        integrity.ask(project = 2)
        assertEquals(listOf(1L, 2L), prepared)
    }

    @Test
    fun `prepares again, once, when the provider expired`() {
        val integrity = integrity()
        answers.add(done<String>("first"))
        integrity.ask()
        answers.add(done<String>(null, failure(-19)))
        answers.add(done<String>("second"))
        integrity.ask()
        assertEquals(listOf<Any?>("first", "second"), proofs.map { it["token"] })
        answers.add(done<String>(null, failure(-19)))
        answers.add(done<String>(null, failure(-19)))
        integrity.ask()
        assertEquals(1, errors.size)
        assertEquals(3, prepared.size)
    }

    @Test
    fun `reports other errors`() {
        answers.add(done<String>(null, failure(-3)))
        integrity().ask()
        prepareError = failure(-16)
        integrity().ask()
        assertEquals(listOf(-3, -16), errors.map { (it as StandardIntegrityException).errorCode })
        assertEquals(0, proofs.size)
    }

    @Test
    fun `tells which error it was`() {
        val quota = failure(-8)
        `when`(quota.isRemediable).thenReturn(false)
        assertEquals(
            mapOf<String, Any>("errorCode" to -8, "isRemediable" to false),
            PlayIntegrity.detailsOf(quota),
        )
        assertEquals(null, PlayIntegrity.detailsOf(IllegalStateException()))
    }
}
