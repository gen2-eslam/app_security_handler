package com.appsecurity.app_security_handler.threats

import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.GLES20

/** Asks the graphics driver for its name. */
internal object GraphicsProbe {
    /**
     * Such as "Adreno (TM) 740", or empty if there is no answer.
     *
     * Not for the main thread: it takes a moment, and that thread can have its own
     * connection to the driver.
     */
    fun renderer(): String {
        val display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
        val version = IntArray(2)
        if (!EGL14.eglInitialize(display, version, 0, version, 1)) return ""
        val configs = arrayOfNulls<EGLConfig>(1)
        val count = IntArray(1)
        val wanted =
            intArrayOf(
                EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                EGL14.EGL_SURFACE_TYPE, EGL14.EGL_PBUFFER_BIT, EGL14.EGL_NONE,
            )
        val isFound = EGL14.eglChooseConfig(display, wanted, 0, configs, 0, 1, count, 0)
        if (!isFound || count[0] == 0) return ""
        val context =
            EGL14.eglCreateContext(
                display, configs[0], EGL14.EGL_NO_CONTEXT,
                intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE), 0,
            )
        val surface =
            EGL14.eglCreatePbufferSurface(
                display, configs[0],
                intArrayOf(EGL14.EGL_WIDTH, 1, EGL14.EGL_HEIGHT, 1, EGL14.EGL_NONE), 0,
            )
        return try {
            if (EGL14.eglMakeCurrent(display, surface, surface, context)) {
                GLES20.glGetString(GLES20.GL_RENDERER).orEmpty()
            } else {
                ""
            }
        } finally {
            EGL14.eglMakeCurrent(
                display, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT,
            )
            if (surface != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(display, surface)
            if (context != EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(display, context)
            EGL14.eglReleaseThread()
            // Not eglTerminate, because Flutter uses the same display.
        }
    }
}
