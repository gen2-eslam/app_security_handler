# native_probe.cpp registers these functions by name.
-keepclasseswithmembernames,includedescriptorclasses class com.appsecurity.app_security_handler.threats.NativeProbe {
    native <methods>;
}
