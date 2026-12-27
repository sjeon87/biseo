# Keep kotlinx.serialization & Room classes intact if minify is enabled later
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.biseo.companion.protocol.**$$serializer { *; }
-keepclassmembers class com.biseo.companion.protocol.** {
    *** Companion;
}
