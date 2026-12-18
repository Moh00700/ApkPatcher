# Release builds currently run without shrinking (isMinifyEnabled = false).
# Keep these rules in place so reflection-based access in dexlib2, Okio, and
# Gson survives if shrinking is enabled later.
-keep class org.jf.dexlib2.** { *; }
-keep class okio.** { *; }
-keep class com.google.gson.** { *; }
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*
