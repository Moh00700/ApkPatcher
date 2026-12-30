# Release builds currently run without shrinking (isMinifyEnabled = false
# in app/build.gradle.kts), so these rules are inert today. They are kept
# ready for the day shrinking is enabled: reflection-based access in
# dexlib2 must survive obfuscation, as must the kotlinx.serialization
# model classes whose field names are the JSON keys in saved scan
# history and session snapshots.
-keep class org.jf.dexlib2.** { *; }

# Serialization model classes: field names and enum constant names are the
# JSON keys in saved scan history/session snapshots, so neither may be
# obfuscated or stripped.
# The $* rules cover nested enums/data classes (AnalysisResult.Type,
# AppProfile.Engine, EngineWorkflow.EngineFile, TamperRisk.Kind/Severity).
-keep class com.apkpatcher.analyzer.AnalysisResult { *; }
-keep class com.apkpatcher.analyzer.AnalysisResult$* { *; }
-keep class com.apkpatcher.analyzer.AppInfo { *; }
-keep class com.apkpatcher.analyzer.AppProfile { *; }
-keep class com.apkpatcher.analyzer.AppProfile$* { *; }
-keep class com.apkpatcher.analyzer.EngineWorkflow { *; }
-keep class com.apkpatcher.analyzer.EngineWorkflow$* { *; }
-keep class com.apkpatcher.analyzer.TamperRisk { *; }
-keep class com.apkpatcher.analyzer.TamperRisk$* { *; }

# Room entity backing the scan-history table.
-keep class com.apkpatcher.data.local.ScanRecord { *; }

-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*
