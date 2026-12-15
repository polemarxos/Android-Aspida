# The Go engine calls Native.uidOf and implements its external methods: keep the names.
-keep class com.polemarxos.aspida.engine.Native { *; }
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
