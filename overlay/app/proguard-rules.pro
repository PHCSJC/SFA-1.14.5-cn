/**
 * ProGuard rules for the bundled rule-set feature and the gomobile bridge.
 *
 * Why this file exists at all
 * ---------------------------
 * Upstream SFA's app/proguard-rules.pro only keeps a treesitter class. The
 * release build type has `isMinifyEnabled = true`, so R8 would rename the
 * gomobile-generated bridge - and that bridge is bound to Go by C symbol
 * names baked into libbox.so at build time:
 *
 *     Java_go_Seq_init
 *     Java_io_nekohasekai_libbox_Libbox_<method>
 *
 * Renaming `go.Seq`, `io.nekohasekai.libbox.*` or their native methods makes
 * the lookup fail at runtime with UnsatisfiedLinkError, which on this app
 * surfaces as "create service" failing with no useful message (the same
 * symptom class as a missing rule-set, which is why it must be ruled out).
 *
 * Verified surface: `javap -p go/Seq.class` on libbox.aar shows
 *     private static native void init();
 *     static native void setContext(java.lang.Object);
 *     public static native void incGoRef(int, go.Seq$GoObject);
 *     public static native void destroyRef(int);
 *
 * The debug build never hit this because it does not minify.
 */

# --- gomobile / gomobile-bind bridge -------------------------------------
# Keep the package namespace and every native method, so JNI symbol lookup
# by exact name keeps working.
-keep class go.** { *; }
-keep class io.nekohasekai.libbox.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}

# gomobile objects are tracked through handles, but the interfaces they
# implement are used as Java proxies from Go.
-keep interface go.Seq$Proxy { *; }
-keep class * implements go.Seq$Proxy { *; }

# --- app classes referenced from JNI or by reflection --------------------
# PlatformInterfaceWrapper is handed to libbox as a Java object and its
# methods are invoked from Go through the go.Seq handle table.
-keep class io.nekohasekai.sfa.bg.PlatformInterfaceWrapper { *; }

# --- keep enough metadata to diagnose release-only failures -------------
# Without these, a release crash reports "a.a.a()" instead of a real frame.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# --- upstream rules that must survive the overlay copy -------------------
# The overlay replaces upstream's app/proguard-rules.pro wholesale, so any
# rule it carries has to be repeated here or it is silently lost.
-keep class com.itsaky.androidide.treesitter.** { *; }
