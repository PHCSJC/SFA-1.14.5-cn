# ProGuard rules for the bundled rule-set feature and the gomobile bridge.
#
# NOTE ON COMMENTS: this file uses ONLY `#` line comments. R8 rejects C-style
# block comments in a rules file with
#     R8: Expected char '-' at proguard-rules.pro:1:1
# which fails :app:minifyOtherReleaseWithR8. Upstream's file is `#`-only for
# the same reason.
#
# WHY THESE RULES EXIST
# ---------------------
# Upstream SFA's app/proguard-rules.pro keeps only a treesitter class, and the
# release build type has `isMinifyEnabled = true`. R8 would therefore rename
# the gomobile-generated bridge, whose Java names are baked into libbox.so as
# C symbols at build time:
#
#     Java_go_Seq_init
#     Java_io_nekohasekai_libbox_Libbox_<method>
#
# Renaming them makes the lookup fail at runtime with UnsatisfiedLinkError.
# On this app that surfaces as "create service" failing with no useful
# message - the same symptom class as a missing rule-set, which is why it has
# to be ruled out up front.
#
# Verified surface, `javap -p go/Seq.class` on libbox.aar:
#     private static native void init();
#     static native void setContext(java.lang.Object);
#     public static native void incGoRef(int, go.Seq$GoObject);
#     public static native void destroyRef(int);
#
# The debug build never hit this because it does not minify.

# gomobile / gomobile-bind bridge: keep namespace and every native method so
# JNI lookup by exact name keeps working.
-keep class go.** { *; }
-keep class io.nekohasekai.libbox.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}

# gomobile objects travel through handles, but the interfaces they implement
# are used as Java proxies from Go.
-keep interface go.Seq$Proxy { *; }
-keep class * implements go.Seq$Proxy { *; }

# App classes reached from Go: PlatformInterfaceWrapper is handed to libbox
# as a Java object and its methods are invoked through the go.Seq handle
# table.
-keep class io.nekohasekai.sfa.bg.PlatformInterfaceWrapper { *; }

# Keep enough metadata to diagnose release-only failures; without these a
# crash reports "a.a.a()" instead of a real frame.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Upstream rule that must survive the overlay copy: the overlay replaces
# upstream's app/proguard-rules.pro wholesale, so anything it carried has to
# be repeated here or it is silently lost.
-keep class com.itsaky.androidide.treesitter.** { *; }
