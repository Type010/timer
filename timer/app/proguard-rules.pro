# Shizuku is invoked through reflection; keep its classes untouched.
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.** { *; }
-dontwarn rikka.shizuku.**

# Release obfuscation.
-allowaccessmodification
-repackageclasses 'z'
-overloadaggressively
-renamesourcefileattribute SourceFile
-obfuscationdictionary obfuscation-dictionary.txt
-classobfuscationdictionary obfuscation-dictionary.txt
