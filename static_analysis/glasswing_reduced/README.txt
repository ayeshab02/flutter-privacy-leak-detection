GlassWing (ASE 2025) on the 14 benchmark apps - REDUCED MODE
Run 6 December 2026, ~02:30, in Claude's Linux workspace (Ubuntu 24.04, OpenJDK 21), not on the laptop.

Why reduced: GlassWing's coreir_processor (converts Blutter output into "CoreIR" Dart code for the analysis)
is published only as a macOS arm64 (Apple chip) binary. Without its output, GlassWing exits.

What was done to make the rest run:
 1. fake_coreir.sh stands in for coreir_processor and writes ONE EMPTY CoreIR file, so GlassWing continues
    with its Java-side additions (Flutter plugin / MethodChannel / FlutterActivity entry points) but with
    NO Dart-derived code. This is NOT GlassWing's full analysis.
 2. GlassWing's built-in FlowDroid aborts on the apps' resources.arsc ("res1 was not zero"), like FlowDroid
    Configuration A. NoStrictGlassWing.java puts FlowDroid 2.13's ARSCFileParser first on the classpath and sets
    STRICT_MODE = false (same fix as Configuration B), then calls org.flowdroid.Main.
 3. The jar has a hard-coded path /Users/syc/Library/Android/sdk/platforms/android-30/android.jar; android-30
    from Tools\android-platforms was copied to that path.
 Config: preprocessorType core, dataFlowTimeout 300, callbackAnalysisTimeout 120, pathReconstructionTimeout 60,
 GlassWing's own SourcesAndSinks.txt (same size as FlowDroid's full list), Blutter output from official Blutter 4a60ac6.

Command per app:
 java -Xmx4g -cp patch:Glasswing.jar NoStrictGlassWing gw/<case>/cfg.yaml

Result: all 14 completed (9-11 s each); InfoFlow Results Count = 0 for every app; MethodChannels found = 0 in every
app (R8 renames Flutter's MethodChannel classes in release builds, and GlassWing looks them up by name);
19 EventChannels reported for B04/B04o. Verdict on the benchmark: TP 0, FN 12, FP 0, TN 2.
