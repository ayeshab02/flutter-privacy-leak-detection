public class NoStrictGlassWing {
  public static void main(String[] args) throws Exception {
    // same idea as NoStrictFlowDroid: log resources.arsc format violations instead of aborting
    Class.forName("soot.jimple.infoflow.android.resources.ARSCFileParser").getField("STRICT_MODE").setBoolean(null, false);
    System.out.println("[NoStrictGlassWing] ARSCFileParser.STRICT_MODE = false (parser classes from FlowDroid 2.13)");
    org.flowdroid.Main.main(args);
  }
}
