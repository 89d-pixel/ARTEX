package io.artex.revlab.fixture;
public final class FixtureNative {
    static { System.loadLibrary("fixturelogic"); }
    private FixtureNative() {}
    public static native int scoreDelta(int event);
}
