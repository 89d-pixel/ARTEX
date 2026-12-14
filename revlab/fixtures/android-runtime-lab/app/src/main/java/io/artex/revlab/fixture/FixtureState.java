package io.artex.revlab.fixture;

public final class FixtureState {
    public static final long DEFAULT_SEED = 73021L;
    static boolean mockSignedIn;
    static boolean localEntitlement;
    static int score;
    static int eventSeq;
    static long seed = DEFAULT_SEED;
    static long resetGeneration;
    private FixtureState() {}
    public static synchronized void reset(long nextSeed) {
        seed = nextSeed;
        mockSignedIn = false;
        localEntitlement = false;
        score = 0;
        eventSeq = 0;
        resetGeneration++;
    }
    public static synchronized void signIn() { mockSignedIn = true; localEntitlement = true; }
    public static synchronized int score() { return score; }
    public static synchronized int eventSeq() { return eventSeq; }
    public static synchronized long generation() { return resetGeneration; }
    public static synchronized String diagnostics() {
        return "seed=" + seed + ";reset_generation=" + resetGeneration + ";signed_in=" + mockSignedIn
            + ";entitlement=" + localEntitlement + ";score=" + score + ";event_seq=" + eventSeq;
    }
}
