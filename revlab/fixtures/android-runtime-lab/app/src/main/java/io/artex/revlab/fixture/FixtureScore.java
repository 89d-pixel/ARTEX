package io.artex.revlab.fixture;
public final class FixtureScore {
    private FixtureScore() {}
    public static int applyEvent(int event, int sequence) {
        synchronized (FixtureState.class) {
            if (sequence != FixtureState.eventSeq + 1) throw new IllegalArgumentException("event sequence mismatch");
            int next = Math.addExact(FixtureState.score, FixtureNative.scoreDelta(event));
            FixtureState.score = next;
            FixtureState.eventSeq = sequence;
            return next;
        }
    }
}
