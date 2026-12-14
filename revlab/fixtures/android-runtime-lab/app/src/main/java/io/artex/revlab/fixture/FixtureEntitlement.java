package io.artex.revlab.fixture;
public final class FixtureEntitlement {
    private FixtureEntitlement() {}
    public static boolean currentState() {
        synchronized (FixtureState.class) { return FixtureState.mockSignedIn && FixtureState.localEntitlement; }
    }
}
