package io.artex.revlab.fixture;
public final class FixtureBranch {
    private FixtureBranch() {}
    public static int resultCode(int input) { return input == 1 && FixtureEntitlement.currentState() ? 200 : 403; }
}
