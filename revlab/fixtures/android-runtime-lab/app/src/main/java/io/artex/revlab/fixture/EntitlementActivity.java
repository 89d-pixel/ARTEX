package io.artex.revlab.fixture;
import android.os.Bundle;
import android.widget.TextView;
public final class EntitlementActivity extends FixtureActivity {
    TextView status, branch, generation;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        status = text(R.id.fixture_state, ""); branch = text(R.id.fixture_branch, ""); generation = text(R.id.fixture_generation, "");
        button(R.id.fixture_sign_in, "Simulate local sign in", () -> { FixtureState.signIn(); refresh(); });
        button(R.id.fixture_check, "Check local display", this::refresh);
        button(R.id.fixture_reset, "Reset", () -> { FixtureState.reset(FixtureState.DEFAULT_SEED); refresh(); });
        refresh();
    }
    void refresh() { status.setText(Boolean.toString(FixtureEntitlement.currentState())); branch.setText(Integer.toString(FixtureBranch.resultCode(1))); generation.setText(Long.toString(FixtureState.generation())); }
}
