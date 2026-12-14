package io.artex.revlab.fixture;
import android.content.Intent;
import android.os.Bundle;
public final class MainActivity extends FixtureActivity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        text(R.id.fixture_state, "Local deterministic fixture. No external accounts or network.");
        button(R.id.open_entitlement, "Entitlement display", () -> startActivity(new Intent(this, EntitlementActivity.class)));
        button(R.id.open_score, "Java / JNI score", () -> startActivity(new Intent(this, ScoreActivity.class)));
        button(R.id.open_diagnostics, "Diagnostics", () -> startActivity(new Intent(this, DiagnosticsActivity.class)));
        button(R.id.fixture_reset, "Reset", () -> FixtureState.reset(FixtureState.DEFAULT_SEED));
    }
}
