package io.artex.revlab.fixture;
import android.os.Bundle;
public final class DiagnosticsActivity extends FixtureActivity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        text(R.id.fixture_state, BuildConfig.APPLICATION_ID + " " + BuildConfig.VERSION_NAME + " code=" + BuildConfig.VERSION_CODE + " debug=" + BuildConfig.DEBUG + " pid=" + android.os.Process.myPid() + " uid=" + android.os.Process.myUid() + " abi=" + android.os.Build.SUPPORTED_ABIS[0] + " " + FixtureState.diagnostics());
    }
}
