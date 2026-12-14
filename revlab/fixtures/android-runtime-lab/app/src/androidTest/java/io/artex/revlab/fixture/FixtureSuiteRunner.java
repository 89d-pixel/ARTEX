package io.artex.revlab.fixture;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;

/** Only the built-in suite can run. No class or method names are accepted from adb. */
public final class FixtureSuiteRunner extends Instrumentation {
    private interface Check { void run(FixtureInstrumentation fixture); }
    private String current;
    private int passed;

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    private void runCase(String id, Check check) {
        current = id;
        Bundle status = new Bundle();
        status.putString("case_id", id);
        sendStatus(1, status);
        try (FixtureInstrumentation fixture = new FixtureInstrumentation(this, id)) {
            check.run(fixture);
        }
        passed++;
        status.putString("verdict", "passed");
        sendStatus(0, status);
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        int code = Activity.RESULT_CANCELED;
        try {
            runCase("testBaselineEntitlement", FixtureInstrumentation::testBaselineEntitlement);
            runCase("testAuthenticatedEntitlement", FixtureInstrumentation::testAuthenticatedEntitlement);
            runCase("testScoreSequence", FixtureInstrumentation::testScoreSequence);
            runCase("testResetRestoresLocalState", FixtureInstrumentation::testResetRestoresLocalState);
            if (passed != 4) throw new AssertionError("Incomplete suite");
            result.putString("verdict", "passed");
            code = Activity.RESULT_OK;
        } catch (AssertionError | RuntimeException | LinkageError failure) {
            String message = failure.toString().replace('\n', ' ').replace('\r', ' ');
            result.putString("failed_case", current);
            result.putString("failure", message.substring(0, Math.min(message.length(), 512)));
            result.putString("verdict", "failed");
            sendStatus(-2, result);
        }
        result.putInt("passed", passed);
        finish(code, result);
    }
}
