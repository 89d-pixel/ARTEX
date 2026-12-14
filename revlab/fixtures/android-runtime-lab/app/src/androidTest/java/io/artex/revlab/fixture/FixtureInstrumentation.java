package io.artex.revlab.fixture;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;
import java.util.concurrent.atomic.AtomicReference;

final class FixtureInstrumentation implements AutoCloseable {
    private final Instrumentation runner;
    private final String caseId;
    private Activity activity;

    FixtureInstrumentation(Instrumentation runner, String caseId) {
        this.runner = runner;
        this.caseId = caseId;
        onMain(() -> FixtureState.reset(FixtureState.DEFAULT_SEED));
    }

    // Do not let an assertion escape on the main looper and kill the test process.
    private void onMain(Runnable work) {
        AtomicReference<Throwable> error = new AtomicReference<>();
        runner.runOnMainSync(() -> {
            try { work.run(); }
            catch (RuntimeException | AssertionError failure) { error.set(failure); }
        });
        if (error.get() != null) throw new AssertionError(error.get());
    }

    private void start(Class<? extends Activity> cls) {
        Intent intent = new Intent(runner.getTargetContext(), cls);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        activity = runner.startActivitySync(intent);
        if (!cls.isInstance(activity)) throw new AssertionError("Failed to open " + cls.getName());
    }

    private void click(int id) {
        onMain(() -> {
            View button = activity.findViewById(id);
            if (button == null || !button.performClick())
                throw new AssertionError("Click failed: " + activity.getResources().getResourceEntryName(id));
        });
        runner.waitForIdleSync();
    }

    private void expect(int id, String expected) {
        onMain(() -> {
            TextView view = activity.findViewById(id);
            String actual = view == null ? "<missing>" : view.getText().toString();
            if (!expected.equals(actual))
                throw new AssertionError(activity.getResources().getResourceEntryName(id)
                        + " expected=" + expected + " actual=" + actual);
        });
    }

    private void evidence(String step) {
        Bundle data = new Bundle();
        data.putString("case_id", caseId);
        data.putString("fixture_step", step);
        data.putString("fixture_state", FixtureState.diagnostics());
        data.putLong("reset_generation", FixtureState.generation());
        data.putInt("event_seq", FixtureState.eventSeq());
        runner.sendStatus(2, data);
    }

    void testBaselineEntitlement() {
        start(EntitlementActivity.class);
        click(R.id.fixture_check);
        expect(R.id.fixture_state, "false");
        expect(R.id.fixture_branch, "403");
        evidence("baseline_false");
    }

    void testAuthenticatedEntitlement() {
        start(EntitlementActivity.class);
        click(R.id.fixture_sign_in);
        click(R.id.fixture_check);
        expect(R.id.fixture_state, "true");
        expect(R.id.fixture_branch, "200");
        evidence("local_sign_in");
    }

    void testScoreSequence() {
        start(ScoreActivity.class);
        expect(R.id.fixture_score, "0");
        expect(R.id.fixture_event_seq, "0");
        evidence("score_initial");
        for (int i = 1; i <= 3; ++i) {
            click(R.id.fixture_add);
            expect(R.id.fixture_score, Integer.toString(i * 10));
            expect(R.id.fixture_event_seq, Integer.toString(i));
            evidence("add_" + i);
        }
    }

    void testResetRestoresLocalState() {
        start(ScoreActivity.class);
        click(R.id.fixture_add);
        expect(R.id.fixture_score, "10");
        expect(R.id.fixture_event_seq, "1");
        long prior = FixtureState.generation();
        click(R.id.fixture_reset);
        expect(R.id.fixture_score, "0");
        expect(R.id.fixture_event_seq, "0");
        if (FixtureState.generation() != prior + 1 || FixtureEntitlement.currentState())
            throw new AssertionError("Reset failed: " + FixtureState.diagnostics());
        evidence("reset_local_state");
    }

    @Override public void close() {
        onMain(() -> {
            try { if (activity != null) activity.finish(); }
            finally { FixtureState.reset(FixtureState.DEFAULT_SEED); }
        });
        runner.waitForIdleSync();
    }
}
