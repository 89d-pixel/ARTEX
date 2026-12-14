package io.artex.revlab.fixture;
import android.os.Bundle;
import android.widget.TextView;
public final class ScoreActivity extends FixtureActivity {
    TextView score, sequence, generation;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        score = text(R.id.fixture_score, ""); sequence = text(R.id.fixture_event_seq, ""); generation = text(R.id.fixture_generation, "");
        button(R.id.fixture_add, "Add 10 through JNI", () -> { FixtureScore.applyEvent(1, FixtureState.eventSeq() + 1); refresh(); });
        button(R.id.fixture_reset, "Reset", () -> { FixtureState.reset(FixtureState.DEFAULT_SEED); refresh(); });
        refresh();
    }
    void refresh() {
        score.setText(Integer.toString(FixtureState.score()));
        sequence.setText(Integer.toString(FixtureState.eventSeq()));
        generation.setText(Long.toString(FixtureState.generation()));
        android.util.Log.i("RevLabFixture", "score=" + score.getText() + " seq=" + sequence.getText() + " generation=" + generation.getText());
    }
}
