package io.artex.revlab.fixture;
import android.app.Activity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
abstract class FixtureActivity extends Activity {
    LinearLayout layout;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 24, 24, 24);
        setContentView(layout);
    }
    TextView text(int id, String value) { TextView view = new TextView(this); view.setId(id); view.setText(value); layout.addView(view); return view; }
    void button(int id, String label, Runnable action) { Button button = new Button(this); button.setId(id); button.setText(label); button.setOnClickListener(v -> action.run()); layout.addView(button); }
}
