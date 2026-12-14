package io.artex.revlab.fixture;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Instrumentation;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import java.util.List;

public final class LiveScoreRunner extends Instrumentation {
    private static final String APP = "io.artex.revlab.fixture";
    private String step = "setup";

    // A transition can leave getRootInActiveWindow() empty on API 32.
    // Never search background windows or act on a non-fixture component.
    private AccessibilityNodeInfo focusedRoot() {
        AccessibilityNodeInfo root = getUiAutomation().getRootInActiveWindow();
        if (root != null) return root;
        for (AccessibilityWindowInfo window : getUiAutomation().getWindows()) {
            if (window.isFocused() && window.getType() == AccessibilityWindowInfo.TYPE_APPLICATION)
                return window.getRoot();
        }
        return null;
    }

    private static String bounded(String value) {
        if (value == null) return "unknown";
        return value.substring(0, Math.min(256, value.length())).replaceAll("[\\p{Cntrl}]", " ");
    }

    private static void summarize(AccessibilityNodeInfo node, StringBuilder out, int depth, int[] remaining) {
        if (node == null || depth > 10 || remaining[0]-- <= 0 || out.length() >= 1400
                || !APP.equals(String.valueOf(node.getPackageName()))) return;
        String id = node.getViewIdResourceName();
        if (id != null && id.startsWith(APP + ":id/")) {
            out.append(id.substring(APP.length() + 4)).append(':').append(node.getClassName())
                    .append(node.isVisibleToUser() ? ":visible" : ":hidden")
                    .append(node.isEnabled() ? ":enabled" : ":disabled")
                    .append(node.isClickable() ? ":click;" : ";");
        }
        for (int i = 0; i < node.getChildCount() && remaining[0] > 0; ++i)
            summarize(node.getChild(i), out, depth + 1, remaining);
    }

    private void diagnostics(Bundle result, Exception failure) {
        result.putString("failure", failure.getClass().getSimpleName());
        result.putString("message", bounded(failure.getMessage()));
        result.putString("step", step);
        result.putString("foreground", "unknown");
        result.putString("nodes", "unavailable");
        try {
            AccessibilityNodeInfo root = focusedRoot();
            if (root == null) return;
            result.putString("foreground", bounded(String.valueOf(root.getPackageName())));
            StringBuilder nodes = new StringBuilder();
            summarize(root, nodes, 0, new int[]{48});
            if (nodes.length() > 0) result.putString("nodes", nodes.toString());
        } catch (RuntimeException diagnosticFailure) {
            result.putString("nodes", diagnosticFailure.getClass().getSimpleName());
        }
    }

    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }

    private AccessibilityNodeInfo find(String id) {
        AccessibilityNodeInfo root = focusedRoot();
        if (root == null || !APP.equals(String.valueOf(root.getPackageName()))) return null;
        List<AccessibilityNodeInfo> hits = root.findAccessibilityNodeInfosByViewId(APP + ":id/" + id);
        if (hits.size() != 1) return null;
        AccessibilityNodeInfo hit = hits.get(0);
        return APP.equals(String.valueOf(hit.getPackageName())) && hit.isVisibleToUser() ? hit : null;
    }

    private AccessibilityNodeInfo await(String id) {
        step = "await:" + id;
        long end = SystemClock.uptimeMillis() + 1500;
        do {
            AccessibilityNodeInfo hit = find(id);
            if (hit != null) return hit;
            SystemClock.sleep(40);
        } while (SystemClock.uptimeMillis() < end);
        throw new IllegalStateException("no unique resource within 1500ms: " + id);
    }

    private void click(String id) throws java.util.concurrent.TimeoutException {
        AccessibilityNodeInfo node = await(id);
        step = "click:" + id;
        if (!node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) throw new IllegalStateException("click rejected: " + id);
        step = "idle:" + id;
        getUiAutomation().waitForIdle(120, 1500);
    }

    private long read(String id) {
        AccessibilityNodeInfo node = await(id);
        step = "read:" + id;
        return Long.parseLong(node.getText().toString());
    }

    private void prepareScore() throws java.util.concurrent.TimeoutException {
        step = "prepare_score";
        long end = SystemClock.uptimeMillis() + 1500;
        do {
            if (find("fixture_add") != null) return;
            AccessibilityNodeInfo open = find("open_score");
            if (open != null) {
                step = "click:open_score";
                if (!open.performAction(AccessibilityNodeInfo.ACTION_CLICK))
                    throw new IllegalStateException("click rejected: open_score");
                getUiAutomation().waitForIdle(120, 1500);
                await("fixture_add");
                return;
            }
            SystemClock.sleep(40);
        } while (SystemClock.uptimeMillis() < end);
        throw new IllegalStateException("score screen unavailable");
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        int code = 0;
        try {
            AccessibilityServiceInfo info = getUiAutomation().getServiceInfo();
            info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                    | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
            getUiAutomation().setServiceInfo(info);
            prepareScore();
            long prior = read("fixture_generation");
            click("fixture_reset");
            long generation = read("fixture_generation");
            long initial = read("fixture_score");
            long initialSeq = read("fixture_event_seq");
            step = "reset";
            if (generation != prior + 1 || initial != 0 || initialSeq != 0)
                throw new IllegalStateException("prior=" + prior + " generation=" + generation
                        + " score=" + initial + " seq=" + initialSeq);
            StringBuilder samples = new StringBuilder();
            for (int i = 0; i <= 3; ++i) {
                if (i != 0) click("fixture_add");
                long seq = read("fixture_event_seq");
                long score = read("fixture_score");
                long current = read("fixture_generation");
                step = "sequence:" + i;
                if (seq != i || current != generation)
                    throw new IllegalStateException("seq=" + seq + " expected=" + i + " generation=" + current
                            + " expected_generation=" + generation + " score=" + score);
                samples.append(i).append(':').append(score).append(';');
                result.putString("samples", samples.toString());
            }
            result.putString("generation", Long.toString(generation));
            code = -1;
        } catch (Exception failure) {
            diagnostics(result, failure);
        }
        finish(code, result);
    }
}
