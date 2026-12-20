package org.foctet.nan.demo;

import android.Manifest.permission;
import android.app.Activity;
import android.app.AlertDialog;
import android.util.Base64;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.function.Consumer;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.*;
import org.foctet.nan.FoctetNan;

public final class MainActivity extends Activity {
    static { System.loadLibrary("nan_mobile"); }
    private static native String pin();
    private static native boolean offline();
    private static native void discovery(boolean subscriber);
    static native String status();
    private static native void start(String peer, boolean subscriber, boolean extended);
    static native void cancel();

    private TextView local, result;
    private EditText peer;
    private Switch subscriber;
    private CheckBox extended;
    private LinearLayout form;
    private FoctetNan host;
    private TextView capabilities, invite;
    private EditText secret;
    private Spinner mode;
    private String generated, displayPin;
    private AlertDialog prompt;
    private static final int FLAGS = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;
    private final SecureRandom random = new SecureRandom();
    static native boolean running();

    private final Runnable expire = this::clearSecrets;
    private void clearSecrets() {
        invite.removeCallbacks(expire);
        generated = displayPin = null;
        secret.setText("");
        invite.setText("");
        host.clear();
        if (prompt != null) prompt.dismiss();
        prompt = null;
    }

    private void generate() {
        if (running() || subscriber.isChecked()) return;
        clearSecrets();
        int choice = mode.getSelectedItemPosition();
        if (choice != 0) {
            int bits = host.probe();
            if (bits < 0) { toast("Check permissions and Wi-Fi Aware availability."); return; }
            if ((bits & 4) == 0) { capabilities.setText(R.string.no_pairing); return; }
        }
        if (choice != 2) {
            byte[] bytes = new byte[24];
            random.nextBytes(bytes);
            generated = invitation(bytes);
        }
        if (choice != 0) displayPin = String.format(Locale.ROOT, "%06d", random.nextInt(1000000));
        invite.setText(getString(R.string.invitation, generated == null ? "" : generated,
            displayPin == null ? "" : getString(R.string.pairing_pin, displayPin)));
        invite.postDelayed(expire, 120000);
    }

    // A six-byte checksum catches transcription mistakes. Only the publisher
    // generates keys. A matching checksum does not establish identity.
    private String invitation(byte[] randomBytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(randomBytes);
            byte[] invitation = java.util.Arrays.copyOf(randomBytes, 30);
            System.arraycopy(digest, 0, invitation, 24, 6);
            return Base64.encodeToString(invitation, FLAGS);
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(); }
    }

    private boolean consume(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_-]{40}") || value.substring(0,32).chars().distinct().count() < 12) return false;
        try {
            byte[] input = Base64.decode(value, FLAGS);
            if (!invitation(java.util.Arrays.copyOf(input, 24)).equals(value)) return false;
            String fingerprint = Base64.encodeToString(MessageDigest.getInstance("SHA-256")
                .digest(Base64.decode(value, FLAGS)), FLAGS);
            var seen = getSharedPreferences("used-invites", MODE_PRIVATE);
            return !seen.contains(fingerprint) && seen.edit().putBoolean(fingerprint, true).commit();
        } catch (java.security.NoSuchAlgorithmException e) { return false; }
    }

    private void askPin(Consumer<String> reply) {
        EditText input = new EditText(this);
        input.setSaveEnabled(false);
        input.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        prompt = new AlertDialog.Builder(this).setTitle("Publisher pairing PIN").setView(input)
            .setPositiveButton("Pair", (d, w) -> reply.accept(input.getText().toString()))
            .setNegativeButton("Deny", (d, w) -> reply.accept(null))
            .setOnCancelListener(d -> reply.accept(null)).show();
        prompt.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }
    private boolean wasRunning;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            boolean active = running();
            if (wasRunning && !active) {
                clearSecrets();
                local.setText("");
            }
            wasRunning = active;
            String text = status();
            if (!text.contentEquals(result.getText())) result.setText(text);
            result.postDelayed(this, 250);
        }
    };

    private TextView label(String value) {
        TextView text = new TextView(this);
        text.setText(value);
        text.setTextSize(16);
        text.setTextIsSelectable(true);
        form.addView(text);
        return text;
    }

    private void button(String title, Runnable action) {
        Button button = new Button(this);
        button.setText(title);
        button.setOnClickListener(view -> action.run());
        form.addView(button);
    }

    private void toast(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }

    private void reset() {
        String next = pin();
        if (!next.isEmpty()) {
            local.setText(next);
            peer.setText("");
        }
    }

    void checkDiscovery(boolean client) {
        if (running()) return;
        if (host.probe() < 0) { toast("Check permissions and Wi-Fi Aware availability."); return; }
        clearSecrets();
        // The registration test never selects peers or establishes a data path.
        byte[] key = new byte[24];
        random.nextBytes(key);
        host.prepare(invitation(key), false, null, null);
        discovery(client);
        wasRunning = true;
    }

    private void runTrial() {
        boolean client = subscriber.isChecked();
        if (running()) return;
        if (host.probe() == -2) { capabilities.setText(R.string.no_aware); return; }
        String[] needed = Build.VERSION.SDK_INT >= 33
            ? new String[] {permission.NEARBY_WIFI_DEVICES}
            : new String[] {permission.ACCESS_COARSE_LOCATION, permission.ACCESS_FINE_LOCATION};
        for (String name : needed) {
            if (checkSelfPermission(name) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(needed, 1);
                return;
            }
        }
        int choice = mode.getSelectedItemPosition();
        int bits = host.probe();
        if (bits < 0) { toast("Wi-Fi Aware unavailable (" + bits + ")"); return; }
        if (choice != 0 && (bits & 4) == 0) {
            capabilities.setText(R.string.no_pairing);
            return;
        }
        String remote = peer.getText().toString().trim();
        if (local.getText().length() != 64 || !remote.matches("[0-9A-Fa-f]{64}")
            || remote.equalsIgnoreCase(local.getText().toString())) {
            toast("Generate a fresh local pin and enter the other device's pin.");
            return;
        }
        String psk = choice == 2 ? null : client ? secret.getText().toString() : generated;
        if ((choice != 2 && !consume(psk)) || (!client && choice != 0 && displayPin == null)) {
            toast("Generate and exchange a fresh one-time invitation.");
            return;
        }
        invite.removeCallbacks(expire);
        host.prepare(psk, choice != 0, displayPin, this::askPin);
        generated = displayPin = null;
        secret.setText("");
        start(peer.getText().toString(), client, extended.isChecked());
        wasRunning = true;
    }

    @Override public void onRequestPermissionsResult(int code, String[] names, int[] results) {
        super.onRequestPermissionsResult(code, names, results);
        boolean allowed = results.length > 0;
        for (int value : results) allowed &= value == PackageManager.PERMISSION_GRANTED;
        Toast.makeText(this, allowed ? "Granted. Tap Start again." : "Wi-Fi Aware permissions denied.",
            Toast.LENGTH_LONG).show();
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        ScrollView scroll = new ScrollView(this);
        form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(16 * getResources().getDisplayMetrics().density);
        form.setPadding(pad, pad, pad, pad);
        scroll.addView(form);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            view.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(scroll);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        host = new FoctetNan(this);
        host.install();
        label("Foctet NAN").setTextSize(24);
        label("This device's public pin");
        local = label("");
        local.setTypeface(Typeface.MONOSPACE);
        button("New pin", this::reset);
        peer = new EditText(this);
        peer.setSaveEnabled(false);
        peer.setHint("Verified peer pin (64 hex digits)");
        peer.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        form.addView(peer);
        subscriber = new Switch(this);
        subscriber.setText(R.string.subscriber);
        subscriber.setChecked(true);
        form.addView(subscriber);
        extended = new CheckBox(this);
        extended.setText(R.string.extended);
        form.addView(extended);
        subscriber.setOnCheckedChangeListener((view, checked) -> {
            subscriber.setText(checked ? R.string.subscriber : R.string.publisher);
            extended.setEnabled(checked);
        });
        mode = new Spinner(this);
        mode.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item,
            new String[]{"Android PSK", "Android pairing + PSK (37+)", "Apple pairing probe (37+)"}));
        form.addView(mode);
        button("Publisher — new one-time invitation", this::generate);
        invite = label("");
        invite.setTextIsSelectable(false);
        secret = new EditText(this);
        secret.setSaveEnabled(false);
        secret.setImportantForAutofill(EditText.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        secret.setHint("Subscriber — enter 40-character invitation");
        secret.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        form.addView(secret);
        button("Start / request permission", this::runTrial);
        button("Cancel", () -> { cancel(); clearSecrets(); local.setText(""); });
        result = label("");
        result.setTypeface(Typeface.MONOSPACE);
        capabilities = label("");
        button("Test discovery for selected role", () -> checkDiscovery(subscriber.isChecked()));
        button("Local test (no radio)", () -> {
            if (running()) return;
            if (offline()) {
                clearSecrets();
                wasRunning = true;
            } else toast("Rebuild nan_mobile with native,test-util.");
        });
        button("Check Wi-Fi Aware", () -> {
            int bits = host.probe();
            if (bits == -2) { capabilities.setText(R.string.no_aware); return; }
            capabilities.setText(bits < 0 ? "Unavailable (code " + bits + ")" :
                "Publish " + ((bits & 1) != 0) + " / Subscribe " + ((bits & 2) != 0) + " / Pair " + ((bits & 4) != 0) + " / PSK " + ((bits & 8) != 0));
        });
    }

    @Override protected void onStart() {
        super.onStart();
        refresh.run();
    }

    @Override protected void onStop() {
        result.removeCallbacks(refresh);
        cancel();
        clearSecrets();
        local.setText("");
        peer.setText("");
        super.onStop();
    }
}
