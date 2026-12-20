"""Drive two explicitly trusted USB devices running the signed Debug NANCheck host."""

import argparse
import json
import re
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

APP = "org.foctet.nan.demo"
ROLES = ("publisher", "subscriber")


def device(*args, optional=False):
    result = subprocess.run(
        ["xcrun", "devicectl", *args],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=30,
    )
    if result.returncode and not optional:
        raise SystemExit(f"Device command {' '.join(args[:3])} failed. Check USB, unlock state and installation.")
    return result.returncode == 0


def run(options, folder):
    inventory = folder / "devices.json"
    device("list", "devices", "-j", inventory)
    wired = {
        d["identifier"]
        for d in json.loads(inventory.read_text())["result"]["devices"]
        if d["connectionProperties"].get("transportType") == "wired"
    }
    ids = (options.publisher, options.subscriber)
    if ids[0] == ids[1] or not set(ids) <= wired:
        raise SystemExit("Select two distinct wired CoreDevice identifiers.")
    run_id = str(uuid.uuid4()).upper()

    def copy(index, suffix, path, upload=False):
        native = f"tmp/{run_id}.{suffix}"
        return device(
            "device", "copy", "to" if upload else "from", "--device", ids[index],
            "--domain-type", "appDataContainer", "--domain-identifier", APP,
            "--source", str(path) if upload else native,
            "--destination", native if upload else str(path), optional=not upload,
        )

    for i, role in enumerate(ROLES):
        args = ["--usb-" + role]
        if i and options.cancel:
            args.append("--cancel-after-turns")
        device(
            "device", "process", "launch", "--device", ids[i], "--terminate-existing",
            "--environment-variables", json.dumps({"FOCTET_USB_RUN": run_id}),
            APP, "--", *args,
        )

    def status(i):
        dest = folder / (ROLES[i] + ".status")
        dest.unlink(missing_ok=True)
        if copy(i, "status", dest):
            return dest.read_text()
        return ""

    pins = [folder / role for role in ROLES]
    for i, pin in enumerate(pins):
        deadline = time.monotonic() + 20
        while not copy(i, "local", pin):
            pin.unlink(missing_ok=True)
            if time.monotonic() > deadline or status(i).startswith("Requires"):
                raise SystemExit(f"{ROLES[i]} not ready. Verify exactly one authorized peer.")
            time.sleep(0.4)
        if not re.fullmatch(rb"[0-9a-f]{64}", pin.read_bytes()):
            raise SystemExit("Malformed local public pin.")
    if pins[0].read_bytes() == pins[1].read_bytes():
        raise SystemExit("Duplicate local identities.")
    if options.wrong_pin:
        data = pins[0].read_bytes()
        pins[0].write_bytes((b"0" if data[:1] != b"0" else b"1") + data[1:])
    for i in range(2):
        copy(i, "remote", pins[1 - i], upload=True)
        pins[1 - i].unlink()

    previous = ["", ""]
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        for i, role in enumerate(ROLES):
            text = status(i)
            if not text or text == previous[i]:
                continue
            if text.startswith(("USB ", "Invalid USB", "Identity unavailable", "Requires")):
                raise SystemExit(f"{role} stopped before the native trial.")
            for line in text.removeprefix(previous[i]).splitlines():
                print(role, line, flush=True)
            previous[i] = text
        if all("Stopped:" in t or "Orderly close completed" in t for t in previous):
            break
        time.sleep(1)
    else:
        raise SystemExit("Timed out waiting for both results. Cancel unfinished trials.")
    if options.wrong_pin:
        passed = "Stopped: peer authentication failed" in previous[1] and all(
            "Stopped:" in t and "First application byte" not in t for t in previous
        )
    elif options.cancel:
        passed = "Stopped: cancelled" in previous[1] and "Stopped:" in previous[0]
    else:
        passed = all(
            "Orderly close completed" in t
            and "NAN path, TCP, pins and profile verified" in t
            and t.count("Verified sent ") == t.count("Verified received ") == 9
            for t in previous
        )
    if not passed:
        raise SystemExit("Unexpected trial outcome.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ROLES:
        parser.add_argument("--" + name, required=True, help="Wired CoreDevice identifier")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--wrong-pin", action="store_true")
    mode.add_argument("--cancel", action="store_true")
    with tempfile.TemporaryDirectory() as tmp:
        run(parser.parse_args(), Path(tmp))
