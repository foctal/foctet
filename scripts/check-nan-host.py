"""Check source declarations, or the corresponding files from a signed host."""
import plistlib
import sys
from pathlib import Path

app = Path(__file__).resolve().parents[1] / "foctet-nan/examples/mobile/ios"
info, entitlements = map(Path, sys.argv[1:] or [app / "Info.plist", app / "NANCheck.entitlements"])
services = plistlib.loads(info.read_bytes())["WiFiAwareServices"]
if services["_foctet-nan._tcp"] != {"Publishable": {}, "Subscribable": {}}:
    raise SystemExit("Incorrect Wi-Fi Aware service declarations")
roles = plistlib.loads(entitlements.read_bytes())["com.apple.developer.wifi-aware"]
if not isinstance(roles, list) or sorted(roles) != ["Publish", "Subscribe"]:
    raise SystemExit("Incorrect Wi-Fi Aware entitlements")
