from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def test_manifest_declares_launcher_and_icon():
    manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
    app = manifest.find("application")
    assert app is not None
    assert app.get(ANDROID_NS + "icon") == "@mipmap/ic_launcher"
    activity = app.find("activity")
    assert activity is not None
    assert activity.get(ANDROID_NS + "exported") == "true"
    categories = [
        node.get(ANDROID_NS + "name")
        for node in activity.findall("intent-filter/category")
    ]
    actions = [
        node.get(ANDROID_NS + "name")
        for node in activity.findall("intent-filter/action")
    ]
    assert "android.intent.category.LAUNCHER" in categories
    assert "android.intent.action.MAIN" in actions


def test_launcher_icon_resources_exist():
    assert (ROOT / "app/src/main/res/mipmap/ic_launcher.xml").is_file()
    assert (ROOT / "app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml").is_file()
    assert (ROOT / "app/src/main/res/mipmap-anydpi-v33/ic_launcher.xml").is_file()
    assert (ROOT / "app/src/main/res/drawable/ic_launcher_foreground.xml").is_file()


def test_app_does_not_request_high_risk_permissions():
    manifest = ET.parse(ROOT / "app/src/main/AndroidManifest.xml").getroot()
    permissions = [child.get(ANDROID_NS + "name") for child in manifest.findall("uses-permission")]
    assert permissions == []
