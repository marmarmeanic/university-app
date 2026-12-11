"""Recover public Supabase client settings from a verified upstream APK.

Only publishable client keys are accepted; this does not extract user sessions
or privileged server credentials. The input APK is pinned by SHA-256.
"""

import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile


APK_SHA256 = "bf7842879ae3fc59c3cc080cf377f247b9f5781792c684f7f60551625ea07d37"


def main():
    apk_path, output_path = map(Path, sys.argv[1:])
    with apk_path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != APK_SHA256:
        raise SystemExit("Upstream APK checksum does not match the pinned release")
    with zipfile.ZipFile(apk_path) as apk:
        binary = apk.read("lib/arm64-v8a/libapp.so")
    urls = set(re.findall(rb"https://[a-z0-9-]+\.supabase\.co", binary))
    keys = set(re.findall(rb"sb_publishable_[A-Za-z0-9_-]+", binary))
    if len(urls) != 1 or len(keys) != 1:
        raise SystemExit("Expected exactly one Supabase URL and publishable client key")
    config = {
        "SUPABASE_URL": urls.pop().decode("ascii"),
        "SUPABASE_PUBLISHABLE_KEY": keys.pop().decode("ascii"),
        "FIREBASE_ENABLED": False,
    }
    output_path.write_text(json.dumps(config, indent=2) + "\n")
    print("Verified APK and wrote public client configuration (Firebase disabled).")


if __name__ == "__main__":
    main()
