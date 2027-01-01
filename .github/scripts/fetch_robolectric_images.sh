#!/usr/bin/env bash
# Downloads the Android images that the Robolectric tests use to ~/.m2, where
# Robolectric looks first. Its own download tries one server once, and a
# refusal fails every test.
#
# The versions belong to the Robolectric version in
# enhanced_secure_storage/android/build.gradle (DefaultSdkProvider). One that is
# missing here is still downloaded by Robolectric itself.
set -euo pipefail

versions=(
  8.0.0_r4-robolectric-r1-i7     # API 26
  9-robolectric-4913185-2-i7     # API 28
  10-robolectric-5803371-i7      # API 29
  11-robolectric-6757853-i7      # API 30
  12.1-robolectric-8229987-i7    # API 32
  13-robolectric-9030017-i7      # API 33
  14-robolectric-10818077-i7     # API 34
  15-robolectric-13954326-i7     # API 35
)
if [ "$#" -gt 0 ]; then versions=("$@"); fi

# Google's copy first: Maven Central limits the downloads from GitHub's servers.
servers=(
  https://maven-central.storage-download.googleapis.com/maven2
  https://repo1.maven.org/maven2
)
artifact=android-all-instrumented
root="${ROBOLECTRIC_M2:-$HOME/.m2/repository}/org/robolectric/$artifact"

# usage: is_valid <file>, compares it with <file>.sha512
is_valid() {
  [ -s "$1" ] && [ -s "$1.sha512" ] &&
    [ "$(sha512sum < "$1" | cut -d' ' -f1)" = "$(cut -c1-128 < "$1.sha512")" ]
}

# usage: fetch <version> <file name>
fetch() {
  local target="$root/$1/$2" round server
  if is_valid "$target"; then return 0; fi
  mkdir -p "$root/$1"
  for round in 1 2 3; do
    for server in "${servers[@]}"; do
      if curl -fsSL --connect-timeout 20 --max-time 300 -o "$target.sha512" "$server/org/robolectric/$artifact/$1/$2.sha512" &&
        curl -fsSL --connect-timeout 20 --max-time 300 -o "$target" "$server/org/robolectric/$artifact/$1/$2" &&
        is_valid "$target"; then
        echo "$2 from $server"
        return 0
      fi
      echo "::warning::$2 could not be downloaded from $server (try $round)"
      rm -f "$target" "$target.sha512"
    done
    sleep $((round * 10))
  done
  return 1
}

failed=0
for version in "${versions[@]}"; do
  for extension in pom jar; do
    fetch "$version" "$artifact-$version.$extension" || failed=1
  done
done
exit "$failed"
