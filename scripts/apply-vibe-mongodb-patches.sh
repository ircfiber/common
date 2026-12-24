#!/usr/bin/env bash
# Apply the pinned Mongo driver fixes: archive and search readers, and pooled
# connections the server closed (a restart) reconnecting instead of failing.
# Run after dub fetch with the shared DUB-cache lock held.
set -euo pipefail

if [ "$#" -gt 1 ]; then
    echo "usage: bash $0 [dub-cache-root]" >&2
    exit 2
fi
cache=${1:-"$HOME/.dub"}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Ordered steps: a file's later patch applies to its earlier patch's result.
files=(collection.d connection.d connection.d)
patches=(vibe-d-0.10.3-aggregate-getmore.patch vibe-d-0.10.3-op-msg-length.patch vibe-d-0.10.3-dead-connection.patch)
before=(6794d7866ecba23bd5877d1fc56ca8f3fd8cf589ee2585f82c6a458aa17cd4b9 f8152f0a2516c015c9c8738849067c97bd7843f78aca37d9b3850504873e4065 124e507ab5234de253d7cef4734facdf1a627244f8fc4840a750a2823ee3a208)
after=(9dae56d1414839c625fc4baeec77f9c2237f72fe02283fc260494b8f191c7af6 124e507ab5234de253d7cef4734facdf1a627244f8fc4840a750a2823ee3a208 680c4ee3b47bda5ff85f619af885a76f2929eaf26d6998c786e802b48ddabafb)
packages=()
for candidate in "$cache/packages/vibe-d/0.10.3/vibe-d" "$cache/packages/vibe-d-0.10.3/vibe-d"; do
    if [ -f "$candidate/mongodb/vibe/db/mongo/collection.d" ]; then
        packages+=("$candidate")
    fi
done
if [ "${#packages[@]}" -eq 0 ]; then
    echo "vibe-d 0.10.3 missing; first run dub fetch vibe-d --version=0.10.3" >&2
    exit 1
fi
source_hash() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}
# A file may be at any state of its own chain: upstream or after any step.
known_state() {
    local file=$1 hash=$2 j
    for j in "${!files[@]}"; do
        if [ "${files[j]}" = "$file" ] && { [ "${before[j]}" = "$hash" ] || [ "${after[j]}" = "$hash" ]; }; then
            return 0
        fi
    done
    return 1
}
# The last step of each file names its required final state.
final_state() {
    local file=$1 j state=
    for j in "${!files[@]}"; do
        if [ "${files[j]}" = "$file" ]; then state=${after[j]}; fi
    done
    printf '%s\n' "$state"
}
# Validate every cached copy before mutating any of them.
for package in "${packages[@]}"; do
    for i in "${!files[@]}"; do
        source_file="$package/mongodb/vibe/db/mongo/${files[i]}"
        if ! known_state "${files[i]}" "$(source_hash "$source_file")"; then
            echo "Unexpected SHA256; refusing to patch: $source_file" >&2; exit 1
        fi
    done
done
for package in "${packages[@]}"; do
    for i in "${!files[@]}"; do
        source_file="$package/mongodb/vibe/db/mongo/${files[i]}"
        if [ "$(source_hash "$source_file")" = "${before[i]}" ]; then
            patch --batch --forward --fuzz=0 -p1 -d "$package" < "$script_dir/../patches/${patches[i]}"
        fi
    done
    for i in "${!files[@]}"; do
        source_file="$package/mongodb/vibe/db/mongo/${files[i]}"
        if [ "$(source_hash "$source_file")" != "$(final_state "${files[i]}")" ]; then
            echo "Mongo driver patch SHA256 mismatch: $source_file" >&2; exit 1
        fi
    done
done
# Remove only artifacts for the affected dependency version.
rm -rf -- "$cache/cache/vibe-d/0.10.3"
for package in "${packages[@]}"; do
    rm -rf -- "$package/.dub/build"
    rm -f -- "$package/libvibe-d.a"
done
printf '%s\n' "vibe-d 0.10.3 Mongo patches ready"
