#!/bin/bash -eu
# Install newton-mcp's pinned runtime set (every wheel by sha256), then the package itself without
# resolving anything else, and build one fuzzer per fuzz/fuzz_*.py with its seed corpus.
python3 -m pip install --require-hashes --no-deps -r mcp/requirements.lock
python3 -m pip install --no-deps ./mcp
# PyInstaller bundles only .py files: redact reads its secret-name catalog when it is imported, so every target
# carries it at the path the installed package has.
catalog=(--add-data mcp/newton_mcp/secret_names.txt:newton_mcp)
for fuzzer in fuzz/fuzz_*.py; do
  name=$(basename "$fuzzer" .py)
  case "$name" in
    # the differential targets also read the Samba DC helper, which has no .py name
    fuzz_ad_request_*) compile_python_fuzzer "$fuzzer" "${catalog[@]}" --add-data mcp/newton_mcp/ad/collector/newton-ad-samba-write:. ;;
    *) compile_python_fuzzer "$fuzzer" "${catalog[@]}" ;;
  esac
  if [ -d "fuzz/seeds/$name" ]; then
    (cd "fuzz/seeds/$name" && zip -q -r "$OUT/${name}_seed_corpus.zip" .)
  fi
done
