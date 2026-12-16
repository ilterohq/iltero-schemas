#!/usr/bin/env bash
# Pre-publication gate: this repository is public, so every tracked byte is
# published. The gate fails when a file that must stay internal is tracked,
# when tracked text carries a credential shape, a personal path, an account
# id or a reference to internal material, or when a built distribution would
# ship any of those. A tracked gzip archive is unpacked first, the archives
# inside it included, and the text rules are applied to what it holds.
#
# The rules written here are generic. The words that would themselves reveal
# internal material — names of private repositories, directories, documents
# and data — are the private patterns: one extended regular expression per
# line, read from $PUBLIC_SURFACE_PRIVATE_PATTERNS or from the gitignored file
# scripts/public-surface-private-patterns.txt, and applied to every tracked
# path, every tracked file's content and every distribution listing. In CI
# they come from a repository secret; a run in CI without them fails unless
# PUBLIC_SURFACE_PRIVATE_PATTERNS_OPTIONAL=1 (a fork's pull request, which
# cannot read secrets).
#
# Usage: scripts/check-public-surface.sh [dist-dir]
#   With a dist directory, the sdist and pure-Python wheel listings are checked too.
set -euo pipefail
# Match bytes, the same way on every platform and whatever the file's encoding.
export LC_ALL=C

cd "$(git rev-parse --show-toplevel)"
failures=0

fail() {
  echo "gate: $*" >&2
  failures=$((failures + 1))
}

# 0. Private patterns.
private_file="scripts/public-surface-private-patterns.txt"
private_patterns=()
if [[ -n "${PUBLIC_SURFACE_PRIVATE_PATTERNS:-}" ]]; then
  source_name="\$PUBLIC_SURFACE_PRIVATE_PATTERNS"
  private_text="$PUBLIC_SURFACE_PRIVATE_PATTERNS"
elif [[ -f "$private_file" ]]; then
  source_name="$private_file"
  private_text=$(cat "$private_file")
else
  source_name=""
  private_text=""
fi
while IFS= read -r line; do
  line="${line%$'\r'}"
  [[ -z "$line" || "$line" == \#* ]] && continue
  private_patterns+=("$line")
done <<<"$private_text"
# A private pattern is identified by its 1-based number in the loaded list, never by its text: a message about a
# private pattern must not reveal it. An invalid pattern (one grep refuses or complains about) is refused by number
# and left out of every later check; the numbers of the other patterns do not change.
private_args=()
valid_count=0
for k in "${!private_patterns[@]}"; do
  # A space at either end is almost always a slip, and a pattern that needs one can write it as [ ].
  if [[ "${private_patterns[$k]}" == " "* || "${private_patterns[$k]}" == *" " ]]; then
    fail "private pattern $((k + 1)) starts or ends with a space"
    private_patterns[k]=""
    continue
  fi
  status=0
  problem=$(grep -E -- "${private_patterns[$k]}" </dev/null 2>&1 >/dev/null) || status=$?
  if (( status <= 1 )) && [[ -z "$problem" ]]; then
    private_args+=(-e "${private_patterns[$k]}")
    valid_count=$((valid_count + 1))
  else
    fail "private pattern $((k + 1)) is not a valid regular expression"
    private_patterns[k]=""
  fi
done
matches_private() {  # $1 = text; true when any valid private pattern matches it
  (( ${#private_args[@]} > 0 )) && grep -qE "${private_args[@]}" <<<"$1" 2>/dev/null
}
shown() {  # $1 = path; the path, unless the path itself matches a private pattern
  local name newline=$'\n'
  name=$(name_of "$1")
  # Each part of an unpacked piece's name is also tested alone, so a pattern that starts at the start of a path matches.
  if matches_private "$name" || matches_private "${name//!/$newline}"; then echo "a file whose path matches a private pattern"; else echo "$name"; fi
}
name_of() {  # $1 = path; for a piece unpacked from an archive, "archive!file inside it"; else the path
  if [[ "$1" == "$work/inside/"* ]]; then cat "$1.name"; else echo "$1"; fi
}
private_numbers() {  # $1 = text; prints the number of every private pattern that matches it
  local k
  for k in "${!private_patterns[@]}"; do
    [[ -n "${private_patterns[$k]}" ]] || continue
    if grep -qE -- "${private_patterns[$k]}" <<<"$1" 2>/dev/null; then echo $((k + 1)); fi
  done
}
if (( valid_count == 0 )); then
  if [[ -n "${GITHUB_ACTIONS:-}" && "${PUBLIC_SURFACE_PRIVATE_PATTERNS_OPTIONAL:-}" != 1 ]]; then
    fail "no private patterns: set the PUBLIC_SURFACE_PRIVATE_PATTERNS secret"
  else
    echo "gate: no private patterns loaded; generic rules only" >&2
  fi
else
  echo "gate: $valid_count private pattern(s) from $source_name" >&2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The tracked paths, NUL-separated, read once: a failure of git stops the gate here, and every check below reads the
# same list.
git ls-files -z > "$work/tracked"

# 1. Every tracked path must be one the repository is allowed to publish, and
#    no tracked path may be the private pattern file, a credential file, a
#    private-pattern match, or a policy file outside the test fixtures.
allowed_paths='^(src/iltero_schemas/|tests/|docs/|scripts/|\.github/|pyproject\.toml$|pdm\.lock$|README\.md$|CHANGELOG\.md$|CONTRIBUTING\.md$|CODE_OF_CONDUCT\.md$|SECURITY\.md$|LICENSE$|\.gitignore$|\.gitattributes$|\.markdownlint-cli2\.jsonc$|\.pre-commit-config\.yaml$)'
credential_files='(^|/)(\.env[^/]*|[^/]*\.(pem|key|p12|pfx)|id_(rsa|ed25519|ecdsa)[^/]*)$'
# Instructions written for coding agents are internal to how the project is worked on, never published.
agent_files='(^|/)(CLAUDE|AGENTS)\.md$'
while IFS= read -r -d '' path; do
  if ! [[ "$path" =~ $allowed_paths ]]; then
    fail "tracked path is not on the allowlist: $(shown "$path")"
  fi
  if [[ "$path" == "$private_file" ]]; then
    fail "the private pattern file is tracked: $path"
  fi
  if [[ "$path" =~ $credential_files ]]; then
    fail "credential file is tracked: $(shown "$path")"
  fi
  if [[ "$path" =~ $agent_files ]]; then
    fail "agent instruction file is tracked: $(shown "$path")"
  fi
  # A policy file is a hand-maintained policy library, which this package
  # never carries. The two exceptions are the compiler's own runtime and the
  # expected output of the compiler vectors.
  if [[ "$path" == *.rego && "$path" != "src/iltero_schemas/compiler/runtime.rego" && "$path" != src/iltero_schemas/vectors/* && "$path" != tests/fixtures/* ]]; then
    fail "tracked Rego outside the compiler runtime and the vectors: $(shown "$path")"
  fi
done < "$work/tracked"
for k in "${!private_patterns[@]}"; do
  [[ -n "${private_patterns[$k]}" ]] || continue
  status=0
  count=$(grep -azcE -- "${private_patterns[$k]}" "$work/tracked" 2>/dev/null) || status=$?
  if (( status > 1 )); then
    fail "private pattern $((k + 1)) could not be applied to the tracked paths"
  elif [[ "$count" != 0 ]]; then
    fail "a tracked path matches private pattern $((k + 1))"
  fi
done

# 2. No tracked binary images or oversized files (the vendored evaluator is never tracked). One pass reads every
#    file's size and first four bytes. Captured tool output is text; an executable image is never a fixture.
if ! perl -0ne '
  chomp;
  next if -l $_ || !-f $_;
  my $size = (-s $_) || 0;
  print "big\0$_\0" if $size > 1048576 && index($_, "tests/fixtures/") != 0;
  open(my $fh, "<:raw", $_) or do { print "unreadable\0$_\0"; next };
  read($fh, my $bytes, 4);
  print "executable\0$_\0" if unpack("H*", $bytes) =~ /^(7f454c46|4d5a....|feedface|feedfacf|cffaedfe|cefaedfe)$/;
' "$work/tracked" > "$work/files"; then
  fail "the check of file sizes and executable images did not run"
fi
while IFS= read -r -d '' kind && IFS= read -r -d '' path; do
  case "$kind" in
    unreadable) fail "tracked file could not be read: $(shown "$path")" ;;
    big) fail "tracked file larger than 1 MiB: $(shown "$path")" ;;
    executable) fail "tracked executable image: $(shown "$path")" ;;
  esac
done < "$work/files"

# 3. Forbidden content in tracked text: credential shapes, personal paths,
#    cloud account ids, a local service address, references to internal documents
#    (section signs), and the private patterns. A matched token listed in the
#    allowlist file is exempt from the generic rules only, and every
#    allowlisted token must occur in a tracked file under src/ or tests/ (a
#    documented constant), so the allowlist cannot carry anything on its own.
allowlist_file="scripts/public-surface-allowlist.txt"
generic_patterns=(
  '/Users/[^/[:space:]"'"'"']+'
  '/home/[^/[:space:]"'"'"']+'
  'C:\\Users\\[^\\[:space:]"'"'"']+'
  'AKIA[0-9A-Z]{16}'
  'ASIA[0-9A-Z]{16}'
  'gh[pousr]_[A-Za-z0-9]{20,}'
  '\bilt_[a-z][A-Za-z0-9_-]{8,}'  # the boundary keeps a name that merely ends in ilt_ (rebuilt_...) from matching
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  'eyJ[A-Za-z0-9_-]{10,}\.eyJ'
  'localhost:[0-9]{4,5}'
  '§'
)
# Cloud identifiers: an account id and an ARN. Never allowlisted, placeholder or not.
cloud_id_patterns=(
  '\b[0-9]{12}\b'
  'arn:aws[a-z-]*:'
)
# One exception, for the conformance vectors of reading a cloud account: inside the paths below, the account AWS uses
# in its documentation, and the prefix of an ARN whose account is that account or empty (an S3 bucket's), are not cloud
# identifiers. Only the prefix is removed: the ARN's resource part is still scanned. Every other account id and ARN in
# those paths, and that account anywhere else, still fails.
placeholder_account='111122223333'
placeholder_paths='^src/iltero_schemas/vectors/((records|kept_files|run_statements|reports)/iac/[^/]*runtime_check[^/]*|scanner_reports/iac/prowler/.+|scanner_evidence/iac/[^/]*runtime_check/cases\.json|scanner_verdicts/iac/runtime_cases\.json|(runtime_evaluation_files|runtime_evaluation_files_invalid|runtime_resolution_files|runtime_resolution_files_invalid|numbered_files)/.+)$'
without_placeholder() {  # $1 = path; prints the file with the placeholder account and its ARNs' prefixes removed
  perl -pe "s/arn:aws[a-z-]*:[a-z0-9-]+:(?:[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2})?:(?:${placeholder_account})?://g; s/(?<![0-9])${placeholder_account}(?![0-9])//g" "$1"
}
# The files that keep internal material out of the tree may name it.
private_exempt='^(\.gitignore|\.markdownlint-cli2\.jsonc|pyproject\.toml)$'
allowlisted() {  # $1 = matched token
  [[ -f "$allowlist_file" ]] && grep -qxF -- "$1" "$allowlist_file"
}
masked_token() {  # $1 = token; the token's first 80 bytes, unless a private pattern matches it
  if matches_private "$1"; then echo "(token not shown)"; else echo "${1:0:80}"; fi
}
report_generic() {  # $1 = path, $2 = pattern, $3 = exempt-through-allowlist (yes|no), $4 = line number, $5 = token
  if [[ "$3" == yes ]] && allowlisted "$5"; then return 0; fi
  fail "forbidden content in $(shown "$1") (pattern $2): line $4: $(masked_token "$5")"
}
grep_listed() {  # $1 = file of NUL-separated paths, $2 = grep options, $3 = pattern; prints "path<NUL>line:text"
  local batch=() file
  while IFS= read -r -d '' file; do
    batch+=("$file")
    if (( ${#batch[@]} >= 200 )); then grep_batch "$2" "$3"; batch=(); fi
  done < "$1"
  if (( ${#batch[@]} > 0 )); then grep_batch "$2" "$3"; fi
}
grep_batch() {  # $1 = grep options, $2 = pattern; searches the files in $batch; an unreadable file is a failure
  local status=0
  # shellcheck disable=SC2086
  grep $1 --null -- "$2" "${batch[@]}" 2>/dev/null || status=$?
  if (( status > 1 )); then fail "a file could not be searched for a pattern"; fi
}
scan_generic() {  # $1 = list file, $2 = pattern, $3 = exempt-through-allowlist (yes|no)
  grep_listed "$1" -anoHE "$2" > "$work/hits"
  while IFS= read -r -d '' hit_path && IFS= read -r hit; do
    report_generic "$hit_path" "$2" "$3" "${hit%%:*}" "${hit#*:}"
  done < "$work/hits"
}
scan_private() {  # $1 = list file, $2 = pattern number, $3 = pattern; prints only file and line number
  grep_listed "$1" -anHE "$3" > "$work/hits"
  while IFS= read -r -d '' hit_path && IFS= read -r hit; do
    fail "forbidden content in $(shown "$hit_path"): line ${hit%%:*}: matches private pattern $2"
  done < "$work/hits"
}
# Each archive is replaced in the list by the pieces unpacked from it. When that fails, the tracked files are searched as
# they are, and the gate still fails.
mkdir "$work/inside"
if ! python3 -I scripts/public_surface_archives.py "$work/tracked" "$work/inside" "$work/searched" "$work/refused"; then
  fail "the tracked archives could not be unpacked"
  cp "$work/tracked" "$work/searched"
  : > "$work/refused"
fi
while IFS= read -r -d '' path; do
  fail "tracked archive cannot be checked whole (too large, nested too deeply, damaged or with hidden gzip data): $(shown "$path")"
done < "$work/refused"
exec 3>"$work/all" 4>"$work/cloud" 5>"$work/private" 6>"$work/placeholder"
while IFS= read -r -d '' path; do
  # A symbolic link is never followed: only the text of its target is checked.
  if [[ -L "$path" ]]; then
    target=$(readlink "$path")
    for number in $(private_numbers "$target"); do
      fail "the tracked symbolic link $(shown "$path") has a target that matches private pattern $number"
    done
    for pattern in "${generic_patterns[@]}" "${cloud_id_patterns[@]}"; do
      if grep -qE -- "$pattern" <<<"$target" 2>/dev/null; then
        fail "the tracked symbolic link $(shown "$path") has a target that matches the forbidden pattern $pattern"
      fi
    done
    continue
  fi
  [[ -f "$path" ]] || continue
  # The gate states its own generic patterns, so only the private patterns are applied to it. The allowlist is checked
  # like any file: its listed tokens are exempt, its comments are not.
  if [[ "$path" == scripts/check-public-surface.sh ]]; then
    printf '%s\0' "$path" >&5
    continue
  fi
  case "$path" in *.png|*.jpg|*.gif|*.ico|*.woff*) continue ;; esac
  printf '%s\0' "$path" >&3
  # A piece of an archive is judged by the archive's own tracked path: a name inside it never grants the exception.
  named="$path"
  if [[ "$path" == "$work/inside/"* ]]; then
    named=$(name_of "$path")
    named="${named%%!*}"
  fi
  if [[ "$named" =~ $placeholder_paths ]]; then printf '%s\0' "$path" >&6; else printf '%s\0' "$path" >&4; fi
  if ! [[ "$path" =~ $private_exempt ]]; then printf '%s\0' "$path" >&5; fi
done < "$work/searched"
exec 3>&- 4>&- 5>&- 6>&-
for pattern in "${generic_patterns[@]}"; do scan_generic "$work/all" "$pattern" yes; done
for pattern in "${cloud_id_patterns[@]}"; do scan_generic "$work/cloud" "$pattern" no; done
while IFS= read -r -d '' path; do
  without_placeholder "$path" > "$work/filtered"
  for pattern in "${cloud_id_patterns[@]}"; do
    status=0
    grep -anoE -- "$pattern" "$work/filtered" > "$work/hits" 2>/dev/null || status=$?
    if (( status > 1 )); then fail "a file could not be searched for a pattern"; fi
    while IFS= read -r hit; do
      report_generic "$path" "$pattern" no "${hit%%:*}" "${hit#*:}"
    done < "$work/hits"
  done
done < "$work/placeholder"
for k in "${!private_patterns[@]}"; do
  [[ -n "${private_patterns[$k]}" ]] && scan_private "$work/private" "$((k + 1))" "${private_patterns[$k]}"
done
if [[ -f "$allowlist_file" ]]; then
  while IFS= read -r token; do
    [[ -z "$token" || "$token" == \#* ]] && continue
    if ! git grep -qF -- "$token" -- src tests; then
      fail "allowlisted token is not a constant in src/ or tests/: $(masked_token "$token")"
    fi
  done < "$allowlist_file"
fi

# 4. Fixtures must be listed in the manifest with their source.
if [[ -d tests/fixtures ]]; then
  manifest="tests/fixtures/MANIFEST.json"
  [[ -f "$manifest" ]] || fail "tests/fixtures exists without $manifest"
  while IFS= read -r -d '' path; do
    [[ "$path" == "$manifest" ]] && continue
    if [[ -f "$manifest" ]] && ! grep -qF -- "\"${path#tests/fixtures/}\"" "$manifest"; then
      fail "fixture not listed in $manifest: $(shown "$path")"
    fi
  done < <(grep -az '^tests/fixtures/' "$work/tracked" || true)
fi

# 5. What the CLI writes never carries a compliance-framework mapping: no
#    golden output file has a key that names one.
if [[ -d tests/golden ]]; then
  framework_keys='"(framework[a-z_]*|control_id|controls)"[[:space:]]*:'
  while IFS= read -r -d '' path; do
    if grep -aqE -- "$framework_keys" "$path"; then fail "golden file carries a framework key: $(shown "$path")"; fi
  done < <(grep -az '^tests/golden/' "$work/tracked" || true)
fi

# 6. No committed document links to a gitignored location or outside the tree. A target that matches a private
#    pattern or is gitignored is never named. An absolute target or one that leaves the tree is reported by its
#    text, and git is never asked about a path outside the tree.
while IFS= read -r -d '' path; do
  [[ "$path" == *.md && ! -L "$path" ]] || continue
  while IFS= read -r target; do
    [[ -z "$target" ]] && continue
    case "$target" in http://*|https://*|mailto:*|\#*) continue ;; esac
    resolved=$(python3 -c 'import os, sys; print(os.path.normpath(os.path.join(sys.argv[1], sys.argv[2])))' "$(dirname "$path")" "${target%%#*}")
    if matches_private "$target" || matches_private "$resolved"; then
      fail "$(shown "$path") links to an internal location (target not shown)"
    elif [[ "$resolved" == ../* || "$resolved" == .. || "$resolved" == /* ]]; then
      fail "$(shown "$path") links to an internal location: $target"
    else
      ignored=0
      git check-ignore -q -- "$resolved" 2>/dev/null || ignored=$?
      if (( ignored == 0 )); then
        fail "$(shown "$path") links to an internal location (target not shown)"
      elif (( ignored != 1 )); then
        fail "$(shown "$path") has a link whose target could not be checked (target not shown)"
      fi
    fi
  done < <(grep -aoE '\]\([^)]+\)' "$path" | sed -E 's/^\]\(//; s/\)$//' || true)
done < "$work/tracked"

# 7. A built distribution must not carry anything the tree may not: a path
#    that is not on the allowlist, is gitignored, or matches a private pattern.
#    A source distribution's members are tree paths under one top folder; a wheel's are installed paths
#    (the package folder is src/ in the tree).
check_member() {  # $1 = archive file name, $2 = member path in the tree, $3 = prefix of that path in the tree
  local number
  if [[ "$2" == /* || "$2" == ../* || "$2" == */../* ]]; then
    fail "$1 holds a member path that leaves the tree (name not shown)"
    return 0
  fi
  if matches_private "$2"; then
    for number in $(private_numbers "$2"); do fail "$1 holds a member that matches private pattern $number"; done
    return 0
  fi
  local ignored=0
  git check-ignore -q -- "$3$2" 2>/dev/null || ignored=$?
  if (( ignored == 0 )); then fail "$1 holds a gitignored member"; return 0; fi
  if (( ignored != 1 )); then fail "$1 holds a member that could not be checked (name not shown)"; return 0; fi
  if [[ "$2" == tests/* || "$2" == scripts/* || "$2" == docs/* ]]; then fail "$1 contains $2"; return 0; fi
  if [[ -z "$3" ]] && ! [[ "$2" =~ $allowed_paths ]]; then fail "$1 contains $2"; fi
  if [[ "$2" == *_vendor* ]]; then fail "$1 contains a vendored binary"; fi
}
if [[ $# -ge 1 && -d "$1" ]]; then
  for archive in "$1"/*.tar.gz; do
    [[ -f "$archive" ]] || continue
    while IFS= read -r member; do
      rel="${member#*/}"
      [[ -z "$rel" || "$rel" == */ ]] && continue
      [[ "$rel" == PKG-INFO ]] && continue
      check_member "$(basename "$archive")" "$rel" ""
    done < <(tar tzf "$archive")
  done
  for wheel in "$1"/*-none-any.whl; do
    [[ -f "$wheel" ]] || continue
    while IFS= read -r member; do
      [[ -z "$member" || "$member" == */ ]] && continue
      check_member "$(basename "$wheel")" "$member" "src/"
    done < <(unzip -Z1 "$wheel")
  done
fi

if (( failures > 0 )); then
  echo "gate: $failures problem(s)" >&2
  exit 1
fi
echo "gate: ok"
