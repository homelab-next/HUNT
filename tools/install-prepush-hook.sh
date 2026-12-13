#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Install tools/check as the git pre-push hook of this clone, so nothing is pushed that the check
# refuses. The hook is written where `git rev-parse --git-path hooks` points. An existing hook that
# is not this one is kept as pre-push.saved and runs first. `git push --no-verify` skips the hook.
#
#   tools/install-prepush-hook.sh           install or refresh the hook
#   tools/install-prepush-hook.sh --fast    the hook runs `tools/check --fast`
#
# The operator's own list of private terms, if there is one, is named once per clone:
#   git config check.privateTerms /path/outside/any/repository/terms.txt
set -euo pipefail

top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "not inside a git work tree"; exit 1; }
cd "$top"
mode=""
case "${1:-}" in
  "") ;;
  --fast) mode=" --fast" ;;
  *) echo "unknown argument $1"; exit 1 ;;
esac
hooks=$(git rev-parse --path-format=absolute --git-path hooks)
mkdir -p "$hooks"
hook="$hooks/pre-push"
mark="# family: tools/check (tools/install-prepush-hook.sh)"
if [ -e "$hook" ] && ! grep -qF "$mark" "$hook"; then
  mv "$hook" "$hook.saved"
  echo "kept the existing hook as $hook.saved (it runs first)"
fi
cat > "$hook" <<HOOK
#!/usr/bin/env bash
$mark
set -euo pipefail
here=\$(dirname "\$0")
input=\$(cat)
if [ -x "\$here/pre-push.saved" ]; then printf '%s\n' "\$input" | "\$here/pre-push.saved" "\$@"; fi
cd "\$(git rev-parse --show-toplevel)"
commits=""
while read -r _ local_sha _ remote_sha; do
  [ -z "\${local_sha:-}" ] && continue
  case "\$local_sha" in *[!0]*) ;; *) continue ;; esac            # a deleted ref pushes nothing
  case "\$remote_sha" in
    *[!0]*) commits+=" \$(git rev-list "\$remote_sha..\$local_sha" | tr '\n' ' ')" ;;
    *) commits+=" \$(git rev-list "\$local_sha" --not --remotes | tr '\n' ' ')" ;;
  esac
done <<< "\$input"
terms=\$(git config --get check.privateTerms || true)
CHECK_COMMITS="\$commits" FAMILY_PRIVATE_TERMS="\${FAMILY_PRIVATE_TERMS:-\$terms}" exec tools/check$mode
HOOK
chmod +x "$hook"
echo "installed $hook: tools/check$mode runs before every push (git push --no-verify skips it)"
