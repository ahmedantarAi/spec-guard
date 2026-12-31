#!/bin/sh
set -eu

# Fail closed if guest recursion guards were injected before runner.py/ask.py runs.
if [ -n "${COUNCIL_GUEST:-}" ] || [ -n "${JURY_GUEST:-}" ]; then
    echo "spec-guard-reviewer: refusing to start with COUNCIL_GUEST or JURY_GUEST set" >&2
    exit 1
fi

HOME_DIR="${HOME:-/home/reviewer}"
TMP_DIR="${TMP:-$HOME_DIR/tmp}"
COUNCIL_DIR_PATH="${COUNCIL_HOME:-$HOME_DIR/.council}"
CODEX_DIR_PATH="${CODEX_HOME:-$HOME_DIR/.codex}"
CLAUDE_DIR_PATH="${CLAUDE_CONFIG_DIR:-$HOME_DIR/.claude}"
AUTH_MOUNT="${SPEC_GUARD_AUTH_MOUNT:-/workspace/auth}"

mkdir -p "$TMP_DIR" "$COUNCIL_DIR_PATH" "$CODEX_DIR_PATH" "$CLAUDE_DIR_PATH"
chmod 700 "$CODEX_DIR_PATH" "$CLAUDE_DIR_PATH"

# Deterministic isolated Council config inside ephemeral tmpfs.
cat > "$COUNCIL_DIR_PATH/config.json" <<'EOF'
{
  "version": 1,
  "seats": ["claude", "codex", "gemini"],
  "build_connectors": false,
  "windows_claude_login": false
}
EOF

copy_allowlisted_file() {
    src="$1"
    dst="$2"
    if [ -f "$src" ] && [ ! -L "$src" ]; then
        cp "$src" "$dst"
        chmod 600 "$dst"
    fi
}

# Stage ONLY explicitly allowlisted provider auth files from read-only /workspace/auth
# into ephemeral tmpfs. Never copy host history, sessions, sqlite DBs, or plugins.
if [ -d "$AUTH_MOUNT" ]; then
    if [ -d "$AUTH_MOUNT/codex" ]; then
        copy_allowlisted_file "$AUTH_MOUNT/codex/auth.json" "$CODEX_DIR_PATH/auth.json"
        copy_allowlisted_file "$AUTH_MOUNT/codex/config.toml" "$CODEX_DIR_PATH/config.toml"
    else
        copy_allowlisted_file "$AUTH_MOUNT/auth.json" "$CODEX_DIR_PATH/auth.json"
        copy_allowlisted_file "$AUTH_MOUNT/config.toml" "$CODEX_DIR_PATH/config.toml"
    fi

    if [ -d "$AUTH_MOUNT/claude" ]; then
        copy_allowlisted_file "$AUTH_MOUNT/claude/.credentials.json" "$CLAUDE_DIR_PATH/.credentials.json"
        copy_allowlisted_file "$AUTH_MOUNT/claude/settings.json" "$CLAUDE_DIR_PATH/settings.json"
    else
        copy_allowlisted_file "$AUTH_MOUNT/.credentials.json" "$CLAUDE_DIR_PATH/.credentials.json"
    fi
fi

# Ensure a clean Linux Codex config.toml exists even if only auth.json was mounted.
if [ ! -f "$CODEX_DIR_PATH/config.toml" ]; then
    cat > "$CODEX_DIR_PATH/config.toml" <<'EOF'
# Spec-Guard isolated Linux Codex config (no host plugins, hooks, or MCP servers)
EOF
    chmod 600 "$CODEX_DIR_PATH/config.toml"
fi

export HOME="$HOME_DIR"
export TMP="$TMP_DIR"
export TEMP="$TMP_DIR"
export TMPDIR="$TMP_DIR"
export COUNCIL_HOME="$COUNCIL_DIR_PATH"
export CODEX_HOME="$CODEX_DIR_PATH"
export CLAUDE_CONFIG_DIR="$CLAUDE_DIR_PATH"

exec "$@"
