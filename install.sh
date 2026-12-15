#!/data/data/com.termux/files/usr/bin/bash
set -e
BASE="$HOME/.local/share/ajmeer-toolkit"
BIN="$HOME/.local/bin"
mkdir -p "$BASE" "$BIN"
# Keep a timestamped backup of the current installed version.
if [ -f "$BASE/ajmeer.py" ]; then
  cp "$BASE/ajmeer.py" "$BASE/ajmeer.py.backup"
fi
cp "$(dirname "$0")/ajmeer.py" "$BASE/ajmeer.py"
cp "$(dirname "$0")/modules_catalog.json" "$BASE/modules_catalog.json"
cat > "$BIN/ajmeer" <<'LAUNCH'
#!/data/data/com.termux/files/usr/bin/bash
exec python "$HOME/.local/share/ajmeer-toolkit/ajmeer.py" "$@"
LAUNCH
chmod 700 "$BIN/ajmeer" "$BASE/ajmeer.py"
case ":$PATH:" in *":$BIN:"*) ;; *) echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc" ;; esac
printf '\nAJMEER TOOLKIT V4 upgraded.\n'
printf 'Run: source ~/.bashrc && ajmeer\n'
