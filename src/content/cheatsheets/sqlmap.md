---
title: "sqlmap Cheat Sheet"
description: "Copy-paste commands for Kali and Linux: check your install, replay a saved sqlmap session offline, and pull findings out of a run directory."
category: "Web Security"
tools: [sqlmap]
updated: 2026-11-28
tags: [sqlmap, cli, offline, sql-injection]
---

## Install and check sqlmap

**Install on Kali or Debian with the package available:**

```bash
sudo apt update && sudo apt install sqlmap
```

**Check which executable and version your shell uses:**

```bash
command -v sqlmap
sqlmap --version
```

**Run directly from the official source tree:**

```bash
git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git sqlmap-src
python3 sqlmap-src/sqlmap.py --version
```

**Use the source checkout for the rest of this terminal session** (Bash):

```bash
SQLMAP_SCRIPT="$(realpath sqlmap-src/sqlmap.py)"
sqlmap() { python3 "$SQLMAP_SCRIPT" "$@"; }
```

**Check optional dependencies.** Missing database drivers matter only if your workflow uses them.

```bash
sqlmap --dependencies
```

## Find a switch without leaving the terminal

**Quick reference / full reference:**

```bash
sqlmap -h
sqlmap -hh | less
```

**Look up the exact session and output switches in your installed version:**

```bash
sqlmap -hh | grep -E -- '(-s SESSION|--offline|--output-dir|--har=|--results-file)'
```

## Open a previous run

**Find saved sessions.** The first path is the usual location on Linux. If the original run used a custom output directory, set `SQLMAP_OUT` to that directory.

```bash
SQLMAP_OUT="${XDG_DATA_HOME:-$HOME/.local/share}/sqlmap/output"
find "$SQLMAP_OUT" -type f -name session.sqlite -print
```

**Select a session interactively and work on a copy.** Paste the path printed above when prompted. Use a completed run so its files are consistent.

```bash
read -r -p 'Path to session.sqlite: ' ORIGINAL
REVIEW="$(mktemp -d)"
cp -a -- "$(dirname -- "$ORIGINAL")/." "$REVIEW/"
SESSION="$REVIEW/$(basename -- "$ORIGINAL")"
```

**Read the target metadata saved alongside that session:**

```bash
sed -n '1,8p' "$REVIEW/target.txt"
```

**Ask sqlmap for a previously cached database banner.** Supply the exact original URL at the prompt. Keep `--offline` in the command. A cache miss means the session cannot answer the question. For a request-file-based run, use the second form with the original saved request.

```bash
read -r -p 'Original URL: ' ORIGINAL_URL
sqlmap --offline -u "$ORIGINAL_URL" -s "$SESSION" --banner --batch --output-dir="$REVIEW/output"
```

```bash
read -r -p 'Original HTTP request file: ' REQUEST_FILE
sqlmap --offline -r "$REQUEST_FILE" -s "$SESSION" --banner --batch --output-dir="$REVIEW/output"
```

## Extract the useful lines

**Print the parameter, technique, test title and DBMS from the saved log:**

```bash
grep -Ei '^[[:space:]]*(Parameter|Type|Title|back-end DBMS):' "$REVIEW/log"
```

**Count reported technique labels across the saved log:**

```bash
sed -n 's/^[[:space:]]*Type: //p' "$REVIEW/log" | sort | uniq -c | sort -nr
```

**List files generated for this target, with their sizes:**

```bash
du -ah "$REVIEW" | sort -hr | head -20
```

**Check that the copied SQLite session is readable** (requires the `sqlite3` CLI):

```bash
sqlite3 -readonly "$SESSION" 'PRAGMA quick_check'
```

**Write a compact Markdown summary from the log.** It includes the reviewer's installed version and selected result fields. Review the file before sharing.

```bash
{
  printf '# sqlmap session summary\n\nReviewer CLI: '
  sqlmap --version
  printf '\n```text\n'
  grep -Ei '^[[:space:]]*(Parameter|Type|Title|back-end DBMS):' "$REVIEW/log"
  printf '```\n'
} > "$REVIEW/summary.md"
cat "$REVIEW/summary.md"
```

## Upstream reference

[sqlmap usage manual](https://github.com/sqlmapproject/sqlmap/wiki/Usage) · [Official source](https://github.com/sqlmapproject/sqlmap)
