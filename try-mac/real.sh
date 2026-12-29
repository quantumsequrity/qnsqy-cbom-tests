#!/bin/bash
# real.sh <folder of the page>: files chosen and dropped in Safari as a person does it.
# System Events clicks and types. What the page says is seen in the pictures.
site=$1; mkdir -p out one keys drop/dropme/etc/ssh drop/dropme/.hidden folder/etc/ssh folder/.hidden
node -e '
const fs = require("fs"), { randomBytes } = require("crypto");
for (let at = 0; at < 1200; at += 1) { const key = Buffer.concat([Buffer.from("0000000b7373682d6564323535313900000020", "hex"), randomBytes(32)]).toString("base64"); fs.writeFileSync(`keys/${at}.pub`, `${"# a line\n".repeat(at % 9 ? at % 50 : 7200 + at / 9)}ssh-ed25519 ${key} a\n`); }
fs.writeFileSync("one/nginx.conf", "ssl_protocols TLSv1;\n");
for (const top of ["folder", "drop/dropme"]) { fs.writeFileSync(`${top}/etc/ssh/sshd_config`, "Ciphers 3des-cbc\n"); fs.writeFileSync(`${top}/a.conf`, "ssl_protocols TLSv1;\n"); fs.writeFileSync(`${top}/.hidden/b.conf`, "ssl_protocols TLSv1;\n"); }'
tar -cf one/system.tar -C / usr/bin usr/lib etc 2>/dev/null; ls -l one/system.tar
swiftc -O -o drag try-mac/drag.swift
node try-mac/serve.mjs "$site" & server=$!
within() { perl -e 'alarm shift; exec @ARGV' "$@"; }
shot() { within 20 screencapture -x "out/$1.png" || echo "no picture $1"; }
events() { within 60 osascript -e 'tell application "System Events"' -e "$1" -e 'end tell' 2>&1; }
front() { events "set frontmost of process \"$1\" to true"; sleep 1; }
sleep 1; within 30 open -a Safari http://127.0.0.1:8080/; sleep 12; front Safari
events 'tell process "Safari" to set position of window 1 to {0, 40}'; events 'tell process "Safari" to set size of window 1 to {1200, 900}'; sleep 3; shot 0-start
choose() { # <x, y of the button> <path> <all?> <name> <seconds>
  front Safari; events "click at {$1}" | cut -c1-80; sleep 4
  events 'keystroke "g" using {command down, shift down}'; sleep 2; events "keystroke \"$2\""; sleep 2; shot "$4-a"; events 'key code 36'; sleep 3
  [ "$3" = all ] && { events 'keystroke "a" using command down'; sleep 2; }; shot "$4-b"; events 'key code 36'; sleep "$5"; shot "$4-c"
}
choose "124, 523" "$PWD/one/nginx.conf" one 1-one 4
choose "124, 523" "$PWD/keys/" all 2-many 12
choose "124, 523" "$PWD/one/system.tar" one 3-large 45
choose "284, 523" "$PWD/folder" one 4-folder 5
open "$PWD/drop"; sleep 4; front Finder
events 'tell process "Finder" to set position of window 1 to {1210, 40}'; events 'tell process "Finder" to set size of window 1 to {700, 500}'; sleep 2; shot 5-drop-a
at=$(events 'tell process "Finder"
  repeat with one in (entire contents of window 1)
    try
      if (value of one is "dropme") or (name of one is "dropme") then
        set {x, y} to position of one
        set {w, h} to size of one
        return "" & (x + w div 2) & " " & (y + h div 2)
      end if
    end try
  end repeat
  return "not seen"
end tell'); echo "the folder lies at: $at"
case "$at" in [0-9]*) ./drag $at 600 700; sleep 6; shot 5-drop-b;; esac
kill $server
