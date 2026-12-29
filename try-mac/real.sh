#!/bin/bash
# real.sh <folder of the page>: files chosen in Safari as a person does it, with the open panel
site=$1; mkdir -p out one keys folder/etc/ssh folder/.hidden
node -e '
const fs = require("fs"), { randomBytes } = require("crypto");
for (let at = 0; at < 1200; at += 1) { const key = Buffer.concat([Buffer.from("0000000b7373682d6564323535313900000020", "hex"), randomBytes(32)]).toString("base64"); fs.writeFileSync(`keys/${at}.pub`, `${"# a line\n".repeat(at % 9 ? at % 50 : 7200 + at / 9)}ssh-ed25519 ${key} a\n`); }
fs.writeFileSync("one/nginx.conf", "ssl_protocols TLSv1;\n"); fs.writeFileSync("folder/etc/ssh/sshd_config", "Ciphers 3des-cbc\n"); fs.writeFileSync("folder/a.conf", "ssl_protocols TLSv1;\n"); fs.writeFileSync("folder/.hidden/b.conf", "ssl_protocols TLSv1;\n");'
(python3 -m http.server 8080 --bind 127.0.0.1 --directory "$site" > /dev/null 2>&1 &)
within() { perl -e 'alarm shift; exec @ARGV' "$@"; }
shot() { within 20 screencapture -x "out/$1.png" || echo "no picture $1"; }
events() { within 40 osascript -e "tell application \"System Events\"" -e "$1" -e "end tell" 2>&1; }
js() { within 25 osascript -e 'on run argv' -e 'tell application "Safari" to do JavaScript (item 1 of argv) in document 1' -e 'end run' "$1" 2>&1; }
defaults write com.apple.Safari IncludeDevelopMenu -bool true; defaults write com.apple.Safari AllowJavaScriptFromAppleEvents -bool true; defaults write com.apple.Safari AllowJavaScriptFromAppleEvents -int 1
system_profiler SPDisplaysDataType 2>/dev/null | grep -i resolution
within 30 open -a Safari http://127.0.0.1:8080/; sleep 15; shot 0-start
events 'tell process "Safari" to set position of window 1 to {0, 40}'; events 'tell process "Safari" to set size of window 1 to {1200, 900}'; sleep 2; shot 1-placed
echo "script in the page: $(js 'navigator.userAgent')"
echo "says: $(js 'document.getElementById("what").textContent')"
where() { js "(() => { const r = document.getElementById('$1').parentElement.getBoundingClientRect(); return Math.round(screenX + r.left + r.width / 2) + ', ' + Math.round(screenY + outerHeight - innerHeight + r.top + r.height / 2); })()"; }
choose() { # <field> <path> <all?> <name>
  js 'window.scrollTo(0, 0)' > /dev/null; local at; at=$(where "$1"); case "$at" in [0-9]*,*) ;; *) at=${2:+$FALLBACK};; esac; echo "click at $at: $(events "click at {$at}")"; sleep 5; shot "$4-panel"
  events 'keystroke "g" using {command down, shift down}'; sleep 3; events "keystroke \"$2\""; sleep 2; events 'key code 36'; sleep 3
  [ "$3" = all ] && { events 'keystroke "a" using command down'; sleep 2; }; shot "$4-chosen"; events 'key code 36'; sleep 8; shot "$4-done"
  echo "$4: $(js 'document.getElementById("what").textContent')"; echo "   $(js '(document.getElementById("report").shadowRoot.textContent.match(/[^\n]*(NotReadable|could not be read)[^\n]*/g) || []).slice(0, 3).join(" | ")')"
}
FALLBACK="190, 470" choose files "$PWD/one/nginx.conf" one 2-one
FALLBACK="190, 470" choose files "$PWD/keys/" all 3-many
FALLBACK="350, 470" choose folder "$PWD/folder" one 4-folder
