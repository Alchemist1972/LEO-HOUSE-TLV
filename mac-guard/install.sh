#!/bin/bash
# התקנת MacGuard: מעתיק ל-~/.macguard, מריץ הגדרה ומפעיל ניטור רציף ברקע (כל 5 דקות)
set -e
cd "$(dirname "$0")"
PY=/usr/bin/python3
if ! $PY -c 'import sys' 2>/dev/null; then
  echo "נדרש Python 3. מתקין את כלי הפיתוח של אפל (אשר בחלון שייפתח), ואז הרץ שוב."
  xcode-select --install || true
  exit 1
fi
mkdir -p ~/.macguard && chmod 700 ~/.macguard
cp macguard.py ~/.macguard/macguard.py
$PY ~/.macguard/macguard.py setup

PLIST=~/Library/LaunchAgents/com.macguard.monitor.plist
mkdir -p ~/Library/LaunchAgents
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.macguard.monitor</string>
  <key>ProgramArguments</key><array>
    <string>$PY</string><string>$HOME/.macguard/macguard.py</string><string>run</string>
  </array>
  <key>StartInterval</key><integer>300</integer>
  <key>RunAtLoad</key><true/>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardErrorPath</key><string>$HOME/.macguard/error.log</string>
</dict></plist>
PL
launchctl bootout gui/$(id -u) "$PLIST" 2>/dev/null || true
launchctl bootstrap gui/$(id -u) "$PLIST"

echo
echo "מריץ סריקה ראשונה..."
$PY ~/.macguard/macguard.py scan
echo
echo "✅ MacGuard מותקן ופועל ברקע, ובודק כל 5 דקות."
echo "   סריקה ידנית:      python3 ~/.macguard/macguard.py scan"
echo "   אישור שינוי תקין:  python3 ~/.macguard/macguard.py accept"
echo "   בדיקת סיסמה:      python3 ~/.macguard/macguard.py check-password"
