#!/bin/bash
PLIST=~/Library/LaunchAgents/com.macguard.monitor.plist
launchctl bootout gui/$(id -u) "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
for k in hibp-key imap-password telegram-token; do security delete-generic-password -s macguard -a $k >/dev/null 2>&1 || true; done
rm -rf ~/.macguard
echo "MacGuard הוסר."
