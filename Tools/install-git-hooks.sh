#!/bin/sh
# NetGuard: turn on the privacy hooks in this clone. Run once after cloning.
set -e
cd "$(git rev-parse --show-toplevel)"
chmod +x .githooks/*
git config core.hooksPath .githooks
[ -f .privacy-blocklist ] || cat > .privacy-blocklist <<'LIST'
# Private terms that must never appear in the repository: one per line.
# This file is git-ignored and never committed.
# List, for example:
#   - your full name, LLC name, usernames, street, town
#   - your Wi-Fi network names (SSIDs), home and office
#   - the MAC address of your router, Mac, Flipper and Wi-Fi board
#     (any notation; the check matches all of them)
#   - your Flipper's name, your hostname (from System Settings > Sharing)
#   - personal email addresses
LIST
echo "Privacy hooks are on. Add your private terms to .privacy-blocklist."
echo "Also set a noreply email: git config user.email 12345678+your-username@users.noreply.github.com"
