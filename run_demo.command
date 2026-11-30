#!/usr/bin/env zsh
cd /Users/manishkolluru/.gemini/antigravity/scratch/logsentinel || exit 1
clear
make all && ./logsentinel --demo
echo ""
echo "Launching interactive menu..."
./logsentinel
