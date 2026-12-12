#!/usr/bin/env bash
# Full demo run. Pauses after each step so you can take a screenshot.
#   ./scripts/demo.sh                       interactive, with pauses
#   DEMO_NOPAUSE=1 ./scripts/demo.sh > demo_output.txt 2>&1     saves the whole run as a text backup
cd "$(dirname "$0")/.." || exit 1
source .venv/bin/activate
M="--model-pkl models/deploy_gb.pkl --model GB"
step()  { [ -z "$DEMO_NOPAUSE" ] && clear; echo "=== $1"; echo; }
pause() { echo; [ -z "$DEMO_NOPAUSE" ] && read -rp "[take your screenshot, then press Enter] " _; }
report_head() { sed -n "1,${2:-16}p" "reports/investigations/$(sha256sum "$1" | cut -c1-12)/report.md"; }
report_kb()   { sed -n '/Knowledge-base references/,$p' "reports/investigations/$(sha256sum "$1" | cut -c1-12)/report.md" | head -"${2:-18}"; }

step "1. Tests and knowledge-base coverage"
pytest -q 2>&1 | tail -3
python scripts/kb_gaps.py
pause

step "2. Knowledge base: every finding is sourced (ATT&CK Mobile + threat reports)"
python scripts/kb_report.py | head -40
pause

step "3. False alarms on 81 real open-source apps (saved sweep results)"
if [ -f sweep_kb.log ]; then grep "apps |" sweep_kb.log; else echo "sweep_kb.log not found: run the benign sweeps first"; fi
pause

step "4. A message with a fake bank link"
python scripts/fraudshield.py "ExampleBank: your KYC is pending. Verify now at http://examplebank-kyc.example.xyz/login"
pause

step "5. A QR image carrying a UPI payment link"
python scripts/fraudshield.py data/synthetic/qr/refund_lure.png
pause

step "6. A clean app for comparison (F-Droid)"
python -m fraudcopilot.cli investigate data/raw/benign/fdroid.apk $M
pause

step "7. The same app with a hidden APK inside (synthetic test file)"
python -m fraudcopilot.cli investigate data/synthetic/droppers/xor.apk $M
report_head data/synthetic/droppers/xor.apk 12
pause

step "7b. The knowledge-base references for that finding"
report_kb data/synthetic/droppers/xor.apk 22
pause

step "8. A file with falsified ZIP encryption flags (synthetic test file)"
python -m fraudcopilot.cli investigate data/synthetic/droppers/tampered.apk $M
report_head data/synthetic/droppers/tampered.apk 14
report_kb data/synthetic/droppers/tampered.apk 10
pause

echo "Demo finished."
