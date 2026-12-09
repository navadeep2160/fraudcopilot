"""Check a message:  python scripts/check_message.py "text"   (or pipe text in)"""
import json, sys
from fraudcopilot.shield import message

text = sys.argv[1] if len(sys.argv) > 1 else sys.stdin.read()
print(json.dumps(message.check(text), indent=2, ensure_ascii=False))
