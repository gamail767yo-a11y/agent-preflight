"""Standalone opt-in check. Exit 3=registered response authenticated; 2=unknown."""
import json
import sys
from cooperative_http import registration_from_stream, check, unknown, protocol_exit

def main():
    try:
        reg=registration_from_stream(sys.stdin.buffer)
        result=check(reg)
    except (ValueError, TypeError, UnicodeError, OSError, RecursionError):
        result=unknown("invalid_registration")
    print(json.dumps(result,sort_keys=True))
    return protocol_exit(result)

if __name__=="__main__":
    raise SystemExit(main())
