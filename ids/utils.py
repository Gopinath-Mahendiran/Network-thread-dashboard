import time
import json

def log(msg):
    print("[ids %s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))

def format_alert(a: dict):
    s = "[ALERT] %s -> %s %s sig=%s offset=%d match=%r" % (
        a.get("src"), a.get("dst"), a.get("proto", ""),
        a.get("sig"), a.get("offset"), a.get("match")
    )
    return s