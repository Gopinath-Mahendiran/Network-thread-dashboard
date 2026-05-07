def _tokenize(self, regex):
        tokens = []
        i = 0
        L = len(regex)
        while i < L:
            c = regex[i]
            # handle common escape sequences like \s, \b, \t, \n, \r
            if c == "\\" and i + 1 < L:
                nxt = regex[i + 1]
                if nxt in ["s", "b", "t", "n", "r"]:
                    # Treat whitespace-related escapes as a single space
                    tokens.append(("LIT", " "))
                    i += 2
                    continue
            if c == "\\" and i+1 < L:
                # keep escape sequence as literal sequence (e.g., \x90 or \s or escaped char)
                nxt = regex[i+1]
                if nxt == "x" and i+3 < L and all(ch in "0123456789abcdefABCDEF" for ch in regex[i+2:i+4]):
                    # hex escape \xHH: convert to that byte as literal char
                    hexv = regex[i+2:i+4]
                    ch = chr(int(hexv, 16))
                    tokens.append(("LIT", ch))
                    i += 4
                    continue
                else:
                    tokens.append(("LIT", nxt))
                    i += 2
                    continue
            elif c in ("(", ")", "|", "*", "+", "?", "."):
                # if + follows a space, treat it as a literal (prevents malformed ' +' patterns)
                if c == "+" and i > 0 and regex[i - 1] == " ":
                    tokens.append(("LIT", "+"))
                    i += 1
                    continue
                tokens.append((c, c))
            else:
                tokens.append(("LIT", c))
            i += 1
        # insert explicit concat operator '.'
        output = []
        prev = None
        for t in tokens:
            if prev:
                prev_type = prev[0]
                cur_type = t[0]
                # skip concatenation if the next token is a literal '+' that follows whitespace
                if prev[1] == " " and cur_type == "LIT" and t[1] == "+":
                    output.append(t)
                    prev = t
                    continue
                if (prev_type in ("LIT", ")", "*", "+", "?")) and (cur_type in ("LIT", "(", ".")):
                    output.append((".", "."))
            output.append(t)
            prev = t
        return output
"""
Hybrid regex engine for the IDS.

This is a robust, simpler replacement for the previous custom NFA/DFA parser.
It uses Python's `re` to compile signatures and then runs `finditer()` over packet
payloads (decoded using latin1 so byte values are preserved).

Public API preserved for compatibility with existing CLI code:
- add_signature(label, regex)
- build()
- dfa_state_count (property)
- scan_payload(payload_bytes) -> list of {sig, offset, match}

Notes:
- This change intentionally removes the fragile hand-rolled regex tokenizer
  and NFA/DFA builder in favor of Python's battle-tested `re` engine.
- Inline flags such as (?i) are supported because they are handled by `re`.
"""

from typing import List, Tuple
import re


class RegexEngine:
    """A regex engine that compiles patterns with Python's `re` and matches against payloads.

    It keeps the previous public surface so `ids.cli` and other modules continue to work.
    """

    def __init__(self):
        # signatures: list of (label, regex_string)
        self.signatures: List[Tuple[str, str]] = []
        # compiled: list of (label, compiled_pattern)
        self.compiled: List[Tuple[str, re.Pattern]] = []
        self.built = False

    # ---------- Public API ----------
    def add_signature(self, label: str, regex: str):
        self.signatures.append((label, regex))

    def build(self):
        """Compile all signatures using Python's `re`.

        Invalid regexes are skipped with a clear message.
        """
        self.compiled = []
        for label, regex in self.signatures:
            try:
                # compile with DOTALL so '.' matches newlines; allow inline flags (like (?i)) in patterns
                pat = re.compile(regex, flags=re.DOTALL)
            except re.error as e:
                print(f"[ids] Skipping invalid regex for signature '{label}': {e}")
                continue
            self.compiled.append((label, pat))
        self.built = True

    @property
    def dfa_state_count(self) -> int:
        # For compatibility, return number of successfully compiled patterns
        return len(self.compiled)

    def scan_payload(self, payload_bytes: bytes):
        """Scan a payload (bytes) and return list of alerts.

        Each alert is a dict: {"sig": label, "offset": start_offset, "match": matched_text}
        Offsets are byte offsets relative to the start of payload_bytes (latin1 decode used).
        """
        alerts = []
        if not payload_bytes:
            return alerts

        # decode using latin1 to preserve byte-to-codepoint mapping 1:1
        text = payload_bytes.decode("latin1", errors="ignore")

        for label, pat in self.compiled:
            try:
                for m in pat.finditer(text):
                    start = m.start()
                    match_text = m.group(0)
                    alerts.append({"sig": label, "offset": start, "match": match_text})
            except re.error:
                # Shouldn't happen for compiled patterns, but skip defensively
                continue

        return alerts


# If this module is run directly, do a small smoke test when executed as a script.
if __name__ == "__main__":
    # tiny self-test
    e = RegexEngine()
    e.add_signature("s1", r"GET\s+/admin\b")
    e.add_signature("s2", r"MALW")
    e.build()
    sample = b"GET /admin HTTP/1.1\r\nHost: example\r\n"
    print("compiled:", e.dfa_state_count)
    print(e.scan_payload(sample))