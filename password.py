# -*- coding: utf-8 -*-
"""
Created on Sun May 24 18:18:17 2026

@author: Renuka
"""

#!/usr/bin/env python3
"""
PASSWORD STRENGTH CHECKER - Cybersecurity Project
Analyzes password strength with detailed feedback.
Usage: python password_checker.py
"""

import re
import math
import string
import hashlib
import urllib.request
import urllib.error


# ─────────────────────────────────────────
#  COMMON WEAK PASSWORDS
# ─────────────────────────────────────────
COMMON_PASSWORDS = {
    "password", "123456", "password123", "admin", "letmein",
    "qwerty", "abc123", "monkey", "1234567890", "iloveyou",
    "welcome", "login", "master", "dragon", "passw0rd",
    "sunshine", "princess", "football", "shadow", "superman",
    "12345678", "123456789", "password1", "hello", "charlie"
}

# Keyboard patterns to detect
KEYBOARD_PATTERNS = [
    "qwerty", "qwertyuiop", "asdfgh", "asdfghjkl",
    "zxcvbn", "zxcvbnm", "1234567890", "0987654321",
    "qazwsx", "wsxedc", "edcrfv"
]


def print_banner():
    print("=" * 55)
    print("    PASSWORD STRENGTH CHECKER - Security Tool")
    print("=" * 55)


def calculate_entropy(password):
    """Calculate Shannon entropy of the password."""
    charset_size = 0
    if re.search(r'[a-z]', password): charset_size += 26
    if re.search(r'[A-Z]', password): charset_size += 26
    if re.search(r'[0-9]', password): charset_size += 10
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>/?`~]', password):
        charset_size += 32
    if charset_size == 0:
        return 0
    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 2)


def check_haveibeenpwned(password):
    """Check if password appears in known data breaches (k-anonymity)."""
    try:
        sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={"User-Agent": "PasswordChecker/1.0"})
        with urllib.request.urlopen(req, timeout=5) as response:
            hashes = response.read().decode()
        for line in hashes.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count)
        return 0
    except Exception:
        return -1  # -1 = couldn't check (no internet)


def analyze_password(password):
    """Full analysis of password strength."""
    results = {
        "length": len(password),
        "entropy": calculate_entropy(password),
        "checks": {},
        "penalties": [],
        "suggestions": [],
        "score": 0,
        "strength": ""
    }

    checks = results["checks"]
    penalties = results["penalties"]
    suggestions = results["suggestions"]
    score = 0

    # ── Length checks ──
    length = len(password)
    if length >= 16:
        checks["length_16+"] = True
        score += 30
    elif length >= 12:
        checks["length_12+"] = True
        score += 20
    elif length >= 8:
        checks["length_8+"] = True
        score += 10
    else:
        checks["length_8+"] = False
        suggestions.append("Use at least 8 characters (12+ recommended)")

    # ── Character variety ──
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'[0-9]', password))
    has_symbol = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>/?`~]', password))

    checks["lowercase"] = has_lower
    checks["uppercase"] = has_upper
    checks["digits"] = has_digit
    checks["symbols"] = has_symbol

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 10

    if not has_lower: suggestions.append("Add lowercase letters")
    if not has_upper: suggestions.append("Add uppercase letters")
    if not has_digit: suggestions.append("Add numbers")
    if not has_symbol: suggestions.append("Add special characters (!@#$...)")

    # ── Common password check ──
    if password.lower() in COMMON_PASSWORDS:
        checks["not_common"] = False
        penalties.append("This is a very common password!")
        score -= 40
    else:
        checks["not_common"] = True
        score += 10

    # ── Keyboard pattern check ──
    pw_lower = password.lower()
    pattern_found = any(pat in pw_lower for pat in KEYBOARD_PATTERNS)
    checks["no_keyboard_pattern"] = not pattern_found
    if pattern_found:
        penalties.append("Contains keyboard pattern (e.g. qwerty, 12345)")
        suggestions.append("Avoid keyboard patterns")
        score -= 15

    # ── Repeated characters check ──
    if re.search(r'(.)\1{2,}', password):
        checks["no_repeats"] = False
        penalties.append("Contains repeated characters (aaa, 111...)")
        suggestions.append("Avoid repeating the same character 3+ times")
        score -= 10
    else:
        checks["no_repeats"] = True

    # ── Dictionary-style words ──
    common_words = ["pass", "word", "admin", "user", "login", "test", "name"]
    word_found = any(w in pw_lower for w in common_words)
    checks["no_dictionary_words"] = not word_found
    if word_found:
        penalties.append("Contains common word (pass, admin, user...)")
        suggestions.append("Avoid common words")
        score -= 10

    # ── Entropy bonus ──
    entropy = results["entropy"]
    if entropy >= 80:
        score += 20
    elif entropy >= 60:
        score += 10
    elif entropy >= 40:
        score += 5

    # ── Clamp score ──
    score = max(0, min(100, score))
    results["score"] = score

    # ── Strength label ──
    if score >= 80:
        results["strength"] = "VERY STRONG 🟢"
    elif score >= 60:
        results["strength"] = "STRONG 🟡"
    elif score >= 40:
        results["strength"] = "MODERATE 🟠"
    elif score >= 20:
        results["strength"] = "WEAK 🔴"
    else:
        results["strength"] = "VERY WEAK ❌"

    return results


def print_results(password, results):
    print("\n" + "─" * 55)
    print(f"  Password : {'*' * len(password)} ({len(password)} chars)")
    print(f"  Entropy  : {results['entropy']} bits")
    print(f"  Score    : {results['score']}/100")
    print(f"  Strength : {results['strength']}")
    print("─" * 55)

    print("\n  CHECKS:")
    icons = {True: "  ✅", False: "  ❌"}
    labels = {
        "length_8+": "At least 8 characters",
        "length_12+": "At least 12 characters",
        "length_16+": "At least 16 characters",
        "lowercase": "Contains lowercase letters",
        "uppercase": "Contains uppercase letters",
        "digits": "Contains numbers",
        "symbols": "Contains special characters",
        "not_common": "Not a common password",
        "no_keyboard_pattern": "No keyboard patterns",
        "no_repeats": "No repeated characters",
        "no_dictionary_words": "No common words",
    }
    for key, passed in results["checks"].items():
        label = labels.get(key, key)
        print(f"{icons[passed]}  {label}")

    if results["penalties"]:
        print("\n  ⚠️  WARNINGS:")
        for p in results["penalties"]:
            print(f"    • {p}")

    if results["suggestions"]:
        print("\n  💡 SUGGESTIONS:")
        for s in results["suggestions"]:
            print(f"    • {s}")


def main():
    print_banner()

    while True:
        print("\n  Options:")
        print("  1. Check a password")
        print("  2. Check + breach lookup (needs internet)")
        print("  3. Exit")
        choice = input("\n  Choose [1/2/3]: ").strip()

        if choice == "3":
            print("\n  Goodbye!\n")
            break

        if choice not in ("1", "2"):
            print("  Invalid choice.")
            continue

        # Hide input
        try:
            import getpass
            password = getpass.getpass("\n  Enter password (hidden): ")
        except Exception:
            password = input("\n  Enter password: ")

        if not password:
            print("  No password entered.")
            continue

        results = analyze_password(password)
        print_results(password, results)

        if choice == "2":
            print("\n  Checking breach database...", end=" ", flush=True)
            count = check_haveibeenpwned(password)
            if count == -1:
                print("⚠️  Could not connect (no internet)")
            elif count == 0:
                print(f"✅ Not found in any known breaches")
            else:
                print(f"❌ Found {count:,} times in data breaches! Change it now!")

        again = input("\n  Check another? [y/n]: ").strip().lower()
        if again != "y":
            print("\n  Goodbye!\n")
            break


if __name__ == "__main__":
    main()