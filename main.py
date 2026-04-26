#!/usr/bin/env python3
"""
Advanced Password Strength Tester
A cybersecurity tool to analyze passwords and generate strong ones.

Features:
- Password strength analysis (entropy + score)
- Real-time breach check using Have I Been Pwned
- Strong password generator
- Colorful terminal output
"""

import math
import hashlib
import requests
import argparse
import secrets
import string
from colorama import init, Fore, Style

# Initialize colorama
init(autoreset=True)


def generate_strong_password(length: int = 16) -> str:
    """Generate a strong random password with guaranteed character variety."""
    letters = string.ascii_letters
    digits = string.digits
    special = "!@#$%^&*()_+-=[]{}|;:,.<>/?~"

    # Guarantee at least one of each type
    password = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(digits),
        secrets.choice(special)
    ]

    # Fill the rest randomly
    all_chars = letters + digits + special
    password += [secrets.choice(all_chars) for _ in range(length - 4)]

    # Shuffle to avoid predictable pattern
    secrets.SystemRandom().shuffle(password)

    return ''.join(password)


def analyze_password(password: str) -> dict:
    """Analyze password and return all metrics as a dictionary."""
    length = len(password)

    # Character type checks
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>/?~" for c in password)

    # Entropy calculation
    pool_size = 0
    if has_upper: pool_size += 26
    if has_lower: pool_size += 26
    if has_digit: pool_size += 10
    if has_special: pool_size += 32

    entropy = math.log2(pool_size ** length) if length > 0 and pool_size > 0 else 0

    # Strength Score (0-100)
    score = min(length * 5, 40)
    if has_upper: score += 15
    if has_lower: score += 15
    if has_digit: score += 15
    if has_special: score += 20
    if length >= 12: score += 10
    if length >= 16: score += 10
    score = min(score, 100)

    # Strength label
    if entropy < 40:
        strength = "Weak"
    elif entropy < 60:
        strength = "Medium"
    elif entropy < 80:
        strength = "Good"
    else:
        strength = "Excellent"

    return {
        "password": password,
        "length": length,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_special": has_special,
        "entropy": round(entropy, 2),
        "score": score,
        "strength": strength
    }


def print_password_analysis(results: dict):
    """Print formatted analysis with colors."""
    print(f"\n{Fore.CYAN}{Style.BRIGHT}=== Password Analysis ===")

    print(f"Your password has {results['length']} characters")
    print(f"Has uppercase:      {'Yes' if results['has_upper'] else 'No'}")
    print(f"Has lowercase:      {'Yes' if results['has_lower'] else 'No'}")
    print(f"Has digit:          {'Yes' if results['has_digit'] else 'No'}")
    print(f"Has special char:   {'Yes' if results['has_special'] else 'No'}")

    print(f"\n{Fore.CYAN}Password strength (entropy): {results['strength']}")
    print(Style.BRIGHT + f"Your password entropy is {results['entropy']:.2f} bits")

    # Color score based on value
    if results['score'] >= 85:
        score_color = Fore.GREEN
    elif results['score'] >= 70:
        score_color = Fore.YELLOW
    else:
        score_color = Fore.RED

    print(score_color + Style.BRIGHT + f"Overall strength score: {results['score']}/100")

    # Suggestions
    if results['score'] < 50:
        print(Fore.RED + "Weak password. Make it longer and add variety.")
    elif results['score'] < 70:
        print(Fore.YELLOW + "Moderate. Add special characters and increase length.")
    elif results['score'] < 85:
        print(Fore.LIGHTGREEN_EX + "Good. Consider making it even longer.")
    else:
        print(Fore.GREEN + Style.BRIGHT + "🎉 Excellent password!")


def check_breach_status(password: str):
    """Check if password has been breached using Have I Been Pwned."""
    print(f"\n{Fore.CYAN}🔍 Checking breach status...")

    try:
        sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        headers = {'User-Agent': 'Password-Strength-Tester'}

        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()

        breached = any(line.startswith(suffix) for line in response.text.splitlines())

        if breached:
            print(Fore.RED + Style.BRIGHT + "❌ BREACHED: This password has been found in data breaches!")
            print(Fore.RED + "   Change it immediately!")
        else:
            print(Fore.GREEN + Style.BRIGHT + "✅ Safe: This password has not been found in known breaches.")

    except Exception as e:
        print(Fore.YELLOW + f"⚠️  Could not check breach status: {e}")
        print(Fore.YELLOW + "   You can still rely on the strength score.")


def main():
    """Main entry point of the application."""
    parser = argparse.ArgumentParser(description="Advanced Password Strength Tester")
    parser.add_argument("-p", "--password", type=str, help="Password to analyze")
    parser.add_argument("-g", "--generate", action="store_true", 
                       help="Generate a strong random password and analyze it")

    args = parser.parse_args()

    if args.password:
        password = args.password
        print(Fore.BLUE + Style.BRIGHT + f"Testing password: {password}")
    elif args.generate:
        password = generate_strong_password()
        print(Fore.BLUE + Style.BRIGHT + f"Generated password: {password}")
    else:
        password = input("Enter your password: ")

    # Analyze and display
    results = analyze_password(password)
    print_password_analysis(results)

    # Check for breaches
    check_breach_status(password)


if __name__ == "__main__":
    main()