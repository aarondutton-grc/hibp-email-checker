"""
HIBP email checker
---------------
Have I Been Pwned (HIBP) v3 API — Email Breach Checker
Home lab script for checking if an email address appears in known data breaches.
coded using Claude AI

Author: Aaron Dutton
License: MIT

config:
add your HIBP key to .env
HIBP_API_KEY=
Test API key: 00000000000000000000000000000000

Usage:
if you do not specify an email address on execution it will run against test email addresses
Test email addresses (test api key only works with emails from test email domain):
  - account-exists@hibp-integration-tests.com  → returns breaches
  - spam-list-only@hibp-integration-tests.com  → spam list breach
  - stealer-log@hibp-integration-tests.com     → stealer log result

When you're ready to go live, the only change needed is swapping the API key
with your personal one in the config section below
then you can immediately run it against any real address:
  python Hibp_email_checker.py youraddress@gmail.com
  python Hibp_email_checker.py email1@example.com email2@example.com email3@example.com

Docs: https://haveibeenpwned.com/API/v3

requirements:
pip install python-dotenv
See requirements.txt for the full dependency list.

bulk mode:
pass multiple email addresses as CLI arguments to run a bulk check:
  python hibp_email_checker.py email1@example.com email2@example.com
one address → full details; two or more → names-only bulk check with rate-limit delay.
bulk runs are intentionally names-only (truncated) to stay within rate limits.
delay defaults to 1.6s to stay safely under the HIBP rate limit of 10 requests per minute.
you can also call check_bulk() directly in the script or import it.

function notes:
check_email()   — truncate=True returns names only; truncate=False returns full breach detail
check_single()  — full_details=True returns full detail (opposite naming convention to check_email)
check_bulk()    — always runs truncated/names-only regardless of arguments; call check_single()
                  in a loop if you need full detail on multiple addresses

security:
note this tool does not make use of email address hashing feature
K-anonymity that keeps your email address private by hashing it
and only sending over the first few characters of the hash
the system responds will all matches and it is matched up on
the client side.  This feature requires a higher tier paid account.
This tool uses the full email address.
With a paid account you can check if an email is part of a public breach
without proving ownership of the email.
To see if an email is part of sensitive breaches (e.g., adult websites, illicit forums),
you must verify ownership of that inbox by clicking a verification link sent to that email.

GRC:
if your email address appears in a known breach you may want to
change the password if you have not done so since the breach.
Enable MFA on the vendor site if available
if the breach is recent check if there are vendor logs of user
logins and activity that you can review
"""

import sys
import time
import urllib.parse
import urllib.request
import urllib.error
import json
import os
from dotenv import load_dotenv

load_dotenv()  # Loads variables from .env into environment

# ── Configuration ─────────────────────────────────────────────────────────────

API_KEY    = (os.environ.get("HIBP_API_KEY", "00000000000000000000000000000000") )  # Replace with your paid key for real lookups
BASE_URL   = "https://haveibeenpwned.com/api/v3"
USER_AGENT = "hibp-home-lab-checker"              # Required by HIBP — identify your app

# ── Core API call ──────────────────────────────────────────────────────────────

def check_email(email: str, truncate: bool = False) -> list[dict] | None:
    """
    Query HIBP for breaches associated with an email address.

    Args:
        email:    The email address to check.
        truncate: If True, returns only breach names (faster, smaller payload).
                  If False, returns full breach details.

    Returns:
        List of breach dicts if breaches found, empty list if clean, None on error.
    """
    encoded_email = urllib.parse.quote(email, safe="")
    truncate_param = "true" if truncate else "false"
    url = f"{BASE_URL}/breachedaccount/{encoded_email}?truncateResponse={truncate_param}"

    req = urllib.request.Request(url, headers={
        "hibp-api-key": API_KEY,
        "user-agent":   USER_AGENT,
    })

    try:
        with urllib.request.urlopen(req) as response:
            data = json.loads(response.read().decode())
            return data  # 200 OK — breaches found

    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []   # No breaches found — good news
        elif e.code == 401:
            if API_KEY == "00000000000000000000000000000000":
                print("[ERROR] The test API key only works with @hibp-integration-tests.com addresses.")
                print("        To query real email addresses, sign up for a paid key at:")
                print("        https://haveibeenpwned.com/API/Key")
            else:
                print("[ERROR] Invalid API key. Check your hibp-api-key value.")
        elif e.code == 403:
            print("[ERROR] Forbidden — check your user-agent header.")
        elif e.code == 429:
            retry_after = e.headers.get("retry-after", "unknown")
            print(f"[ERROR] Rate limited. Retry after {retry_after} seconds.")
        else:
            print(f"[ERROR] HTTP {e.code}: {e.reason}")
        return None

    except urllib.error.URLError as e:
        print(f"[ERROR] Network error: {e.reason}")
        return None


# ── Output formatting ──────────────────────────────────────────────────────────

def print_results(email: str, breaches: list[dict] | None, truncated: bool) -> None:
    """Pretty-print breach results to the console."""
    print()
    print("=" * 60)
    print(f"  Email : {email}")
    print("=" * 60)

    if breaches is None:
        print("  Result: Query failed (see error above)")
        return

    if not breaches:
        print("  Result: ✅ No breaches found — this address looks clean.")
        return

    count = len(breaches)
    print(f"  Result: ⚠️  Found in {count} breach{'es' if count != 1 else ''}.\n")

    for i, breach in enumerate(breaches, start=1):
        name = breach.get("Name", "Unknown")
        if truncated:
            print(f"  [{i:>2}] {name}")
        else:
            title       = breach.get("Title", name)
            domain      = breach.get("Domain", "N/A")
            date        = breach.get("BreachDate", "Unknown")
            pwn_count   = breach.get("PwnCount", 0)
            data_classes = breach.get("DataClasses", [])
            verified    = "Yes" if breach.get("IsVerified") else "No"
            sensitive   = "Yes" if breach.get("IsSensitive") else "No"

            print(f"  [{i:>2}] {title}")
            print(f"       Domain    : {domain}")
            print(f"       Breached  : {date}")
            print(f"       Accounts  : {pwn_count:,}")
            print(f"       Verified  : {verified}  |  Sensitive: {sensitive}")
            if data_classes:
                classes_str = ", ".join(data_classes)
                print(f"       Data Types: {classes_str}")
            print()

    print("=" * 60)


# ── Single-email helper ────────────────────────────────────────────────────────

def check_single(email: str, full_details: bool = True) -> None:
    """Check a single email and print results."""
    print(f"\nQuerying HIBP for: {email} ...")
    results = check_email(email, truncate=not full_details)
    print_results(email, results, truncated=not full_details)


# ── Bulk check helper ──────────────────────────────────────────────────────────

def check_bulk(emails: list[str], delay: float = 1.6) -> None:
    """
    Check multiple email addresses with a delay between requests.

    Args:
        emails: List of email addresses to check.
        delay:  Seconds to wait between requests (HIBP rate-limits the free tier).
                Default 1.6s keeps you safely under 10 RPM.
    """
    print(f"\nBulk checking {len(emails)} email(s) — {delay}s delay between requests.\n")
    for i, email in enumerate(emails):
        check_single(email, full_details=False)  # names-only for bulk to stay fast
        if i < len(emails) - 1:
            time.sleep(delay)

    print("\nBulk check complete.")


# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # ── Test addresses provided by HIBP for use with the test API key ──────────
    # Correct domain is hibp-integration-tests.com (not hibp-integration-testing.com)
    TEST_EMAILS = [
        "account-exists@hibp-integration-tests.com",   # Should return breaches
        "spam-list-only@hibp-integration-tests.com",   # Spam list breach only
        "stealer-log@hibp-integration-tests.com",      # Stealer log result
    ]

    if len(sys.argv) > 2:
        # Usage: python hibp_email_checker.py email1@example.com email2@example.com ...
        targets = sys.argv[1:]
        check_bulk(targets)
    elif len(sys.argv) == 2:
        # Usage: python hibp_email_checker.py user@example.com
        target = sys.argv[1]
        check_single(target, full_details=True)
    else:
        # Default: run against HIBP test addresses with full details
        print("No email provided — running against HIBP test addresses.")
        print("Usage: python hibp_email_checker.py <email>")
        print("       python hibp_email_checker.py <email1> <email2> ...")

        # Bulk check all test addresses (names only, respects rate limit)
        check_bulk(TEST_EMAILS, delay=1.6)
