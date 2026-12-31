#!/usr/bin/env python3
"""openvps-resolv-check: read /etc/resolv.conf before DNS stops working.

Reports the settings that break name resolution or silently change how it
behaves: no nameserver at all, an address that is not an IP, more than three
nameservers, a port on a nameserver line, a timeout or attempts value the
resolver will not honour, too many search domains, domain together with
search, and directives the resolver ignores.

Pure Python 3, no dependencies.
"""

import argparse
import ipaddress
import json
import re
import sys

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

IGNORE_RE = re.compile(r"^#\s*openvps-ignore:?\s*(.+)$", re.I)
DIRECTIVES = ("nameserver", "domain", "search", "sortlist", "options")
LIMITS = {
    "timeout": (30, "seconds"),
    "attempts": (5, "tries"),
    "ndots": (15, "dots"),
}


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def check(text):
    findings = []

    def add(line, severity, rule, message):
        findings.append({"line": line, "severity": severity, "rule": rule, "message": message})

    silenced = set()
    nameservers = []
    searches = []
    options = {}
    has_domain = False

    for number, raw in enumerate(text.splitlines(), 1):
        match = IGNORE_RE.match(raw.strip())
        if match:
            silenced |= {part.strip().lower() for part in re.split(r"[,\s]+", match.group(1)) if part.strip()}
            continue
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        keyword = parts[0].lower()
        if keyword not in DIRECTIVES:
            add(number, "low", "unknown-directive", "'%s' is not a resolver directive, so it is ignored" % parts[0])
            continue
        if keyword == "nameserver":
            if len(parts) < 2:
                add(number, "high", "bad-nameserver", "nameserver with no address")
                continue
            address = parts[1]
            if ":" in address and not is_ip(address):
                if is_ip(address.split(":")[0]):
                    add(number, "medium", "nameserver-port", "resolv.conf takes no port, drop ':%s'" % address.split(":", 1)[1])
                    address = address.split(":", 1)[0]
                else:
                    add(number, "high", "bad-nameserver", "'%s' is not an IP address" % address)
                    continue
            elif not is_ip(address):
                add(number, "high", "bad-nameserver", "'%s' is not an IP address" % address)
                continue
            nameservers.append((number, address))
        elif keyword == "search":
            searches.append((number, parts[1:]))
        elif keyword == "domain":
            has_domain = True
            if len(parts) < 2:
                add(number, "medium", "empty-domain", "domain with no value")
        elif keyword == "sortlist":
            add(number, "low", "obsolete-sortlist", "sortlist is obsolete and most resolvers ignore it")
        elif keyword == "options":
            for piece in parts[1:]:
                if ":" in piece:
                    name, value = piece.split(":", 1)
                    name = name.lower()
                    if name in LIMITS:
                        limit, unit = LIMITS[name]
                        if not value.isdigit():
                            add(number, "high", "bad-option-value", "%s '%s' is not a number" % (name, value))
                            continue
                        number_value = int(value)
                        if name == "timeout" and number_value == 0:
                            add(number, "high", "bad-option-value", "timeout 0 gives up before the first answer")
                        elif number_value > limit:
                            add(
                                number,
                                "medium",
                                "option-out-of-range",
                                "%s %d is above the %d %s a resolver uses" % (name, number_value, limit, unit),
                            )
                    options[name] = value
                else:
                    options[piece.lower()] = ""

    if not nameservers:
        add(1, "high", "no-nameserver", "no nameserver, so nothing resolves")
    elif len(nameservers) > 3:
        add(
            nameservers[3][0],
            "medium",
            "too-many-nameservers",
            "%d nameservers, and a resolver reads the first three" % len(nameservers),
        )
    if len(nameservers) == 1 and "rotate" in options:
        add(nameservers[0][0], "low", "rotate-single", "options rotate with one nameserver does nothing")

    for number, domains in searches:
        if not domains:
            add(number, "medium", "empty-search", "search with no domain")
        elif len(domains) > 6:
            add(number, "medium", "search-too-long", "%d search domains, and a resolver reads six" % len(domains))
    if has_domain and searches:
        add(1, "low", "domain-with-search", "domain and search together, and search wins")

    unique = []
    seen = set()
    for finding in findings:
        if "all" in silenced or finding["rule"] in silenced:
            continue
        key = (finding["line"], finding["rule"], finding["message"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda item: (SEVERITY_ORDER[item["severity"]], item["line"]))
    return unique


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read /etc/resolv.conf before DNS stops working.")
    parser.add_argument("path", help="resolv.conf to check, or - for stdin")
    parser.add_argument(
        "--fail-on",
        choices=["high", "any", "none"],
        default="high",
        help="when to exit 1: on high findings (default), any finding, or never",
    )
    parser.add_argument("--json", action="store_true", help="machine readable output")
    args = parser.parse_args(argv)

    if args.path == "-":
        text = sys.stdin.read()
        name = "<stdin>"
    else:
        name = args.path
        try:
            with open(args.path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as error:
            sys.stderr.write("cannot read %s: %s\n" % (args.path, error.strerror or error))
            return 2

    findings = check(text)
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding["severity"]] += 1

    if args.fail_on == "none":
        failed = False
    elif args.fail_on == "any":
        failed = bool(findings)
    else:
        failed = counts["high"] > 0

    if args.json:
        print(
            json.dumps(
                {"file": name, "findings": findings, "summary": counts, "failed": failed},
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(name)
        for finding in findings:
            print(
                "  line %-4d %-6s %-22s %s"
                % (finding["line"], finding["severity"].upper(), finding["rule"], finding["message"])
            )
        print("")
        print("summary: %d high, %d medium, %d low" % (counts["high"], counts["medium"], counts["low"]))
        if failed:
            print("FAILED: findings at the %s level" % args.fail_on)
        else:
            print("OK: nothing at the %s level" % args.fail_on)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
