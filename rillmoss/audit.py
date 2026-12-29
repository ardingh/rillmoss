"""Compare static domain routes before installing a daily candidate."""
from collections import Counter
import fnmatch
import json

from .guard import DomainRoutes, domain_probes
from .parse import rule


def domain_entries(conf):
    """Read only generated domain lines, keeping their relative priority."""
    section = conf.split("[Rule]\n", 1)[1].split("\n[", 1)[0]
    for line in section.splitlines():
        if line.startswith("DOMAIN"):
            kind, value, policy = line.split(",")
            yield rule(f"{kind},{value}"), policy, ""


def pattern_probes(pattern, target):
    """Try both a literal prefix and wildcard labels joined to a known suffix."""
    if pattern.kind == "DOMAIN-KEYWORD":
        yield "check-" + pattern.value + "-check." + target
        yield pattern.value.strip(".-") + "." + target
    elif pattern.kind == "DOMAIN-WILDCARD":
        labels = pattern.value.split(".")
        for i in range(1, len(labels) + 1):
            prefix = ".".join(labels[:i]).replace("*", "check").replace("?", "a")
            host = prefix + "." + target
            if fnmatch.fnmatchcase(host, pattern.value):
                yield host


def conflicts(entries, routes, overseas, targets):
    """Keep exact identities so an existing exception cannot cover a new one."""
    found = set()
    overseas_routes = DomainRoutes([(r, "Overseas", sid) for r, sid in overseas
                                    if r.kind == "DOMAIN-SUFFIX"])
    for r, sid in overseas:
        for host in domain_probes(r):
            hit = routes.match(host)
            if hit and hit[1] == "DIRECT":
                found.add(("overseas-shadowed", host, sid, r.render("Overseas"), hit[0].render("DIRECT")))
    for r, policy, _ in entries:
        if policy == "DIRECT":
            for host in domain_probes(r):
                proxy = overseas_routes.match(host)
                hit = routes.match(host)
                if proxy and proxy[0] != r and hit and hit[1] == "DIRECT":
                    found.add(("direct-child", host, proxy[2], proxy[0].render("Overseas"),
                               hit[0].render("DIRECT")))
        if policy not in {"DIRECT", "Overseas"} or r.kind not in {"DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
            continue
        expected = "DIRECT" if policy == "Overseas" else "Overseas"
        for target in targets[expected]:
            for host in pattern_probes(r, target):
                hit = routes.match(host)
                if hit and hit[:2] == (r, policy):
                    found.add(("pattern", host, target, expected, r.render(policy)))
    return found


def base_conflicts(root, entries, routes, targets):
    def read(name):
        return json.loads((root / name).read_bytes())

    manifest = read("snapshot/inputs/sources.json")
    report = read("reports/build.json")
    sources = {s["source"] for s in manifest["base_order"] if s.get("policy") == "Overseas"}
    # A new DIRECT rule can remove the matching Overseas line at deduplication.
    # Include that lost intent even if the rendered configuration did not change.
    overseas = [(r, "config") for r, p, _ in entries if p == "Overseas"]
    overseas += [(rule(row["rule"]), row["removed"]) for row in report["duplicates"]
                 if row["removed"] in sources and row["rule"].startswith("DOMAIN")]
    return conflicts(entries, routes, overseas, targets)


def compare(previous, candidate, *, advertising=False):
    """GeoIP depends on device DNS. Never report an unresolved host as Overseas."""
    name = "rillmoss-ad.conf" if advertising else "rillmoss.conf"
    if advertising and not (previous / name).exists():
        return dict(initial=True)
    before = (previous / name).read_text()
    after = (candidate / name).read_text()
    old = list(domain_entries(before))
    new = list(domain_entries(after))
    left, right = DomainRoutes(old), DomainRoutes(new)
    report = dict(previous=before.splitlines()[0].split()[-1], changes=[], totals={})
    if not advertising:
        # Compare both versions on identical targets, including newly added probes.
        personal = json.loads((candidate / "snapshot/inputs/personal.json").read_bytes())
        domestic = personal["direct_routing"]["domestic_targets"]
        targets = {"DIRECT": {h for hosts in domestic.values() for h in hosts},
                   "Overseas": set(personal["overseas_targets"]) |
                   {"github.com", "registry.npmjs.org", "www.google.com", "branch.io", "bytedapm.com"}}
        prior = base_conflicts(previous, old, left, targets)
        current = base_conflicts(candidate, new, right, targets)
        report.update(new_conflicts=sorted(current - prior), resolved_conflicts=sorted(prior - current))
    if old == new:
        return report
    hosts = {h for entries in (old, new) for r, _, _ in entries for h in domain_probes(r)}

    def policy(routes, host):
        match = routes.match(host)
        return match[1] if match else "IP/GeoIP/FINAL"

    totals = Counter()
    for host in sorted(hosts):
        a, b = policy(left, host), policy(right, host)
        if a != b:
            totals[f"{a} -> {b}"] += 1
            report["changes"].append(dict(host=host, before=a, after=b))
    report.update(totals=dict(totals), checked_hosts=len(hosts))
    return report
