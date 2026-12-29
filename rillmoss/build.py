"""Frozen policy plus selected upstream data produces one standalone file."""
from collections import Counter
import fnmatch
import ipaddress
import json

from . import guard, parse
from .parse import Invalid, Rule
from .fetch import digest


GROUPS = {"Overseas": "V3（vless+vision+reality）", "OpenAI": "V3 Static Residential",
          "Claude": "V3 Static Residential", "Muse": "V3 Static Residential"}
AI_SOURCES = {"Claude": ("claude-page", "claude-ips"),
              "OpenAI": ("openai-base", "openai-acl")}
MUSE_RULES = (Rule("DOMAIN-SUFFIX", "muse.ai"), Rule("DOMAIN-SUFFIX", "metaaivm.com"),
              Rule("DOMAIN-SUFFIX", "meta.ai"),
              Rule("DOMAIN-SUFFIX", "metaaiusercontent.com"), Rule("DOMAIN-SUFFIX", "ecto1usercontent.com"),
              Rule("DOMAIN-SUFFIX", "meta-agents-apps.workers.dev"), Rule("DOMAIN-SUFFIX", "meta.com"),
              Rule("DOMAIN-SUFFIX", "facebook.com"), Rule("DOMAIN-SUFFIX", "instagram.com"),
              Rule("DOMAIN-SUFFIX", "fbcdn.net"), Rule("DOMAIN-SUFFIX", "facebook.net"),
              Rule("DOMAIN-SUFFIX", "fbsbx.com"), Rule("DOMAIN-SUFFIX", "cdninstagram.com"),
              Rule("DOMAIN-SUFFIX", "igcdn.com"), Rule("DOMAIN-SUFFIX", "instagr.am"),
              Rule("DOMAIN-SUFFIX", "threads.net"), Rule("DOMAIN-SUFFIX", "threads.com"),
              Rule("DOMAIN-SUFFIX", "messenger.com"), Rule("DOMAIN-SUFFIX", "fb.com"),
              Rule("DOMAIN-SUFFIX", "fb.me"), Rule("DOMAIN-SUFFIX", "m.me"),
              Rule("DOMAIN-SUFFIX", "tfbnw.net"))
UPDATE_URL = "https://raw.githubusercontent.com/ardingh/rillmoss/main/rillmoss.conf"
THS = ["10jqka.com.cn", "hexin.cn"] + [f"{x}.10jqka.com.cn" for x in
       ("data", "t", "news", "q", "basic", "moni", "upass", "user", "search", "5188.money")]
IP_KINDS = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}


def ensure_no_resolve(r):
    if r.kind in IP_KINDS and "no-resolve" not in r.flags:
        return Rule(r.kind, r.value, (*r.flags, "no-resolve"))
    return r


def canonical(data):
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def parse_sources(raw, manifest, personal, *, excluded=None):
    parsed, counts = {}, {}
    exclusions = manifest["excluded_rules"]
    ordinary = {row["source"] for row in manifest["base_order"]
                if row.get("policy") in {"Overseas", "DIRECT"} and "source" in row}
    if not exclusions.keys() <= ordinary:
        raise Invalid("Exclusions must name ordinary routing sources")
    for source in manifest["sources"]:
        sid, fmt = source["id"], source["format"]
        text = parse.decode((raw / (sid + ".txt")).read_bytes())
        try:
            if fmt == "base":
                result = parse.sections(text)
                count = len(result["Rule"])
            elif fmt == "chatgpt":
                result = parse.chatgpt(text)
                count = len(result)
            elif fmt == "claude":
                result = parse.claude(text)
                count = len(result)
            elif fmt == "inbound":
                result = parse.inbound(text, personal["claude_inbound"])
                count = len(result)
            elif fmt == "rules":
                # Quantumult X lists omit no-resolve on IP/ASN rules; normalize for Shadowrocket
                # so mid-file IP rules never trigger local DNS resolution for later domain rules.
                result = [ensure_no_resolve(r) for r in
                          parse.rules(text, policy_column="/QuantumultX/" in source.get("path", ""))]
                count = len(result)
            else:
                raise Invalid("Unknown source format")
        except Invalid as e:
            raise Invalid(f"{sid}: {e}") from e
        # Retain the raw count for anomaly checks. All consumers (including
        # direct-scope protection in the ad variant) see the same effective list.
        if sid in exclusions:
            omit = {parse.rule(text) for text in exclusions[sid]}
            if fmt != "rules" or any(r.kind not in {"DOMAIN-KEYWORD", "DOMAIN-SUFFIX"} for r in omit):
                raise Invalid("Invalid domain exclusion")
            if excluded is not None:
                excluded.extend(dict(source=sid, rule=f"{r.kind},{r.value}", reason="reviewed exclusion")
                                for r in result if r in omit)
            result = [r for r in result if r not in omit]
        parsed[sid], counts[sid] = result, count
    return parsed, counts


def check_counts(counts, baseline):
    if baseline is None:
        raise Invalid("A reviewed count baseline is required")
    if set(counts) != set(baseline):
        raise Invalid("Source inventory differs from reviewed baseline")
    for sid, count in counts.items():
        old = baseline[sid]
        if not isinstance(old, int) or old <= 0 or count <= 0:
            raise Invalid(f"{sid}: invalid count baseline")
        if count * 5 < old * 4 or count * 2 > old * 3:
            raise Invalid(f"{sid}: abnormal rule count {old} -> {count}; review required")


def compose(parsed, manifest, personal):
    entries, seen, duplicates, removed = [], {}, [], []
    retained_policies = set()

    def add(r, policy, origin, required=False):
        r = ensure_no_resolve(r)
        # Parent-domain compaction is intentionally absent: THS keeps all 12 rows.
        # AI groups keep separate copies of shared rules regardless of priority.
        # Removing either group must not remove the other's coverage.
        keep_ai_copy = policy in {"OpenAI", "Claude"} and (r, policy) not in retained_policies
        if r in seen and not keep_ai_copy:
            duplicates.append(dict(rule=f"{r.kind},{r.value}", kept=seen[r], removed=origin))
            if required:
                raise Invalid("Duplicate required personal rule")
            return
        seen.setdefault(r, origin)
        retained_policies.add((r, policy))
        entries.append((r, policy, origin))

    add(Rule("DOMAIN", "humb.apple.com"), "DIRECT", "R01")
    probe = personal["claude_check_probe"]
    if probe != {"domain": "api64.ipify.org", "policy": "V3 Static Residential"}:
        raise Invalid("Claude Check probe must retain its exact residential route")
    add(Rule("DOMAIN", probe["domain"]), probe["policy"], "Claude Check probe", required=True)
    # AI first; broad Apple/China sources must not override shared dependencies.
    order = personal["ai_rule_order"]
    if order != ["Claude", "OpenAI"]:
        raise Invalid("AI rule order must preserve the approved Claude-first priority")
    for policy in order:
        for domain in personal.get(f"{policy.lower()}_domain_suffixes", []):
            add(parse.rule(f"DOMAIN-SUFFIX,{domain}"), policy, f"{policy} personal", required=True)
        for sid in AI_SOURCES[policy]:
            for r in parsed[sid]:
                if r.value == "humb.apple.com":
                    removed.append(dict(source=sid, rule=r.value, reason="Apple DIRECT exception"))
                    continue
                add(r, policy, sid)
    muse_rules = tuple(parse.rule(text) for text in personal["muse_rules"])
    if muse_rules != MUSE_RULES:
        raise Invalid("Muse rules must retain the twenty-two approved domain suffixes")
    for r in muse_rules:
        add(r, "Muse", "Muse", required=True)
    # Exact personal exceptions follow the residential groups. A conflict with Claude
    # must be reported by the guard, never solved by overriding its priority.
    ai_routes = guard.DomainRoutes(entries)
    for text in personal["direct_routing"]["priority_rules"]:
        r = parse.rule(text)
        if r.kind not in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"}:
            raise Invalid("Direct priority exceptions must be domain rules")
        for host in guard.domain_probes(r):
            winner = ai_routes.match(host)
            if winner and winner[1] in {"Claude", "OpenAI", "Muse"}:
                raise Invalid(f"Direct exception conflicts with {winner[1]}; AI unchanged: {text}")
        add(r, "DIRECT", "Direct exception", required=True)
    for domain in personal["apple_sync"]:
        add(Rule("DOMAIN-SUFFIX", domain), "DIRECT", "R01", required=True)
    for domain in personal["tonghuashun"]:
        add(Rule("DOMAIN-SUFFIX", domain), "DIRECT", "R03", required=True)
    add(Rule("DOMAIN-KEYWORD", "apimg.qunliao.info"), "REJECT", "R04", required=True)
    add(Rule("DOMAIN-SUFFIX", "bytedapm.com"), "Overseas", "TikTok exception", required=True)
    add(Rule("DOMAIN-SUFFIX", "snssdk.com"), "DIRECT", "DouYin exception", required=True)
    for row in manifest["base_order"]:
        if "source" in row:
            sid = row["source"]
            if sid == "openai-base":
                continue
            for r in parsed[sid]:
                if row["policy"] != "DIRECT" and (r.value == "snssdk.com" or r.value.endswith(".snssdk.com")):
                    removed.append(dict(source=sid, rule=r.value, reason="DouYin DIRECT exception"))
                    continue
                add(r, row["policy"], sid)
        else:
            parts = row["rule"].split(",")
            if parts[0] in {"GEOIP", "FINAL"}:
                continue
            add(parse.rule(",".join(parts[:2])), parts[2], "base-inline")
    return entries, duplicates, removed


def match_domain(rule, host):
    kind, value = rule.kind, rule.value
    if kind == "DOMAIN":
        return host == value
    if kind == "DOMAIN-SUFFIX":
        return host == value or host.endswith("." + value)
    if kind == "DOMAIN-KEYWORD":
        return value in host
    if kind == "DOMAIN-WILDCARD":
        return fnmatch.fnmatchcase(host, value)
    return False


def route(entries, host=None, address=None):
    ip = ipaddress.ip_address(address) if address else None
    for r, policy, origin in entries:
        if host and match_domain(r, host.lower()):
            return policy, origin, r.value
        if ip and r.kind in {"IP-CIDR", "IP-CIDR6"} and ip in ipaddress.ip_network(r.value):
            return policy, origin, r.value
    return "Overseas", "FINAL", "FINAL"


def constraints(entries, personal, parsed):
    forbidden = {Rule("DOMAIN-KEYWORD", "weibo"), Rule("DOMAIN-KEYWORD", "jav"),
                 Rule("DOMAIN-SUFFIX", "ms")}
    for r, policy, origin in entries:
        if r in forbidden:
            raise Invalid(f"Excluded rule reintroduced by {origin}: {r.render(policy)}")
    if personal["groups"] != GROUPS or personal["update_url"] != UPDATE_URL:
        raise Invalid("Exact group binding or update URL violated")
    if personal["tonghuashun"] != THS:
        raise Invalid("The original twelve Tonghuashun rules must remain")
    settings = personal["sections"]
    general = dict(tuple(x.strip() for x in line.split("=", 1)) for line in settings["General"])
    for key, value in {"dns-direct-fallback-proxy": "true", "ipv6": "true", "prefer-ipv6": "false",
                       "udp-policy-not-supported-behaviour": "REJECT", "block-quic": "all-proxy",
                       "close-if-proxy-chain-missing": "true"}.items():
        if general.get(key) != value:
            raise Invalid(f"Required general setting violated: {key}")
    if settings["MITM"] != ["hostname = *.google.cn"] or settings["URL Rewrite"] != [
        "^https?://(www.)?g.cn https://www.google.com 302",
        "^https?://(www.)?google.cn https://www.google.com 302"]:
        raise Invalid("Google rewrite / MITM declaration changed")
    expected = {
        "api64.ipify.org": "V3 Static Residential",
        "chatgpt.com": "OpenAI", "api.openai.com": "OpenAI", "chatgpt.com/backend-api": "OpenAI",
        "cdn.oaistatic.com": "OpenAI", "files.oaiusercontent.com": "OpenAI",
        "auth0.com": "OpenAI", "api.statsig.com": "OpenAI", "sentry.io": "Claude",
        "anthropic.auth0.com": "Claude", "events.statsigapi.net": "Claude",
        "intercom.io": "Claude", "intercomcdn.com": "Claude",
        "api-iam.intercom.io": "Claude", "o33249.ingest.sentry.io": "Claude",
        "claude.ai": "Claude", "api.anthropic.com": "Claude", "claudeusercontent.com": "Claude",
        "browser-intake-us5-datadoghq.com": "Claude", "api.sift.com": "Claude",
        "muse.ai": "Muse", "auth.muse.ai": "Muse", "api.muse.ai": "Muse",
        "security.muse.ai": "Muse", "introducing.muse.ai": "Muse",
        "metaaivm.com": "Muse", "hatch.metaaivm.com": "Muse", "check.metaaivm.com": "Muse",
        "meta.ai": "Muse", "api.meta.ai": "Muse", "agent.meta.ai": "Muse",
        "gateway.meta.ai": "Muse", "edge-chat.meta.ai": "Muse",
        "edge-chat-latest.meta.ai": "Muse", "shortwave.meta.ai": "Muse",
        "humb.apple.com": "DIRECT", "guzzoni.apple.com": "DIRECT", "smoot.apple.com": "DIRECT",
        "p01-ckdatabase.icloud.com": "DIRECT", "gateway.icloud.com": "DIRECT",
        "p01-ckdatabasews.icloud.com": "DIRECT", "p01-content.icloud-content.com": "DIRECT",
        "api.apple-cloudkit.com": "DIRECT", "courier.push.apple.com": "DIRECT",
        "apimg.qunliao.info": "REJECT",
        "bytedapm.com": "Overseas", "a.bytedapm.com": "Overseas", "snssdk.com": "DIRECT",
        "api.snssdk.com": "DIRECT", "www.bilibili.com": "DIRECT", "api.bilibili.com": "DIRECT",
        "github.com": "Overseas", "registry.npmjs.org": "Overseas", "www.google.com": "Overseas",
        "weixin.qq.com": "DIRECT", "www.zhihu.com": "DIRECT", "www.douban.com": "DIRECT",
    }
    for domain in personal.get("claude_domain_suffixes", []):
        expected.update({domain: "Claude", "check." + domain: "Claude"})
    for domain in personal.get("openai_domain_suffixes", []):
        expected.update({domain: "OpenAI", "check." + domain: "OpenAI"})
    for rule in MUSE_RULES:
        expected.update({rule.value: "Muse", "check." + rule.value: "Muse"})
    expected.update({d: "DIRECT" for d in THS})
    results = []
    actual, origin, value = route(entries, host="img.dongqiudi.com")
    if actual == "REJECT":
        raise Invalid("Dongqiudi normal-image domain rejected")
    results.append(dict(target="img.dongqiudi.com", expected="not REJECT (GeoIP needs device resolution)",
                        actual=actual, source=origin, matched=value))
    for domain, policy in expected.items():
        host = domain.split("/", 1)[0]
        actual, origin, value = route(entries, host=host)
        results.append(dict(target=domain, expected=policy, actual=actual, source=origin, matched=value))
        if actual != policy:
            raise Invalid(f"Routing constraint failed: {domain}: {actual}, expected {policy}")
    # Upstream may introduce a specific Muse endpoint outside the fixed probes.
    # It must still reach Muse; stop adoption rather than change an AI priority.
    domain_routes = guard.DomainRoutes(entries)
    # A missing explicit route must not pass merely because FINAL is Overseas.
    for domain in personal["overseas_targets"]:
        for host in guard.domain_probes(Rule("DOMAIN-SUFFIX", domain)):
            winner = domain_routes.match(host)
            if not winner or winner[1] != "Overseas":
                raise Invalid(f"Required Overseas domain lost its route: {host}")
            results.append(dict(target=host, expected="Overseas", actual=winner[1],
                                source=winner[2], matched=winner[0].value))
    checked_muse_hosts = set(expected)
    for r, _, _ in entries:
        for host in guard.domain_probes(r):
            if host in checked_muse_hosts or not any(match_domain(muse, host) for muse in MUSE_RULES):
                continue
            checked_muse_hosts.add(host)
            winner = domain_routes.match(host)
            if winner is None or winner[1] != "Muse":
                actual = winner[1] if winner else "unmatched"
                raise Invalid(f"Muse routing conflict: {host}: {actual}, expected Muse")
            results.append(dict(target=host, expected="Muse", actual="Muse", source=winner[2],
                                matched=winner[0].value))
    for address in ("160.79.104.1", "153.61.224.0", "153.61.227.255", "2607:6bc0::1"):
        actual, origin, value = route(entries, address=address)
        if actual != "Claude":
            raise Invalid("Claude inbound IP constraint failed")
        results.append(dict(target=address, actual=actual, expected="Claude", source=origin, matched=value))
    for r in parsed["bilibili"]:
        if r.kind in {"DOMAIN", "DOMAIN-SUFFIX"} and route(entries, host=r.value)[0] != "DIRECT":
            raise Invalid("BiliBili domain is shadowed by a proxy rule")
        if r.kind in {"IP-CIDR", "IP-CIDR6"}:
            address = str(ipaddress.ip_network(r.value).network_address)
            if route(entries, address=address)[0] != "DIRECT":
                raise Invalid("BiliBili IP range is shadowed by a proxy rule")
    # Separate inventories prevent one AI group from masking missing rules in
    # the other. Shared domains still follow the approved first-match priority.
    for policy, sources in AI_SOURCES.items():
        own_rules = {r for r, p, _ in entries if p == policy}
        required = personal[f"{policy.lower()}_required_rules"]
        if not required:
            raise Invalid(f"Known {policy} rule guard must not be empty")
        for text in required:
            if parse.rule(text) not in own_rules:
                raise Invalid(f"Required {policy} rule missing from {policy} policy: {text}")
        for sid in sources:
            for r in parsed[sid]:
                if r.value == "humb.apple.com":
                    continue
                if r not in own_rules:
                    raise Invalid(f"{policy} source rule lost its own policy")
                if r.kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
                    probes = [r.value]
                    if r.kind == "DOMAIN-SUFFIX":
                        probes.append("check." + r.value)
                    for probe in probes:
                        actual = route(entries, host=probe)[0]
                        if actual not in {"OpenAI", "Claude"}:
                            raise Invalid("AI domain shadowed by an earlier non-residential rule")
                        if policy == "Claude" and actual != "Claude":
                            raise Invalid(f"Claude domain lost its routing priority: {probe}")
    # Counts alone do not catch the loss of a single important known endpoint.
    if not personal["required_ai_targets"]:
        raise Invalid("Known AI endpoint guard must not be empty")
    for target in personal["required_ai_targets"]:
        if route(entries, host=target)[0] not in {"OpenAI", "Claude"}:
            raise Invalid(f"Known AI endpoint lost its residential route: {target}")
    for r, policy, origin in entries:
        if r.kind in IP_KINDS and "no-resolve" not in r.flags:
            raise Invalid(f"IP/ASN rule before GEOIP must include no-resolve: {r.render(policy)} ({origin})")
    return results


def render(entries, personal):
    blocks = ["# rillmoss / 溪苔 — 设备验收状态见 policy/release.json",
              "# 静态检查不证明未知端点或设备故障行为。节点连接参数由设备管理。",
              "[General]", f"update-url = {personal['update_url']}", *personal["sections"]["General"],
              "", "[Proxy Group]"]
    for group, node in GROUPS.items():
        blocks.append(f"{group} = select,{node},policy-select-name={node}")
    blocks.extend(["", "[Rule]"])
    previous = None
    for r, policy, origin in entries:
        if origin != previous:
            blocks.append(f"# {origin}")
            previous = origin
        blocks.append(r.render(policy))
    blocks.extend(["GEOIP,CN,DIRECT", "FINAL,Overseas"])
    for section in ("Host", "URL Rewrite", "MITM"):
        blocks.extend(["", f"[{section}]", *personal["sections"][section]])
    body = "\n".join(blocks) + "\n"
    version = digest(body.encode())
    return f"# rules-version: {version}\n{body}", version


def build(raw, manifest, personal, baseline):
    excluded = []
    parsed, counts = parse_sources(raw, manifest, personal, excluded=excluded)
    check_counts(counts, baseline)
    entries, duplicates, removed = compose(parsed, manifest, personal)
    removed.extend(excluded)
    checks = constraints(entries, personal, parsed)
    direct_report, direct_checks = guard.validate(entries, parsed, manifest, personal)
    checks.extend(direct_checks)
    conf, version = render(entries, personal)
    actual_sections = parse.sections(conf)
    if any(x in conf for x in ("RULE-SET,", "DOMAIN-SET,", "[Proxy]", "private-key", "password=")):
        raise Invalid("Remote rule dependency or proxy credentials in generated configuration")
    if len(actual_sections["Proxy Group"]) != len(GROUPS):
        raise Invalid("Expected exactly four groups")
    drift = {}
    approved = personal["base_sections_approved"]
    for name in sorted(set(parsed["base"]) | set(approved)):
        if parsed["base"].get(name) != approved.get(name):
            drift[name] = dict(added=[s for s in parsed["base"].get(name, []) if s not in approved.get(name, [])],
                               removed=[s for s in approved.get(name, []) if s not in parsed["base"].get(name, [])])
    report = dict(schema=1, rules_version=version, source_counts=counts, rule_count=len(entries) + 2,
                  policy_counts=dict(Counter(p for _, p, _ in entries)), checks=checks,
                  duplicate_count=len(duplicates), duplicates=duplicates, removed=removed,
                  base_changes_not_imported=drift, device_acceptance="pending; static checks only")
    report["direct_routing"] = direct_report
    return conf, report
