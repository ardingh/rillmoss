import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rillmoss import audit, guard, runner
from rillmoss.parse import Rule


class DailyAuditTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.before = "DOMAIN-SUFFIX,example.net,Overseas\nDOMAIN-SUFFIX,jd.com,DIRECT\n"
        self.bundle(self.root, self.before)
        runner.write(self.root / "policy/release.json", dict(publish_enabled=True, user_authorization=dict(
            scope="current_policy_and_daily_source_updates", evidence="test", confirmed_at="test")))

    def bundle(self, root, body, duplicates=()):
        root.mkdir(parents=True, exist_ok=True)
        (root / "rillmoss.conf").write_text("# rules-version: test\n[Rule]\n" + body)
        runner.write(root / "snapshot/inputs/personal.json", dict(
            direct_routing=dict(domestic_targets={"shop": ["jd.com"]}), overseas_targets=["example.net"]))
        runner.write(root / "snapshot/inputs/sources.json", dict(
            base_order=[dict(source="global", policy="Overseas")]))
        runner.write(root / "reports/build.json", dict(duplicates=duplicates))
        runner.write(root / "version.json", dict(rules_version="test"))

    def test_new_reverse_conflict_or_pattern_stops_daily_install(self):
        for line in ("DOMAIN,example.net,DIRECT", "DOMAIN,login.example.net,DIRECT",
                     "DOMAIN-KEYWORD,future,Overseas", "DOMAIN-WILDCARD,login*.jd.com,Overseas",
                     "DOMAIN-WILDCARD,future.*,DIRECT"):
            with self.subTest(line=line):
                def stage(root, candidate):
                    self.bundle(candidate, line + "\n" + self.before)
                    return dict(rules_version="new", base_changes_not_imported={})
                with patch.object(runner, "stage", side_effect=stage), patch.object(runner, "install") as install:
                    self.assertEqual(runner.update(self.root), 1)
                    install.assert_not_called()
                check = runner.read(self.root / "checks/latest.json")
                self.assertTrue(check["route_changes"]["new_conflicts"])
                self.assertFalse(check["bundle_applied"])

    def test_new_duplicate_and_existing_overlap_are_distinguished(self):
        candidate = self.root / "candidate"
        self.bundle(candidate, self.before, [dict(removed="global", rule="DOMAIN-SUFFIX,jd.com")])
        delta = audit.compare(self.root, candidate)
        self.assertEqual(delta["changes"], [])
        self.assertTrue(delta["new_conflicts"])
        self.assertFalse(audit.compare(candidate, candidate)["new_conflicts"])

    def test_ad_report_distinguishes_fallback_from_proxy_and_block(self):
        candidate = self.root / "candidate"
        candidate.mkdir()
        for root, extra in ((self.root, ""), (candidate, "DOMAIN-SUFFIX,x.net,REJECT\nDOMAIN,ad.jd.com,REJECT\n")):
            (root / "rillmoss-ad.conf").write_text("# rules-version: test\n[Rule]\n" + extra + self.before)
        delta = audit.compare(self.root, candidate, advertising=True)
        self.assertEqual(delta["totals"], {"IP/GeoIP/FINAL -> REJECT": 2, "DIRECT -> REJECT": 1})

    def test_pattern_filter_keeps_first_match_and_wildcard_semantics(self):
        patterns = [(Rule("DOMAIN-WILDCARD", "a?*.example"), "DIRECT", "first"),
                    (Rule("DOMAIN-KEYWORD", "ab."), "Overseas", "next")]
        routes = guard.DomainRoutes(patterns)
        self.assertEqual(routes.match("ab.example"), patterns[0])
        self.assertEqual(routes.match("host.ab.example"), patterns[1])
        self.assertIsNone(routes.match("abc.test"))
