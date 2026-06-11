#!/usr/bin/env python3
"""Validate every Sigma rule in rules/ for structure and metadata correctness.

Run locally or in CI:  python validate.py
Exits non-zero if any rule fails, so a bad rule breaks the build.
"""
import sys
import os
import re
import glob
import yaml

REQUIRED = ["title", "id", "status", "description", "logsource", "detection", "level", "tags"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
UUID4 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
ATTACK_TECH = re.compile(r"^attack\.t\d{4}(\.\d{3})?$", re.I)


def validate(doc):
    errs = []
    if not isinstance(doc, dict):
        return ["rule is not a YAML mapping"]
    for key in REQUIRED:
        if key not in doc:
            errs.append("missing required field: %s" % key)
    if "id" in doc and not UUID4.match(str(doc["id"])):
        errs.append("id is not a valid uuid4")
    if doc.get("status") not in STATUSES:
        errs.append("invalid status: %r" % doc.get("status"))
    if doc.get("level") not in LEVELS:
        errs.append("invalid level: %r" % doc.get("level"))
    ls = doc.get("logsource", {})
    if not isinstance(ls, dict) or not (ls.get("category") or ls.get("service") or ls.get("product")):
        errs.append("logsource must define product, service, or category")
    det = doc.get("detection", {})
    if not isinstance(det, dict) or "condition" not in det:
        errs.append("detection must include a condition")
    tags = doc.get("tags") or []
    if not any(ATTACK_TECH.match(str(t)) for t in tags):
        errs.append("tags must include at least one MITRE technique (attack.tNNNN)")
    return errs


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    rules = sorted(glob.glob(os.path.join(here, "rules", "*.yml")))
    if not rules:
        print("No rules found in rules/")
        return 1
    seen_ids, seen_titles, failed = {}, {}, 0
    for path in rules:
        name = os.path.relpath(path, here)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except yaml.YAMLError as e:
            print("FAIL  %s\n        - YAML parse error: %s" % (name, e))
            failed += 1
            continue
        errs = validate(doc)
        if isinstance(doc, dict):
            rid, title = str(doc.get("id")), doc.get("title")
            if rid in seen_ids:
                errs.append("duplicate id (also %s)" % seen_ids[rid])
            else:
                seen_ids[rid] = name
            if title in seen_titles:
                errs.append("duplicate title (also %s)" % seen_titles[title])
            else:
                seen_titles[title] = name
        if errs:
            failed += 1
            print("FAIL  %s" % name)
            for e in errs:
                print("        - %s" % e)
        else:
            tech = " ".join(t for t in (doc.get("tags") or []) if str(t).startswith("attack.t"))
            print("ok    %-44s [%-8s] %s" % (name, doc.get("level"), tech))
    print("-" * 64)
    print("%d rule(s): %d passed, %d failed" % (len(rules), len(rules) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
