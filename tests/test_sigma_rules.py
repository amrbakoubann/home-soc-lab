"""
Structural validation for every Sigma rule in detections/sigma/.

Runs with only PyYAML — no SIEM, no VMs. It enforces the contract the CI
pipeline and the SIEM converters rely on: required keys present, unique ids
and titles, at least one MITRE ATT&CK tag, and a valid level. This is the
"detection-as-code" guardrail — a malformed rule fails the build, not prod.

    pytest tests/
"""
import glob
import os
import re

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = sorted(glob.glob(os.path.join(ROOT, "detections", "sigma", "**", "*.yml"),
                         recursive=True))
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
REQUIRED = {"title", "id", "logsource", "detection", "level", "tags"}


def test_rules_exist():
    assert RULES, "no Sigma rules found under detections/sigma/"


@pytest.mark.parametrize("path", RULES, ids=[os.path.relpath(p, ROOT) for p in RULES])
def test_rule_is_valid(path):
    with open(path) as fh:
        rule = yaml.safe_load(fh)

    assert isinstance(rule, dict), "rule must parse to a mapping"
    missing = REQUIRED - set(rule)
    assert not missing, f"missing required keys: {missing}"

    assert rule["level"] in VALID_LEVELS, f"invalid level: {rule['level']}"

    # detection must have a condition and at least one selection block
    det = rule["detection"]
    assert "condition" in det, "detection needs a condition"
    assert any(k != "condition" for k in det), "detection needs a selection block"

    # at least one real ATT&CK technique tag (attack.tNNNN[.NNN])
    attack_tags = [t for t in rule["tags"] if re.match(r"attack\.t\d{4}(\.\d{3})?$", t)]
    assert attack_tags, f"no ATT&CK technique tag in {rule['tags']}"


def test_ids_and_titles_unique():
    ids, titles = [], []
    for path in RULES:
        with open(path) as fh:
            rule = yaml.safe_load(fh)
        ids.append(rule["id"])
        titles.append(rule["title"])
    assert len(ids) == len(set(ids)), "duplicate rule ids"
    assert len(titles) == len(set(titles)), "duplicate rule titles"
