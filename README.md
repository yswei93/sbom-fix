# sbom-fix

A [Claude Code](https://claude.com/claude-code) skill, companion of
[sbom-report](https://github.com/yswei93/sbom-report): it reads a vulnerability report and works out
the fix for each vulnerable library, then helps apply it in tested batches.

```
python3 scripts/plan_fixes.py <trivy.json | sbom-with-vulns.cdx.json | sbom-report config.json> \
  --project <checkout> [--project <server modules folder>] [--java 8] [--server javax|jakarta] \
  [--latest] [--tree] --out fix-plan
```

Writes `fix-plan.md` and `fix-plan.json`. Per library: the target version (same line first, newest
allowed line for a major jump), how many findings it removes, release-family members that must move
with it, where it is declared (pom property, direct, dependencyManagement, Spring Boot parent/BOM,
transitive path, jar or JBoss module), and why the rest cannot be fixed: the fix needs a newer Java or
Jakarta EE (`references/java-baselines.json`), exists only in paid releases not on Maven Central
(`--latest`), has no release, or needs a replacement artifact (`references/replacements.json`).

`SKILL.md` has the full workflow; `references/fix-patterns.md` how to apply each kind of fix.

Python 3.8+, standard library only; Windows, macOS, Linux. `--latest` sends only library
coordinates to Maven Central. MIT license.
