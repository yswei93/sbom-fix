---
name: sbom-fix
description: Read an SBOM / vulnerability report and work out and apply the fix for each vulnerable library - the version to upgrade to (in the same line when possible), which CVEs it removes, where the library is declared (pom property, direct, transitive, Spring Boot BOM, jar or JBoss module), what blocks the rest (needs Java 17 / Jakarta, paid-only release, no fix, replacement artifact) - then make the changes in batches, build, verify and rescan. Use whenever the user wants to fix, remediate or upgrade the libraries in an SBOM report, a CycloneDX SBOM with vulnerabilities, a Trivy result or the sbom-report skill's output, asks "how do we fix these CVEs", "generate the fixes for each library", "which dependencies can we upgrade", or wants a dependency upgrade plan for a Java/Maven app, even if they do not say "SBOM".
---

# SBOM fix

The companion of the `sbom-report` skill: that one documents what is vulnerable and why; this one
turns the findings into changes. Input is any of:

- an sbom-report project config (`<id>.json`): uses its after scan
- an SBOM with a `vulnerabilities` section (`<id>-sbom.cdx.json`, or any CycloneDX file with VEX)
- Trivy JSON results (`trivy ... --format json`)

If there is only an SBOM without vulnerabilities, scan it first:
`trivy sbom --format json --output vulns.json <sbom>` (or sbom-report's `scan.py`).

The script does the bookkeeping: for each library it picks the smallest version that removes the
most findings without leaving the platform (same line first), checks the version is really on Maven
Central, groups libraries that release together, and finds where each one is declared. The judgement
is yours: whether the new version works with what uses it, and testing it. Spend the effort there.

## Requirements

Python 3.8+ (standard library only); Chrome, Chromium or Edge for the PDF. Optional: `mvn` and the project's JDK (for `--tree` and to
build), network access to Maven Central (`--latest`), `trivy` to rescan. Call the script by its
absolute path in this skill's folder with `python3` (macOS/Linux) or `python` / `py` (Windows).

## Workflow

### 1. Agree the scope

Ask, or take from the conversation:
- **Input**: the report, SBOM or scan.
- **Project**: the checkout to change, and the branch the fixes go on (do not work on the main branch).
  If libraries come from the server (JBoss modules, Tomcat `lib/`), the folder holding those too.
- **Platform**: the Java version the app must keep (`--java`, read from the pom otherwise) and
  whether the server is Java EE / `javax` (JBoss EAP 7.x, Tomcat 9, WebLogic 12; the default) or
  Jakarta (`--server jakarta`). This decides what counts as blocked.

### 2. Make the plan

```
python3 scripts/plan_fixes.py <input> --project <checkout> [--project <server modules folder>] --latest [--tree] --out <work>/<id>-fix-plan --report-dir <reports folder>
```

Use `--latest` unless the machine is offline: it is what tells a real fix from a version that exists
only under paid support (GitHub advisories often list those, e.g. Spring 5.3.4x). Use `--tree` when
`mvn` works for the project, to see what pulls in each transitive library. The script sends nothing
but library coordinates to Maven Central.

Keep the two apart: the JSON is a working file and goes with the configs and scans (`--out`); the
PDF is for people and goes with the security reports (`--report-dir`, the sbom-report output folder).
It writes `<id>-fix-plan.pdf` for the developer (summary, every library, the changes in suggested
batches, what cannot be fixed and why, method) and `<id>-fix-plan.json` for you and scripts: read the
JSON, not the PDF, in the later steps. The PDF needs Chrome, Chromium or Edge (set `CHROME` if it is
not in a standard place); without one the HTML is kept instead. `--name` sets the title (default:
from the input file name). It prints one line per library:

| Action | Meaning |
|---|---|
| `patch` / `minor` / `major` | Upgrade to `target`; removes `target_fixes` of the library's findings |
| `…-partial` | The upgrade removes some; the rest need a blocked line (`full_fix` says which) |
| `replace` | No fix in these coordinates; a known replacement artifact (`references/replacements.json`) |
| `paid` | Fixed versions exist but not on Maven Central: commercial support only |
| `blocked` | The fix needs a newer Java or Jakarta EE (`references/java-baselines.json`) |
| `nofix` | No fixed version released |

`(checkout has X)` means the project already declares a fixed version: rescan to confirm instead of changing it.

### 3. Check each fix before proposing it

The plan is a starting point, not an answer. For each library you intend to change:

- **Compatibility with what uses it.** A library pulled in by a framework must stay in the range that
  framework supports (OGNL with struts2-core, xmlbeans with POI, Jackson with Spring, snakeyaml with
  Spring Boot). Read the user's pom or release notes; if the target is outside the range, say so and
  either move the framework too or mark the library blocked.
- **Families.** Move every `family_members` entry to one version, including ones without findings.
- **BOMs.** When versions come from a parent or BOM (Spring Boot), bump that first to the newest
  allowed release, rerun the plan, then override what is left. `references/fix-patterns.md` has the
  property names and patterns for every `Where:` kind.
- **Major and replacement changes.** Read the migration notes and grep the code for the packages
  used, so the size of the change is known before starting.
- **Prefer the newest patch** in the chosen line (`latest_in_line`) over the minimum fixed version,
  unless the user wants minimal change.

### 4. Agree the batches with the user

Show a short table: batch, libraries, from -> to, findings removed, risk. Suggested order:

1. Patch upgrades and drop-in replacements together (low risk).
2. Minor upgrades, one family per batch.
3. Each major upgrade or code-changing replacement on its own.

List what is left (`paid`, `blocked`, `nofix`) and why; those go into the sbom-report config, not into code.
Do not start a major upgrade or a code-changing replacement without the user's agreement.

### 5. Apply one batch at a time

For each batch:
1. Change the declaration the plan points at (`references/fix-patterns.md`).
2. Build with the project's JDK.
3. Confirm the resolved version (`mvn dependency:tree -Dincludes=g:a`) and that the built war/jar has
   no copy of the old jar.
4. Run the tests, and exercise the features that use the library (grep for its packages).
5. Rescan (sbom-report's `scan.py <id> after <bom.json|war> <scans>`, or `trivy`) and note the count.
6. If the user wants commits, one commit per batch, the message listing the libraries and CVEs.

If a batch fails and the fix is not obvious, revert that batch, record why (it becomes a blocker
reason), and go on with the next.

### 6. Hand back to the report

For each batch give the sbom-report config a step: `{"ref": "<commit>", "what": "<change>", "after": "<count>"}`.
For libraries left, add the reason to sbom-report's `library-blockers.json` (when it holds for any
project) or the config's `libs`. When a new Java/Jakarta line or replacement was learned, add it to
this skill's `references/java-baselines.json` or `references/replacements.json`. Then offer to refresh
the report with the sbom-report skill.

### 7. Report back

Give the user the PDF path, and rerun the plan after the last batch so the PDF shows what is left. Before and after counts by severity, what changed per batch (library, from -> to, findings removed),
how it was tested, and what is left and why. Say plainly what was not tested.

## Without the script

If the script cannot run, do the same by hand: list findings per library with their fixed versions;
per library pick the smallest fixed version in the installed major.minor line that fixes the most,
else in the same major, else the next major if the platform allows it (`references/java-baselines.json`);
check it exists on Maven Central (`https://repo1.maven.org/maven2/<group path>/<artifact>/maven-metadata.xml`);
find its declaration in the poms or the jar tree; then continue from step 3.
