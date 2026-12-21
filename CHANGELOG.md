# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.1.2] - 2026-12-21

### Added
- A scan with no findings still gets a one-page PDF: no known vulnerabilities, the libraries
  scanned, and what the scan does not cover. Before, the script stopped without writing a plan.

## [1.1.1] - 2026-12-21

### Added
- `--report-dir`: write the PDF with the security reports while the JSON stays with the working files.

## [1.1.0] - 2026-12-21

### Changed
- The plan for people is now a PDF (`<out>.pdf`) styled like sbom-report's reports, instead of
  Markdown: summary tiles, every library, the changes in suggested batches (patches and drop-in
  swaps first, minor upgrades per family, each major alone) with family-wide target versions, what
  cannot be fixed and why, and the method. `<out>.json` is unchanged. Without a browser the HTML is kept.
- With an sbom-report config as input, each library shows the VEX status from the config.

### Added
- `--name` for the PDF title.

## [1.0.0] - 2026-12-21

### Added
- `plan_fixes.py`: fix plan per library from a Trivy result, a CycloneDX SBOM with vulnerabilities,
  or an sbom-report config. Picks the target version (same line first, newest allowed line for a
  major jump), groups release families, finds where each library is declared (pom property, direct,
  dependencyManagement, parent/BOM, transitive path with `--tree`, jar or JBoss module), and flags
  what cannot be fixed on the platform.
- `--latest`: checks fixed versions exist on Maven Central, so fixes sold only with commercial
  support show as `paid`.
- Reads sbom-report's `library-blockers.json`: upgrades into a recorded blocked line are held back
  and the best version below it is offered.
- `references/java-baselines.json` (version lines that need a newer Java or Jakarta EE),
  `references/replacements.json` (replacement artifacts), `references/fix-patterns.md`.
