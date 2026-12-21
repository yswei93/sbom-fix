# Fix patterns

How to apply each kind of fix the plan lists, by where the library comes from (`Where:` in the plan).
After every change, confirm the version that actually resolves: `mvn dependency:tree -Dincludes=<group>:<artifact>`.

## Contents

- [Version property](#version-property)
- [Direct dependency](#direct-dependency)
- [Transitive dependency](#transitive-dependency)
- [Managed by a parent or BOM (Spring Boot)](#managed-by-a-parent-or-bom-spring-boot)
- [Release families](#release-families)
- [Replacement artifact](#replacement-artifact)
- [Jar in the source tree or a server module](#jar-in-the-source-tree-or-a-server-module)
- [Nothing to change](#nothing-to-change)
- [Checks before calling a fix done](#checks-before-calling-a-fix-done)

## Version property

`Where: property: version property <x.version> = 1.2.3`. Change the property only. Check what else
uses the same property (`grep -n '${x.version}' $(find . -name pom.xml)`): they all move.

## Direct dependency

`Where: direct`. Change `<version>`. If the same library is declared in several modules, move the
version into the parent's `<dependencyManagement>` or a property so they cannot drift.

## Transitive dependency

`Where: transitive via a:b:1.0 > c:d:2.0`. In order of preference:

1. Upgrade the dependency that brings it in (`a:b`), if a newer `a:b` pulls a fixed version.
2. Pin it in the top pom's `<dependencyManagement>`: this wins over every transitive version.
   ```xml
   <dependencyManagement><dependencies>
     <dependency><groupId>c</groupId><artifactId>d</artifactId><version>2.0.5</version></dependency>
   </dependencies></dependencyManagement>
   ```
3. Exclude it and declare the fixed one directly (only when 2 is not possible).

A pin is a promise that `a:b` works with the newer `c:d`: check `a:b`'s own pom or release notes for
the range it supports, and test the feature that uses it.

## Managed by a parent or BOM (Spring Boot)

`Where: bom: version may be managed by parent org.springframework.boot:spring-boot-starter-parent`.

1. First bump the parent or BOM to the newest release allowed on the platform (Spring Boot 2.7.x for
   Java 8 / javax; Boot 3 needs Java 17). One bump fixes many libraries at once: rerun the plan after it.
2. Then override what is still old with the BOM's own version properties, in `<properties>`:
   `tomcat.version`, `jackson-bom.version`, `logback.version`, `snakeyaml.version`, `spring-framework.version`,
   `spring-security.version`, `log4j2.version`, `mysql.version`, `netty.version`, `slf4j.version`
   (the full list is in the BOM: `mvn help:effective-pom` or the Boot "Dependency versions" appendix).
3. Only if there is no property, pin it in `<dependencyManagement>`.

Overriding past what the Boot line supports (for example snakeyaml 2.x on Boot 2.7) can break
startup: test the app starts and reads its config.

## Release families

Artifacts released together must stay on one version (Spring Framework, Spring Security, Jackson,
Netty, Jetty, Tomcat, POI, Bouncy Castle, Struts plugins). The plan lists `family_members` and a
`family_target`: move every member to that version, including the ones without findings. Use the
family's BOM when there is one (`jackson-bom`, `spring-framework-bom`, `netty-bom`).

## Replacement artifact

`action: replace` or a `replacement` in the plan; details in `replacements.json`.

- `drop_in: true` (reload4j, bcprov-jdk18on, org.dom4j): swap the coordinates, and exclude the old
  artifact everywhere it comes in transitively, or both end up on the classpath:
  ```xml
  <dependency><groupId>x</groupId><artifactId>y</artifactId>
    <exclusions><exclusion><groupId>log4j</groupId><artifactId>log4j</artifactId></exclusion></exclusions>
  </dependency>
  ```
  Then check the built war has no old jar: `unzip -l target/*.war | grep -i <old-artifact>`.
- `drop_in: false`: code changes. Find every use first (`grep -rn 'import <old.package>'`) and say how
  big the change is before starting.

## Jar in the source tree or a server module

`Where: jar file lib/x-1.0.jar` or `module: ... listed in .../module.xml`.

1. Download the fixed jar from Maven Central and check its SHA-1 against the `.sha1` file next to it.
2. Replace the file (delete the old one; do not leave both).
3. In a JBoss module, update `<resource-root path="x-1.1.jar"/>` in module.xml. Add any new
   dependencies the new version needs (its pom's compile dependencies) as resource-roots or module
   dependencies, and check nothing else in the module needed the old one.
4. If the module is shared by several apps, every app that loads it moves too: say which.

## Nothing to change

`paid`, `blocked`, `nofix`: no library change on this platform. Record why for the report
(sbom-report's `library-blockers.json` for reasons that hold anywhere, the app config's `libs` otherwise)
and check whether the finding affects the app at all (sbom-report's VEX analysis). An app-side
workaround (config, a filter, disabling the feature) can still make it `fixed` or `mitigated`.

## Checks before calling a fix done

- Builds with the project's JDK, not the machine's default.
- `dependency:tree` shows the new version and no copy of the old one; the built war/jar has one jar per library.
- Tests pass; the features that use the library were exercised (grep for its packages to find them).
- A rescan shows the expected findings gone and no new ones.
