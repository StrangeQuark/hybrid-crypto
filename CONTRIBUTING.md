# Contributing

Use JDK 21 or 25 and Maven 3.9+. Keep core independent of Spring, use reviewed
constructions and pin cryptographic specification revisions. Include positive
and negative vectors for changes to a suite or serialized format. Document
provider compatibility and preservation of old encodings before approving a
format change. Use [private reporting](SECURITY.md) for security issues.

```sh
mvn -B clean verify
mvn -B -Pdistribution clean verify
```

The distribution profile attaches source and Javadoc jars. The build emits
CycloneDX XML and JSON SBOMs for the reactor and individual modules. CI verifies
both Java 21 and 25, runs the independent Go HPKE peer on Java 21, and scans
resolved dependencies. The minimal runtime modules and the benchmarks can be
examined independently in their individual SBOMs.

```sh
# Optional live interoperability test, with Go 1.26.8 or later on PATH
mvn -B -pl hybrid-crypto-core -am test -Dhybrid.crypto.goInterop=true

# Use OSV-Scanner 2.7.1 with the generated aggregate CycloneDX file
osv-scanner scan source -L target/bom.json
```

To run the live Java-to-Python cross-check, obtain commit `f0627ab` of the
[IETF LAMPS reference implementation](https://github.com/lamps-wg/draft-composite-sigs/tree/f0627ab/src),
install its `src/requirements.txt` in a local Python virtual environment, and
pass absolute paths to the reference's `src` and the Python interpreter.

```sh
mvn -B -pl hybrid-crypto-core -am test \
    -Dhybrid.crypto.referenceDir=/path/to/reference/src \
    -Dhybrid.crypto.python=/path/to/venv/bin/python
```

Compare binary, source and Javadoc jar hashes and SBOMs across clean builds
using the same JDK distribution/version, Maven version, source revision and
environment. The POM fixes archive timestamps. Update the timestamp for a new
release and review the resulting artifact hashes. GPG signatures and repository
metadata have their own time-dependent generation.

## Release preparation

The reactor uses semantic versions and currently builds
`0.1.0-SNAPSHOT`. Before staging a release, verify control of the
`io.github.strangequark` Maven Central namespace and configure the repository's
`maven-central` environment with Central token credentials and an artifact
signing key. Store `CENTRAL_USERNAME`, `CENTRAL_PASSWORD`,
`GPG_PRIVATE_KEY` and `MAVEN_GPG_PASSPHRASE` as environment secrets.

Set all reactor versions consistently, update the archive timestamp, and use a
matching `vMAJOR.MINOR.PATCH` tag. Dispatch the release workflow on that tag to
verify and collect unsigned artifacts. Selecting the staging input signs the
verified artifacts and sends them to a user-managed deployment in the Central
Portal. Review Portal validation and deliberately publish from the Portal.
[Central Portal Maven plugin](https://central.sonatype.org/publish/publish-portal-maven/),
[Maven GPG plugin](https://maven.apache.org/plugins/maven-gpg-plugin/sign-mojo.html).
