import dependencies
import leads
import pytest

MANIFESTS = {
    "pyproject.toml": """
[project]
dependencies = ["ansible==14.6.0", "cryptography==50.0.2", "PyNaCl[tests]>=1.5"]
[project.optional-dependencies]
jwt = ["PyJWT>=2"]
[dependency-groups]
dev = ["pytest", "bcrypt"]
[tool.poetry.group.ssh.dependencies]
paramiko = "^3"
""",
    "svc/requirements-dev.txt": (
        "# tools\n-r requirements.txt\nrequests==2\npyOpenSSL>=24 ; python_version>'3'\n"
    ),
    "web/package.json": (
        '{"dependencies": {"react": "18", "jose": "5"}, "devDependencies": {"@noble/curves": "1"}}'
    ),
    "go.mod": (
        "module x\n\nrequire (\n\tgolang.org/x/crypto v0.30.0\n\tgithub.com/spf13/cobra v1\n)\n"
        "require filippo.io/age v1.2.0\n"
    ),
    "Cargo.toml": (
        '[dependencies]\nring = "0.17"\nserde = "1"\n'
        "[target.'cfg(unix)'.dependencies]\nrustls = \"0.23\"\n"
    ),
    "java/pom.xml": """<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>
<dependency><groupId>org.bouncycastle</groupId>
<artifactId>bcprov-jdk18on</artifactId></dependency>
<dependency><groupId>junit</groupId><artifactId>junit</artifactId></dependency>
</dependencies></project>""",
    "app/build.gradle.kts": (
        'implementation("com.nimbusds:nimbus-jose-jwt:9.40")\n'
        'implementation("com.squareup:okhttp:4")\n'
    ),
    "Gemfile": "source 'https://rubygems.org'\ngem 'rails'\ngem \"rbnacl\", '~> 7'\n",
    "composer.json": '{"require": {"php": ">=8", "phpseclib/phpseclib": "^3"}}',
    "requirements.yml": "collections:\n  - name: community.crypto\n  - name: ansible.posix\n",
}


def found() -> dict[tuple[str, str], int | None]:
    files = {path: text.strip("\n").splitlines() for path, text in MANIFESTS.items()}
    return {(row["path"], row["name"]): row["line"] for row in dependencies.find(files)}


def test_manifests_list_only_curated_crypto_libraries():
    assert set(found()) == {
        ("pyproject.toml", "cryptography"),
        ("pyproject.toml", "PyNaCl"),
        ("pyproject.toml", "PyJWT"),
        ("pyproject.toml", "bcrypt"),
        ("pyproject.toml", "paramiko"),
        ("svc/requirements-dev.txt", "pyOpenSSL"),
        ("web/package.json", "jose"),
        ("web/package.json", "@noble/curves"),
        ("go.mod", "golang.org/x/crypto"),
        ("go.mod", "filippo.io/age"),
        ("Cargo.toml", "ring"),
        ("Cargo.toml", "rustls"),
        ("java/pom.xml", "org.bouncycastle:bcprov-jdk18on"),
        ("app/build.gradle.kts", "com.nimbusds:nimbus-jose-jwt"),
        ("Gemfile", "rbnacl"),
        ("composer.json", "phpseclib/phpseclib"),
        ("requirements.yml", "community.crypto"),
    }


def test_dependency_lines_point_at_the_declaration():
    rows = found()
    assert rows[("pyproject.toml", "cryptography")] == 2
    assert rows[("go.mod", "filippo.io/age")] == 7
    assert rows[("java/pom.xml", "org.bouncycastle:bcprov-jdk18on")] == 3


def test_broken_manifest_lists_nothing():
    assert dependencies.find({"package.json": ["{not json"]}) == []


@pytest.mark.parametrize(
    "path", ["uv.lock", "sub/package-lock.json", "go.sum", "Cargo.lock", "yarn.lock"]
)
def test_lockfiles_are_not_scanned(path):
    files = {path: ['hash = "sha256:abc"'], "a.py": ["hashlib.sha256()"]}
    assert set(leads.text_leads(files)) == {("a.py", 1)}
