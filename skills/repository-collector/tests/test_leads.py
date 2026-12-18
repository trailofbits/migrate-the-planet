import leads
import pytest
import sensitive

# Probe lines from the collector review: languages, libraries and configuration formats that a
# post-quantum inventory needs, including the lines the old matcher missed.
PROBES = [
    # Post-quantum algorithms
    "kem = oqs.KeyEncapsulation('ML-KEM-768')",
    "sig = oqs.Signature('ML-DSA-65')",
    "alg = Dilithium3",
    "params = 'SLH-DSA-SHA2-128s'",
    "SPHINCS+-SHAKE-256f-simple",
    "scheme: Falcon-512",
    "FrodoKEM-640-AES",
    "HQC-128",
    "KexAlgorithms sntrup761x25519-sha512@openssh.com",
    "kyber768 = Kyber768()",
    "mceliece348864",
    # Key agreement and curves
    "KeyExchangeAlgorithm: ECDH",
    "ssl_ecdh_curve X25519:prime256v1;",
    "dh = load_dh_params('ffdhe2048')",
    "dh dh2048.pem",
    "openssl dhparam -out dhparam.pem 2048",
    "<key>DiffieHellmanGroup</key>",
    "dh_group: 14",
    "priv = X448PrivateKey.generate()",
    "key = Ed448PrivateKey.generate()",
    "curve: P-521",
    "elliptic.P521()",
    "ec.generate_private_key(ec.SECP384R1())",
    "brainpoolP256r1",
    "curve25519_keypair()",
    "ike=aes256gcm16-prfsha384-ecp384!",
    "esp=aes128-sha256-modp2048",
    "keyexchange=ikev2",
    # Ciphers and hashes
    "ssl_ciphers RC4-SHA;",
    'Cipher.getInstance("DESede/CBC/PKCS5Padding")',
    "cipher = DES.new(key, DES.MODE_ECB)",
    "h = hashlib.blake2b(data)",
    "digest = hashlib.sha3_256(data)",
    "SHA3-256",
    "md5sum file",
    "sha1 = hashlib.sha1()",
    "AESGCM(key).encrypt(nonce, data, None)",
    "ChaCha20Poly1305(key)",
    "Camellia-256-CBC",
    "hmac.new(key, msg, hashlib.sha256)",
    "kdf = HKDF(algorithm=hashes.SHA256(), length=32)",
    "pbkdf2_hmac('sha256', password, salt, 100000)",
    # APIs
    'KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");',
    'KeyAgreement ka = KeyAgreement.getInstance("ECDH");',
    'KeyFactory kf = KeyFactory.getInstance("RSA");',
    "PublicKey pub = pair.getPublic();",
    'Signature.getInstance("SHA256withECDSA")',
    'MessageDigest.getInstance("SHA-256")',
    'new SecretKeySpec(key, "HmacSHA256")',
    'Mac mac = Mac.getInstance("HmacSHA256");',
    "Security.addProvider(new BouncyCastleProvider());",
    "priv, err := ecdh.X25519().GenerateKey(rand.Reader)",
    "key, err := rsa.GenerateKey(rand.Reader, 2048)",
    "cfg := &tls.Config{MinVersion: tls.VersionTLS13}",
    "EVP_PKEY_keygen(ctx, &pkey);",
    "DH_generate_parameters_ex(dh, 2048, DH_GENERATOR_2, NULL);",
    "EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)",
    'SSL_CTX_set1_groups_list(ctx, "X25519:P-256")',
    "box = nacl.public.Box(sk, pk)",
    "sealed := secretbox.Seal(nil, msg, &nonce, &key)",
    "crypto_box_keypair(pk, sk);",
    "crypto.subtle.deriveBits({name: 'ECDH', public: pub}, priv, 256)",
    "crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-384'}, true, ['sign'])",
    "SecKeyCreateRandomKey(attributes as CFDictionary, &error)",
    "let key = P256.Signing.PrivateKey()",
    "Curve25519.KeyAgreement.PrivateKey()",
    "from cryptography.hazmat.primitives.asymmetric import dsa",
    "RSAPublicKey pub",
    "Ed25519PrivateKey.generate()",
    # Configuration
    '{"alg": "ES256", "typ": "JWT"}',
    "algorithm: RS256",
    'jwt.encode(payload, key, algorithm="EdDSA")',
    "gpg --full-generate-key",
    "git config commit.gpgsign true",
    "ssl_certificate /etc/nginx/cert.pem;",
    "SSLCipherSuite HIGH:!aNULL",
    "SSLProtocol -all +TLSv1.3",
    "ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256",
    "smtpd_tls_security_level = may",
    "KexAlgorithms curve25519-sha256",
    "HostKeyAlgorithms ssh-ed25519",
    "PubkeyAcceptedAlgorithms rsa-sha2-512",
    "Ciphers aes256-gcm@openssh.com",
    "MACs hmac-sha2-512-etm@openssh.com",
    "HostKey /etc/ssh/ssh_host_ed25519_key",
    "PrivateKey = {{ lookup('file', key) }}",
    "PublicKey = {{ lookup('file', wireguard_pki_path + '/public/' + u) }}",
    "PresharedKey = {{ psk }}",
    "wg genpsk > psk",
    "wg genkey | tee privatekey | wg pubkey > publickey",
    "SERVER_PUBKEY=$(sudo wg show wg0 public-key)",
    "KeySpec: SYMMETRIC_DEFAULT",
    "key_type: EC-HSM",
    'customer_master_key_spec = "ECC_NIST_P256"',
    'resource "aws_kms_key" "main" {',
    'resource "tls_private_key" "ca" {',
    "type: ECC",
    "<key>IntegrityAlgorithm</key>",
    "<key>IKESecurityAssociationParameters</key>",
    "require_dnssec = true",
    "minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'",
    "community.crypto.openssl_privatekey:",
    "community.crypto.x509_certificate:",
    "ssh-keygen -t ed25519 -f key",
    "openssl req -new -newkey rsa:4096 -nodes",
    "pkcs12_passphrase: '{{ p12_export_password }}'",
    "1.2.840.10045.3.1.7",
]

NOISE = [
    "ipsec_pki_path: /etc/ipsec.d",
    "Add users and authentication",
    "users and auth",
    "a universal reversal by an adversary",
    "connect the signal handler",
    "def signup(request):",
    "Sign in to continue",
    "counts = HashMap::new()",
    "store it in a hash table",
    "ansible_ssh_user: root",
    "ansible_ssh_port: 22",
    "ssh_args: -o ControlMaster=auto",
    "design the monkey description",
    "desktop dhcp rsync aesthetic",
    "eccentric gpgpu pgpool",
    "machine macsec",
    "the ikea catalogue",
]


@pytest.mark.parametrize("line", PROBES)
def test_probe_lines_match(line):
    assert leads.matches(line), line


@pytest.mark.parametrize("line", NOISE)
def test_noise_lines_do_not_match(line):
    assert leads.matches(line) == [], line


@pytest.mark.parametrize(
    ("line", "terms"),
    [
        ("ipsec_pki_path: x509 dir", ["x509"]),
        ("KeyPairGenerator", ["keypair"]),
        ("rsa4096 aes256gcm16", ["aes", "rsa"]),
        ("sha384", ["sha384"]),
        ("SHA-256", ["sha256"]),
        ("ssh-keygen -t ed25519", ["ssh", "keygen", "ed25519", "ssh keygen"]),
    ],
)
def test_matched_terms(line, terms):
    assert sorted(leads.matches(line)) == sorted(terms)


def test_text_lead_reasons_name_the_terms():
    found = leads.text_leads({"a.conf": ["noise", "key = X25519"]})
    assert found == {("a.conf", 2): {"text:x25519"}}


def test_leads_carry_screened_context_role_and_no_enclosing_without_trailmark(monkeypatch):
    monkeypatch.setattr(leads.callgraph, "build", lambda files: None)
    plist = ["<dict>", "<key>DiffieHellmanGroup</key>", "<integer>20</integer>", "</dict>"]
    secret, _ = sensitive.screen(['password: "hunter2-Secret-99"'])
    files = {"roles/vpn/templates/mobileconfig.j2": plist, "app.py": [*secret, "aes = AES()"]}
    found, graph = leads.find(files)
    by_path = {lead["path"]: lead for lead in found}
    apple = by_path["roles/vpn/templates/mobileconfig.j2"]
    assert graph is None and apple["enclosing"] is None and apple["role"] == "template"
    assert apple["context"] == [
        {"line": 1, "text": "<dict>"},
        {"line": 3, "text": "<integer>20</integer>"},
        {"line": 4, "text": "</dict>"},
    ]
    assert by_path["app.py"]["context"] == [{"line": 1, "text": 'password: "[redacted]"'}]
