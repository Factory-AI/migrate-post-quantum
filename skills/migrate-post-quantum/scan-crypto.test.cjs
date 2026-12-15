'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { scan } = require('./scan-crypto.cjs');

function tree(files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqm-scan-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(root, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return root;
}

const patternsAt = (result, file) => result.candidates.filter((c) => c.file === file).map((c) => c.pattern);

test('finds classical public-key use across languages', () => {
  const root = tree({
    'a.js': "const { generateKeyPairSync } = require('crypto');\ngenerateKeyPairSync('rsa', { modulusLength: 2048 });\n",
    'b.go': 'key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n',
    'c.py': 'from cryptography.hazmat.primitives.asymmetric import x25519, ed25519\n',
    'd.conf': 'ssl_ciphers DHE-RSA-AES256-GCM-SHA384;\n',
    'e.txt': 'ssh-dss AAAAB3 legacy\n',
  });
  const result = scan(root);
  assert.ok(patternsAt(result, 'a.js').includes('rsa'));
  assert.ok(patternsAt(result, 'a.js').includes('crypto-api'));
  assert.ok(patternsAt(result, 'b.go').includes('ecdsa'));
  assert.ok(patternsAt(result, 'c.py').includes('ecdh'));
  assert.ok(patternsAt(result, 'c.py').includes('eddsa'));
  assert.ok(patternsAt(result, 'd.conf').includes('dh'));
  assert.ok(patternsAt(result, 'd.conf').includes('tls-config'));
  assert.ok(patternsAt(result, 'e.txt').includes('dsa'));
});

test('does not mistake ordinary words or post-quantum names for classical algorithms', () => {
  const root = tree({
    'words.txt': 'universal parsable traversal\nThe adversary reversal\n',
    'pq.txt': 'sigalg = ML-DSA-65\nscheme = SLH-DSA-SHA2-128s\n',
  });
  const result = scan(root);
  assert.deepEqual(patternsAt(result, 'words.txt'), []);
  assert.deepEqual([...new Set(patternsAt(result, 'pq.txt'))], ['post-quantum']);
});

test('reports hybrid and post-quantum groups as post-quantum candidates', () => {
  const root = tree({ 'nginx.conf': 'ssl_ecdh_curve X25519MLKEM768:X25519;\n', 'sshd_config': 'KexAlgorithms mlkem768x25519-sha256\n' });
  const result = scan(root);
  assert.ok(patternsAt(result, 'nginx.conf').includes('post-quantum'));
  assert.ok(patternsAt(result, 'sshd_config').includes('post-quantum'));
  assert.ok(patternsAt(result, 'sshd_config').includes('ssh-config'));
});

test('never prints private key material or long tokens', () => {
  const filler = 'A'.repeat(56);
  const root = tree({
    'key.pem': `-----BEGIN RSA PRIVATE KEY-----\n${filler}\n${filler}\n-----END RSA PRIVATE KEY-----\n`,
    'env.sh': `export JWT_PUBLIC_KEY="${filler}${filler}" # RS256\n`,
  });
  for (const result of [scan(root), scan(root, { lineExcerpts: true })]) {
    const json = JSON.stringify(result);
    assert.ok(!json.includes(filler));
    const key = result.candidates.filter((c) => c.file === 'key.pem');
    assert.deepEqual(key.map((c) => c.pattern).sort(), ['key-or-certificate-file', 'private-key-material']);
  }
  assert.ok(scan(root, { lineExcerpts: true }).candidates.some((c) => c.file === 'env.sh' && c.text.includes('[redacted]')));
});

test('flags key and certificate files by name, including binary keystores', () => {
  const root = tree({ 'certs/server.p12': Buffer.from([0, 1, 2, 3]), 'home/.ssh/id_ed25519': 'x\n', 'notes.md': 'nothing here\n' });
  const result = scan(root);
  assert.deepEqual(patternsAt(result, 'certs/server.p12'), ['key-or-certificate-file']);
  assert.deepEqual(patternsAt(result, 'home/.ssh/id_ed25519'), ['key-or-certificate-file']);
  assert.deepEqual(patternsAt(result, 'notes.md'), []);
});

test('reads manifests for crypto libraries and keeps lock files quiet', () => {
  const root = tree({
    'package.json': '{ "dependencies": { "jsonwebtoken": "^9.0.0", "left-pad": "1.0.0" } }\n',
    'package-lock.json': '{ "packages": { "node_modules/jose": { "version": "5.0.0", "integrity": "sha1-abc" }, "node_modules/jose/x": {} } }\n',
    'requirements.txt': 'PyJWT==2.8.0\nrequests==2.0\nrsa>=4\n',
    'go.mod': 'require github.com/golang-jwt/jwt/v5 v5.2.0\n',
  });
  const result = scan(root);
  const libs = result.candidates.filter((c) => c.pattern === 'crypto-library').map((c) => `${c.ecosystem}:${c.library}`).sort();
  assert.deepEqual(libs, ['go:github.com/golang-jwt/jwt', 'npm:jose', 'npm:jsonwebtoken', 'pypi:pyjwt', 'pypi:rsa']);
  assert.deepEqual(patternsAt(result, 'package-lock.json'), ['crypto-library']);
});

test('skips vendored directories unless asked and caps repeats per file', () => {
  const root = tree({
    'node_modules/x/index.js': 'RSA\n',
    'src/many.js': `${'const a = "RS256";\n'.repeat(20)}`,
  });
  const result = scan(root, { maxPerFile: 3 });
  assert.deepEqual(patternsAt(result, 'node_modules/x/index.js'), []);
  assert.ok(result.stats.ignored_directories.includes('node_modules'));
  assert.equal(patternsAt(result, 'src/many.js').filter((p) => p === 'rsa').length, 3);
  assert.ok(result.stats.suppressed >= 17);
  assert.ok(patternsAt(scan(root, { includeVendored: true }), 'node_modules/x/index.js').includes('rsa'));
});

test('command line writes a file and rejects a missing directory', () => {
  const root = tree({ 'a.txt': 'ECDSA\n' });
  const out = path.join(root, 'out.json');
  const ok = spawnSync(process.execPath, [path.join(__dirname, 'scan-crypto.cjs'), root, '--out', out], { encoding: 'utf8' });
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(fs.readFileSync(out, 'utf8')).summary.by_pattern.ecdsa, 1);
  const bad = spawnSync(process.execPath, [path.join(__dirname, 'scan-crypto.cjs'), path.join(root, 'missing')], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
});

test('does not open secret containers and redacts values assigned to secret-looking names', () => {
  const root = tree({
    '.env': 'JWT_ALG=RS256\nAPI_TOKEN=abc12345\n',
    'prod.tfvars': 'rsa_bits = 4096\n',
    'deploy/server.key': 'ECDSA\n',
    'config.yaml': 'jwt_secret: hunter2hunter2 # HS256\n',
    'app.js': "const apiKey = 'sk-short-123'; // used for RS256 exchange\nconst token = jwt.sign(payload, key, { algorithm: 'RS256' });\n",
  });
  for (const result of [scan(root), scan(root, { lineExcerpts: true })]) {
    const json = JSON.stringify(result.candidates);
    for (const secret of ['abc12345', 'hunter2hunter2', 'sk-short-123']) assert.ok(!json.includes(secret), secret);
    assert.deepEqual(result.stats.secret_files_not_opened.sort(), ['.env', 'deploy/server.key', 'prod.tfvars']);
    assert.deepEqual(patternsAt(result, '.env'), []);
    assert.deepEqual(patternsAt(result, 'deploy/server.key'), ['key-or-certificate-file']);
  }
  assert.ok(scan(root, { lineExcerpts: true }).candidates.some((c) => c.file === 'app.js' && c.text.includes('jwt.sign(payload')));
  const bare = scan(root, { noExcerpts: true });
  assert.ok(bare.candidates.length > 0 && bare.candidates.every((c) => c.text.startsWith('[')));
});

test('by default reports only the matched term, never the rest of the line', () => {
  const root = tree({
    'app.js': "const k = 'zq9-short'; jwt.sign(p, k, { algorithm: 'RS256' });\n",
    'package.json': '{ "dependencies": { "jsonwebtoken": "^9.0.0" }, "token": "zq9-short" }\n',
  });
  const result = scan(root);
  assert.ok(!JSON.stringify(result.candidates).includes('zq9-short'));
  assert.ok(result.candidates.length > 0 && result.candidates.every((c) => c.text.startsWith('[')));
  assert.ok(result.candidates.some((c) => c.file === 'app.js' && c.pattern === 'rsa' && c.text === '[match] RS256'));
  assert.ok(result.candidates.some((c) => c.pattern === 'crypto-library' && c.text === '[match] jsonwebtoken'));
  assert.equal(result.options.lineExcerpts, false);
});

test('redacts passwords, .NET XML appSettings and connection strings when --line-excerpts is enabled', () => {
  const root = tree({
    'Web.config': [
      '<configuration>',
      '  <appSettings>',
      '    <add key="SamlSigningPassword" value="example-saml-1" />',
      '    <add key="SamlCertKey" value="example-cert-2" />',
      '    <add key="RsaKeyPassword" value="example-xml-3" />',
      '    <add value="example-rev-4" key="RsaReversePassword" />',
      '  </appSettings>',
      '  <connectionStrings>',
      '    <add name="Db" connectionString="Server=db;User Id=sa;Password=example-conn-5;SslProtocol=TLSv1.2;" />',
      '    <add name="AltDb" connectionString="Server=db;Pwd=example-pwd-6;Certificate=X509;" />',
      '  </connectionStrings>',
      '</configuration>',
      '',
    ].join('\n'),
    'appsettings.json': [
      '{',
      '  "JwtInline": { "alg": "RS256", "signingKey": "example-sign-7", "secret": "example-sec-8" },',
      '  "TlsDb": "Server=db;Password=example-json-9;MinVersion=TLSv1.2;",',
      '  "RsaConfig": { "algorithm": "RSA", "passphrase": "example-phrase-10", "password": "example-or-tail11" },',
      '  "TlsPwd": { "minVersion": "TLSv1.2", "password": "example-plain-12" }',
      '}',
      '',
    ].join('\n'),
  });
  for (const result of [scan(root), scan(root, { lineExcerpts: true })]) {
    const json = JSON.stringify(result.candidates);
    const placeholders = [
      'example-saml-1',
      'example-cert-2',
      'example-xml-3',
      'example-rev-4',
      'example-conn-5',
      'example-pwd-6',
      'example-sign-7',
      'example-sec-8',
      'example-json-9',
      'example-phrase-10',
      'example-or-tail11',
      'tail11',
      'example-plain-12',
    ];
    for (const value of placeholders) assert.ok(!json.includes(value), `leaked ${value}`);
  }
  const excerpts = scan(root, { lineExcerpts: true }).candidates;
  assert.ok(excerpts.some((c) => c.file === 'Web.config' && c.text.includes('TLSv1.2') && c.text.includes('[redacted]')));
  assert.ok(excerpts.some((c) => c.file === 'appsettings.json' && c.text.includes('RS256') && c.text.includes('[redacted]')));
});

test('points at release steps and network clients, which carry no algorithm name', () => {
  const root = tree({
    '.github/workflows/release.yml': 'permissions:\n  id-token: write\nsteps:\n  - uses: pypa/gh-action-pypi-publish@release/v1\n',
    'client.py': 'import httpx\n',
    'client.js': "const res = await fetch('https://api.example/v1');\n",
    'prose.md': 'We fetch the data and import requests weekly.\n',
  });
  const result = scan(root);
  assert.ok(patternsAt(result, '.github/workflows/release.yml').includes('release-and-identity'));
  assert.ok(patternsAt(result, 'client.py').includes('network-client'));
  assert.ok(patternsAt(result, 'client.js').includes('network-client'));
  assert.deepEqual(patternsAt(result, 'prose.md'), []);
});

test('points at corporate systems: mail signing, disk encryption and device management', () => {
  const root = tree({
    'dns/zone.tf': 'name = "selector1._domainkey.example.com"\nvalue = "v=DKIM1; k=rsa; p=abc"\n',
    'mdm/profile.yaml': 'filevault: required\nprovider: jamf\n',
    'notes.md': 'We read the mail and kept the domain.\n',
  });
  const result = scan(root);
  assert.ok(patternsAt(result, 'dns/zone.tf').includes('corporate-systems'));
  assert.ok(patternsAt(result, 'mdm/profile.yaml').includes('corporate-systems'));
  assert.deepEqual(patternsAt(result, 'notes.md'), []);
});

test('finds legacy ciphers in any case, JCA and platform names, encoded keys and TLS settings', () => {
  const filler = 'A'.repeat(300);
  const root = tree({
    'Legacy.java': 'Cipher.getInstance("DESede/CBC/PKCS5Padding");\nSignature.getInstance("SHA256withRSA");\nKeyPairGenerator.getInstance("EC");\n',
    'rc4.go': 'c, _ := rc4.NewCipher(k)\n',
    'EcdhEs.java': 'class EcdhEsCekManagementProviderFactory {}\n',
    'Sign.swift': 'let key = P256.Signing.PrivateKey()\n',
    'key.js': `const k = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC${filler}';\n`,
    'ssh.yaml': `host_key: AAAAB3NzaC1yc2EAAAADAQABAAABAQ${filler}\n`,
    'verify.js': 'const PUB = `-----BEGIN PUBLIC KEY-----\n',
    'release.asc': '-----BEGIN PGP SIGNATURE-----\n',
    'oid.py': 'EC_PUBLIC_KEY = "1.2.840.10045.2.1"\n',
    'application.properties': 'quarkus.http.ssl.cipher-suites=TLS_AES_128_GCM_SHA256\n',
    'Mail.java': 'props.put("mail.smtp.starttls.enable", "true");\n',
    'store.bcfks': Buffer.from([0, 1, 2, 3]),
  });
  const result = scan(root);
  const at = (file, line) => result.candidates.filter((c) => c.file === file && c.line === line).map((c) => c.pattern);
  assert.ok(at('Legacy.java', 1).includes('symmetric-hash-review'));
  assert.ok(at('Legacy.java', 2).includes('rsa'));
  assert.ok(at('Legacy.java', 3).includes('ecdsa'));
  assert.ok(at('rc4.go', 1).includes('symmetric-hash-review'));
  assert.ok(at('EcdhEs.java', 1).includes('ecdh'));
  assert.ok(at('Sign.swift', 1).includes('ecdsa'));
  assert.ok(at('key.js', 1).includes('encoded-key'));
  assert.ok(at('ssh.yaml', 1).includes('encoded-key'));
  assert.ok(at('verify.js', 1).includes('certificates'));
  assert.ok(at('release.asc', 1).includes('code-signing'));
  assert.ok(at('oid.py', 1).includes('algorithm-oid'));
  assert.ok(at('application.properties', 1).includes('tls-config'));
  assert.ok(at('Mail.java', 1).includes('tls-config'));
  assert.deepEqual(patternsAt(result, 'store.bcfks'), ['key-or-certificate-file']);
  assert.ok(result.stats.secret_files_not_opened.includes('store.bcfks'));
  assert.ok(!JSON.stringify(result).includes(filler));
});

test('treats a PGP private key block as private key material', () => {
  const filler = 'B'.repeat(56);
  const root = tree({ 'keys.asc': `-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n${filler}\n-----END PGP PRIVATE KEY BLOCK-----\nRSA after the block\n` });
  for (const result of [scan(root), scan(root, { lineExcerpts: true })]) {
    assert.ok(!JSON.stringify(result).includes(filler));
    assert.deepEqual(result.candidates.filter((c) => c.line === 1).map((c) => c.pattern), ['private-key-material']);
    assert.ok(result.candidates.some((c) => c.line === 5 && c.pattern === 'rsa'));
  }
});

test('finds public-key and TLS use by language: Java, Python, Go, JS, C#, C, PHP and config files', () => {
  const cases = [
    ['META-INF/services/Factory', 'org.example.crypto.RS256SignatureProviderFactory', 'rsa'],
    ['EcPub.java', 'ECPublicKey pub = (ECPublicKey) pair.getPublic();', 'ecdsa'],
    ['DsaPub.java', 'DSAPublicKey k = (DSAPublicKey) f.generatePublic(spec);', 'dsa'],
    ['DhSpec.java', 'DHParameterSpec spec = new DHParameterSpec(p, g);', 'dh'],
    ['Nimbus.java', 'ECKey jwk = new ECKeyGenerator(Curve.P_256).generate();', 'ecdsa'],
    ['Ks.java', 'KeyStore ks = KeyStore.getInstance(type);', 'crypto-api'],
    ['Imp.java', 'import javax.net.ssl.*;', 'crypto-api'],
    ['Kmf.java', 'KeyManagerFactory kmf = KeyManagerFactory.getInstance(alg);', 'tls-config'],
    ['Kp.java', 'KeyPair pair = generator.genKeyPair();', 'crypto-api'],
    ['SigAlg.java', 'String alg = client.getAttribute(SIGNATURE_ALGORITHM);', 'crypto-api'],
    ['Verify.java', 'if (!verifySignature(token)) return;', 'token-signing'],
    ['Dpop.java', 'if (config.isUseDPoP()) {', 'token-signing'],
    ['Ocsp.java', 'abstract static class OCSPChecker {', 'certificates'],
    ['DbOpt.java', 'Option<String> DB_TLS_MODE = option("db-tls-mode");', 'tls-config'],
    ['Conf.java', 'private void configureTls(WebClientOptions options) {', 'tls-config'],
    ['Kex.java', 'public final class HybridKeyExchange {', 'tls-config'],
    ['Oid.java', 'if (id.equals(X9ObjectIdentifiers.id_ecPublicKey)) {', 'ecdsa'],
    ['kafka.properties', 'ssl.cipher.suites=${SUITES}', 'tls-config'],
    ['dsa_gen.py', 'key = dsa.generate_private_key(key_size=2048)', 'dsa'],
    ['dh_gen.py', 'params = dh.generate_parameters(generator=2, key_size=2048)', 'dh'],
    ['load.py', 'key = serialization.load_pem_private_key(data, password=None)', 'crypto-api'],
    ['ecc.py', 'key = ECC.import_key(blob)', 'ecdsa'],
    ['sig.py', 'signer = pkcs1_15.new(key)', 'rsa'],
    ['tlsctx.py', 'ctx = ssl.create_default_context()', 'tls-config'],
    ['db.py', 'conn = psycopg2.connect(dsn, sslmode="verify-full")', 'tls-config'],
    ['jwt.go', 'token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)', 'ecdsa'],
    ['curves.go', 'curves := []tls.CurveID{tls.CurveP384}', 'ecdh'],
    ['ver.go', 'v := tls.VersionTLS13', 'tls-config'],
    ['ssh.go', 'signer, err := ssh.ParsePrivateKey(pemBytes)', 'crypto-api'],
    ['keys.js', 'const k = crypto.createPrivateKey(pem);', 'crypto-api'],
    ['jose.ts', 'const key = await importSPKI(spki, alg);', 'crypto-api'],
    ['jwks.json', '{"keys":[{"kty":"OKP","use":"sig"}]}', 'eddsa'],
    ['Dsa.cs', 'var dsa = new DSACryptoServiceProvider();', 'dsa'],
    ['Ssl.cs', 'ssl.AuthenticateAsClient(host, null, SslProtocols.Tls12, true);', 'tls-config'],
    ['Imp.cs', 'key.ImportSubjectPublicKeyInfo(der, out _);', 'crypto-api'],
    ['ec.c', 'ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);', 'ecdsa'],
    ['dh.c', 'DH *dh = DH_new();', 'dh'],
    ['ctx.c', 'SSL_CTX_set_cipher_list(ctx, list);', 'tls-config'],
    ['box.c', 'crypto_box_keypair(pk, sk);', 'crypto-api'],
    ['oid.c', 'static const char oid[] = "2a864886f70d010101";', 'algorithm-oid'],
    ['ec.php', 'use phpseclib3\\Crypt\\EC;', 'crypto-api'],
    ['dr.yaml', 'minProtocolVersion: TLSV1_2', 'tls-config'],
    ['haproxy.cfg', 'ssl-default-bind-ciphers PROFILE=SYSTEM', 'tls-config'],
    ['jdbc.properties', 'url=jdbc:mysql://db/app?useSSL=true', 'tls-config'],
    ['sshd_config', 'TrustedUserCAKeys /etc/ssh/user_ca', 'ssh-config'],
    ['req.cnf', 'default_bits = 2048', 'certificates'],
    ['tls.yaml', 'type: kubernetes.io/tls', 'certificates'],
    ['dh.txt', '-----BEGIN DH PARAMETERS-----', 'certificates'],
    ['package.json', '"publishConfig": { "access": "public" },', 'release-and-identity'],
  ];
  const quiet = ['const atlas = loadAtlas(); // Atlassian', 'text.split(lines); // CRLF', 'Part PS2560 and MRS256', 'Launch an EC2 instance', 'mydsa = load(); desc = "dhcp_new"'];
  const root = tree({
    ...Object.fromEntries(cases.map(([file, line]) => [file, `${line}\n`])),
    'quiet.txt': `${quiet.join('\n')}\n`,
    'mq.kdb': Buffer.from([0, 1]),
    'signer.p8': Buffer.from([0, 1]),
    'chain.p7b': Buffer.from([0, 1]),
  });
  const result = scan(root);
  for (const [file, , pattern] of cases) assert.ok(patternsAt(result, file).includes(pattern), `${file}: expected ${pattern}`);
  assert.deepEqual(patternsAt(result, 'quiet.txt'), []);
  for (const file of ['mq.kdb', 'signer.p8', 'chain.p7b']) assert.deepEqual(patternsAt(result, file), ['key-or-certificate-file']);
  assert.ok(result.stats.secret_files_not_opened.includes('mq.kdb'));
  assert.ok(result.stats.secret_files_not_opened.includes('signer.p8'));
});

test('reads .NET project files and more Java, Go, npm and Python manifests for crypto libraries', () => {
  const root = tree({
    'App.csproj': '<PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="7.0.0" />\n<PackageReference Include="Serilog" Version="3.0.0" />\n',
    'pom.xml': '<artifactId>jose4j</artifactId>\n',
    'go.mod': 'require github.com/dgrijalva/jwt-go v3.2.0+incompatible\n',
    'package.json': '{ "dependencies": { "node-jose": "^2.2.0" } }\n',
    'requirements.txt': 'jwcrypto==1.5.0\n',
  });
  const libs = scan(root).candidates.filter((c) => c.pattern === 'crypto-library').map((c) => `${c.ecosystem}:${c.library}`).sort();
  assert.deepEqual(libs, ['go:github.com/dgrijalva/jwt-go', 'maven:jose4j', 'npm:node-jose', 'nuget:System.IdentityModel.Tokens.Jwt', 'pypi:jwcrypto']);
});
