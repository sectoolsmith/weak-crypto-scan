#!/usr/bin/env python3
"""Weak-crypto scanner: regex leads for weak, legacy or misused cryptography.

Runs a pack of regex rules over one or many git repositories (any branch, tag
or commit, read straight from git objects, so nothing is checked out), over a
working copy, or over a plain folder. Writes a TSV of raw hits and prints a
per-rule summary. A hit is a lead to read in context, not a finding.

Needs Python 3.9+ and git. No other dependencies.

  scan_weak_crypto.py PATH [PATH ...]           PATH = a repo, or a folder of repos
  scan_weak_crypto.py --ref origin/staging PATH another branch / tag / commit
  scan_weak_crypto.py --worktree PATH           the files on disk, not a commit
  scan_weak_crypto.py --list-rules              show the rule pack
  scan_weak_crypto.py --self-test               check the rules on this machine
  scan_weak_crypto.py --diff OLD.tsv NEW.tsv    hits that went away / appeared
  scan_weak_crypto.py --mask FILE [FILE ...]    print files with secret values masked
  git show REF:PATH | scan_weak_crypto.py --mask   the same for a file at a commit

Output columns: repo, rule, kind, path, line, text.
Secret-looking values in "text" are masked unless --no-redact is given. Masking
is best effort, so still treat the output file as sensitive.
"""
from __future__ import annotations

import argparse
import collections
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.0.2"
MAX_LINE = 1500         # longer lines (in bytes) are minified or generated: reported as LONGLINE
MAX_LABEL = 100000      # longest line the rules are named for
MAX_TEXT = 400          # characters of the matching line kept in the output
STALE_DAYS = 7          # warn when a clone last heard from its remote longer ago than this
FIND_DEPTH = 4          # folder levels below PATH that are searched for git repositories
FIND_DIRS = 20000       # folders looked at before that search stops
Q = r"""['"`]"""

# ---------------------------------------------------------------------------
# Rule pack. (name, kind, what a hit means, regex). <Q> stands for any quote.
# kind:  weak      = usually a real problem, or needs a stated reason
#        review    = depends on what the value is used for
#        inventory = neutral: shows where crypto happens so you can read it
#        good      = the safe primitive is already in use here
# To add a rule, append a tuple here and a sample line in _SAMPLES, then run
# --self-test. Patterns must work in both PCRE (git grep -P) and Python re.
# Keep them cheap on very long lines: start with a literal or a short
# alternation, not with \w* or .*, and bound every "anything" gap (.{0,1500}
# covers a whole reportable line, see MAX_LINE). git's regex engine gives up on
# a file when one line costs too much, and that repo then needs the slow engine.
# ---------------------------------------------------------------------------
# Function names CRYPTO_FN looks for. The gap in generate<Something>Token is bounded to keep the pattern cheap.
_FN = (r"(?:encrypt|decrypt|encipher|decipher|obfuscat|hash_?pass|random_?string|gen_?random|gen_?otp|make_?id"
       r"|generate(?!_?(?:qr|bar))_?\w{0,20}?(?:token|otp|code|passw|secret|key|nonce|salt)|create_?\w{0,20}?(?:token|otp|nonce|salt))")
# Names KEY_ASSIGN leaves alone: public by design, or already reported by HARD_KEY.
_NOT_KEY = "".join("(?<!%s%skey)" % (stem, sep) for stem in (
    "site", "public", "publishable", "private", "encryption", "enc", "aes", "cipher", "crypto", "hmac", "signing",
    "sign", "jwt", "secret") for sep in ("", "_"))

_RULES = [
    # hashing
    ("HASH_MD5", "weak", "MD5 through crypto.createHash",
     r"createHash\(\s*<Q>md5<Q>"),
    ("HASH_SHA1", "weak", "SHA-1 through crypto.createHash",
     r"createHash\(\s*<Q>sha-?1<Q>"),
    ("HMAC_WEAK", "weak", "HMAC-MD5 or HMAC-SHA1 through crypto.createHmac",
     r"createHmac\(\s*<Q>(md5|sha-?1)<Q>"),
    ("HASH_OTHER", "inventory", "every createHash / createHmac call (what is each hash used for? a fast hash on a password is a finding)",
     r"create(Hash|Hmac)\("),
    ("MD5_LIB", "review", "import of a standalone hash library (md5, sha1, js-sha256, object-hash, ...)",
     r"(require\(\s*<Q>|from\s+<Q>)(md5|js-md5|blueimp-md5|md5-hex|md5-file|sha1|js-sha1|crypto-md5|object-hash|hash\.js|sha\.js|js-sha256)<Q>"),
    ("MD5_CALL", "weak", "bare md5( / sha1( call (JavaScript helpers, PHP built-ins, SQL) and node-forge md.md5 / md.sha1",
     r"(?<![\w.'\"`/-])(md5|MD5|sha1|SHA1)\s*\(|\bmd\.(md5|sha1)\.create\("),
    ("HASH_NAME", "review", "MD5 / SHA-1 / MD4 / RIPEMD-160 named in a string literal, where the algorithm is passed as a value (WebCrypto subtle.digest('SHA-1'), { hash: 'SHA-1' }, a config constant, SQL HASHBYTES)",
     r"<Q>(?<!createHash\(<Q>)(?<!createHmac\(<Q>)(?<!getInstance\(<Q>)(?<!hash\(<Q>)(?<!hash_hmac\(<Q>)(?<!\.new\(<Q>)(?<!digestmod=<Q>)(?i:md2|md4|md5|sha-?1|ripemd-?160)<Q>(?!\s*:)"),
    ("CRYPTOJS_WEAK", "weak", "CryptoJS MD5 / SHA1 / DES / TripleDES / RC4 / Rabbit",
     r"CryptoJS\.(MD5|SHA1|HmacMD5|HmacSHA1|DES|TripleDES|RC4|RC4Drop|Rabbit|RabbitLegacy)\b|crypto-js/(md5|sha1|hmac-md5|hmac-sha1|tripledes|rc4|rabbit)"),
    ("CRYPTOJS_AES", "review", "CryptoJS AES and its mode / padding / KDF helpers (passphrase mode derives the key with MD5; a key shipped to the browser protects nothing)",
     r"CryptoJS\.AES\.|crypto-js/aes|CryptoJS\.(mode|pad|enc|PBKDF2|lib)\b"),
    # ciphers
    ("CIPHER_NOIV", "weak", "crypto.createCipher / createDecipher (deprecated: MD5 key derivation, no IV)",
     r"create(Cipher|Decipher)\("),
    ("CIPHER_IV", "inventory", "createCipheriv / createDecipheriv (check algorithm, where the key and IV come from, auth tag)",
     r"create(Cipher|Decipher)iv\("),
    ("CIPHER_ALGO", "review", "cipher name in a string literal (des, 3des, rc4, blowfish, aes-*-ecb/cbc/gcm, ...)",
     r"<Q>(?<!gen_salt\(<Q>)((?i:des-ede3?(-cbc|-ecb|-cfb|-ofb)?|des-(cbc|ecb|cfb|ofb)|des3|3des|desede|tripledes|rc4|rc2[-a-z0-9]*|bf-(cbc|ecb|cfb|ofb)|blowfish|aes-?(128|192|256)(-(ecb|cbc|ctr|gcm|ccm|cfb|cfb8|ofb|xts))?|chacha20-poly1305|(idea|seed)-(cbc|ecb|cfb|ofb)|camellia[-0-9a-z]*)|des|DES|bf)<Q>"),
    ("ECB", "weak", "ECB mode",
     r"MODE_ECB|mode\.ECB|(?i:[-_]ecb)\b"),
    ("RSA", "review", "RSA padding constants, public/private encrypt calls, key generation, DH / ECDH (check padding and key size)",
     r"RSA_PKCS1_PADDING|RSA_NO_PADDING|RSA_PKCS1_OAEP_PADDING|publicEncrypt\(|privateDecrypt\(|privateEncrypt\(|publicDecrypt\(|NodeRSA|node-rsa|modulusLength|generateKeyPair|createDiffieHellman|createECDH|namedCurve|getDiffieHellman\(|<Q>modp\d+<Q>"),
    ("KEY_SIZE", "review", "RSA / DSA / DH key under 2048 bits, or an elliptic curve under 224 bits (modulusLength, key_size, bits, genrsa, ssh-keygen -b, secp192r1, prime192v1, P-192, ...). The same numbers show up for other things, so check what is being sized",
     r"(?i)(modulusLength|key_?size|key_?length|private_key_bits|\bbits)<Q>?\s*[:=]>?\s*([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|\b(RSA|DSA|DH)(::|\.)(generate|new|Create)\(\s*([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|RSACryptoServiceProvider\(\s*([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|GenerateKey\([^,()]{1,40},\s*([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|(keyPairGen\w*|kpg|keyGen\w*)\.initialize\(\s*([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|\b(genrsa|dhparam|gendh|ssh-keygen)\b.{0,80}?\b([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|\brsa:([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|createDiffieHellman\(\s*([5-9]\d\d|1\d{3}|20[0-3]\d|204[0-7])\b|\b(secp1\d\d[rk][12]|sect1\d\d[rk][12]|prime192v[123]|brainpoolP(160|192)[rt]1|P-192)\b"),
    ("SIGN", "inventory", "createSign / createVerify / crypto.sign / crypto.verify (check the digest algorithm)",
     r"create(Sign|Verify)\(|crypto\.(sign|verify)\("),
    ("SIG_ALG_WEAK", "weak", "signature or MAC algorithm built on SHA-1 or MD5, named in a string or identifier (RSA-SHA1, SHA1withRSA, HMAC-SHA1, xmldsig rsa-sha1, signatureAlgorithm: 'sha1')",
     r"(?i)\b(RSA|DSA|ECDSA)[-_]?(with[-_]?)?(SHA-?1|MD5)\b|\b(SHA-?1|MD5)[-_]?with[-_]?(RSA|DSA|ECDSA)|\bHMAC[-_]?(SHA-?1|MD5)\b|(signature|digest)_?Algorithm<Q>?\s*[:=]\s*<Q>(sha-?1|md5)<Q>"),
    ("KDF", "review", "password hashing and key derivation: pbkdf2, scrypt, argon2, bcrypt cost / salt rounds, PBEKeySpec, SecretKeyFactory, *PasswordEncoder, Rfc2898DeriveBytes (check the algorithm and the work factor)",
     r"pbkdf2(Sync)?\(|scrypt(Sync)?\(|argon2|bcrypt\w*\.(hash|hashSync|genSalt|genSaltSync)\(|genSaltSync\(|(?i:salt_?rounds)|SALT_WORK_FACTOR|bcrypt-nodejs|gensalt\(|hashpw\(|pbkdf2_hmac|PBKDF2(HMAC)?\(|hash_pbkdf2\(|GenerateFromPassword\(|\b(pbkdf2|scrypt)\.Key\(|PBEKeySpec\(|PasswordEncoder\b|BCrypt::|Rfc2898DeriveBytes|PasswordDeriveBytes|SecretKeyFactory\.getInstance\("),
    # randomness
    ("MATH_RANDOM", "review", "Math.random() (a finding only when the value is a token, OTP, code, password or key)",
     r"Math\.random\("),
    ("RANDOM_LIB", "review", "import of a random / id / OTP generator library (is its generator a CSPRNG in the installed version?)",
     r"(require\(\s*<Q>|from\s+<Q>)(uniqid|shortid|hat|node-uuid|random-js|chance|otp-generator|randomstring|rand-token|crypto-random-string|generate-password|nanoid|uid-safe|uid2|uid|cuid|puid|randomatic|unique-string|voucher-code-generator|coupon-code|otplib|speakeasy|totp-generator|notp|password-generator|secure-random|csprng|random-token|uuid/v1)<Q>"),
    ("UUID_V1", "review", "UUID v1 (timestamp + MAC address: guessable when used as a token)",
     r"uuid\.v1\(|uuidv1\(|v1\s+as\s+uuid|uuid/v1|[{,]\s*v1\s*[:,}]"),
    ("LODASH_RANDOM", "review", "lodash random / sample / shuffle (Math.random underneath)",
     r"_\.(random|sample|sampleSize|shuffle)\("),
    ("DATE_TOKEN", "review", "token / OTP / secret-like name assigned from a timestamp, or a hash fed with the clock: md5(uniqid()), sha256(email + Date.now()) (predictable when the result is used as a token)",
     r"(?i)(token|otp|secret|passw|reset\w*code|verif\w*code|invit\w*code|activation\w*)\w*\s*[:=][^=>].{0,80}(Date\.now\(\)|getTime\(\)|\.unix\(\)|\.valueOf\(\)|new Date\(\))"
     r"|(createHash\([^)]{0,20}\)\.update|\b(md5|sha1|sha256|sha512|hash|hash_hmac)|hashlib\.\w+)\(.{0,80}(Date\.now\(\)|getTime\(\)|\btime\(\)|microtime\(|uniqid\()"),
    ("RAND_CALL", "review", "bare rand( / srand( call (PHP, Ruby, C, Perl, SQL: not a CSPRNG; a finding only when the value is a token, OTP, code, password or key)",
     r"(?<![\w.$>:])s?rand\s*\("),
    ("PSEUDO_RANDOM", "weak", "crypto.pseudoRandomBytes (deprecated)",
     r"pseudoRandomBytes"),
    ("CSPRNG_GOOD", "good", "CSPRNG in use: randomBytes / randomInt / randomUUID / getRandomValues, SecureRandom, Python secrets / os.urandom, Go crypto/rand, PHP random_bytes / random_int, .NET RandomNumberGenerator",
     r"randomBytes\(|randomInt\(|randomUUID\(|getRandomValues\(|randomFillSync\(|\bSecureRandom\b|\bsecrets\.(token_\w+|choice|randbelow|randbits)\(|\bos\.urandom\(|SystemRandom\(|\"crypto/rand\"|\brandom_bytes\(|\brandom_int\(|SecRandomCopyBytes|RandomNumberGenerator|RNGCryptoServiceProvider"),
    # JWT
    ("JWT_VERIFY", "inventory", "JWT verification (is there an algorithms allow-list? where does the secret come from?)",
     r"(?i)jwt\w*\.verify\(|jsonwebtoken\w*\.verify\(|JWT\.verify\(|jose\.jwtVerify|jwtVerify\("),
    ("JWT_DECODE", "review", "JWT read without verification: jwt.decode, jwt-decode, ParseUnverified, ReadJwtToken, get_unverified_claims (a finding when the claims drive an auth decision; in PyJWT and php-jwt decode() does verify, so read the arguments)",
     r"(?i)jwt\w*\.decode\(|jwt_decode\(|jwtDecode\(|jsonwebtoken\w*\.decode\(|decodeJwt\(|ParseUnverified\(|ReadJwtToken\(|get_unverified_(claims|headers?)\(|\.parseClaimsJwt\("),
    ("JWT_SIGN", "inventory", "JWT signing (check algorithm, expiry, where the secret comes from)",
     r"(?i)jwt\w*\.sign\(|jsonwebtoken\w*\.sign\(|new SignJWT"),
    ("JWT_ALG", "inventory", "algorithm settings (algorithms: [...], alg: '...')",
     r"algorithms?\s*:\s*\[?\s*[\w.'\"`]+|JWT_ALGORITHM|(?i:alg)\s*:\s*<Q>"),
    ("JWT_NONE", "weak", "'none' algorithm set or accepted",
     r"(?i)(alg\w*\s*[:=]\s*\[?\s*<Q>none<Q>|<Q>none<Q>\s*\])"),
    ("JWT_IGNORE_EXP", "weak", "expiry or signature checks switched off (ignoreExpiration, verify_signature: False, ValidateLifetime = false, RequireSignedTokens = false)",
     r"ignoreExpiration\s*:\s*true|ignoreNotBefore\s*:\s*true|verify_exp['\"]?\s*:\s*False|verify_signature['\"]?\s*:\s*False|verify\s*=\s*False.{0,1500}jwt|jwt.{0,1500}verify\s*=\s*False|(ValidateIssuerSigningKey|RequireSignedTokens|ValidateLifetime|RequireExpirationTime)\s*=\s*false"),
    # transport
    ("TLS_OFF", "weak", "certificate verification or TLS switched off (rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED, verify=False, InsecureSkipVerify, curl -k, sslmode=disable, Android usesCleartextTraffic, ...)",
     r"rejectUnauthorized\s*[:=]\s*(false|0|!1)|NODE_TLS_REJECT_UNAUTHORIZED|strictSSL\s*:\s*false|InsecureSkipVerify|verify\s*=\s*False|_create_unverified_context|CERT_NONE|checkServerIdentity\s*:|tlsAllowInvalid(Certificates|Hostnames)|tlsInsecure|sslValidate\s*[:=]\s*false|ssl_verify\s*[:=]\s*(false|0|False)|verify_ssl\s*[:=]\s*(False|false)|CURLOPT_SSL_VERIFY(PEER|HOST)|(?<![\w-])insecure\s*:\s*true|curl\s+(-\w*k\w*\s|.{0,1500}--insecure)|disable_warnings\(|ssl\s*:\s*\{\s*rejectUnauthorized|--no-check-certificate|sslVerify\s*[=:]?\s*false|GIT_SSL_NO_VERIFY|strict-ssl\s*[=:]?\s*false|PYTHONHTTPSVERIFY|insecure-skip-tls-verify|validate_certs\s*:\s*(no|false|False)\b|sslmode\s*=\s*disable|useSSL\s*=\s*false|(?i:trustServerCertificate\s*=\s*true)|usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\""),
    ("TLS_OLD", "review", "TLS / SSL protocol and cipher settings in code, web-server and cloud config (look for SSLv3, TLS 1.0 / 1.1, weak cipher lists, old load-balancer policies)",
     r"TLSv1(_1)?_method|SSLv[23]_method|minVersion\s*:|maxVersion\s*:|secureProtocol|secureOptions|ssl_protocols|ssl_ciphers|ssl-policy|ELBSecurityPolicy|MinimumProtocolVersion|minimum_protocol_version|SSLv3|TLSv1([._][01])?\b|SSL_OP_NO_|ciphers\s*:\s*<Q>|SSLProtocol|SSLCipherSuite|ssl-min-ver|ssl-default-bind|(?i:min(imum)?_?tls_?version)"),
    ("SSH_ALGO", "review", "SSH key-exchange / cipher / MAC / host-key algorithm settings (legacy ones are usually there for one old remote server)",
     r"diffie-hellman-group(1|14)-sha1|ssh-dss|3des-cbc|arcfour|hmac-md5|hmac-sha1\b|aes(128|192|256)-cbc|blowfish-cbc|<Q>ssh-rsa<Q>|serverHostKey|kex\s*:"),
    ("SSH_HOSTKEY_OFF", "review", "SSH host-key checking switched off (StrictHostKeyChecking=no, UserKnownHostsFile=/dev/null, Go InsecureIgnoreHostKey, paramiko AutoAddPolicy): the server is not authenticated",
     r"StrictHostKeyChecking[\s=]+(no|false|off)\b|UserKnownHostsFile[\s=]+/dev/null|InsecureIgnoreHostKey|AutoAddPolicy"),
    # keys and secrets
    ("PRIVKEY", "weak", "private key header in a tracked file",
     r"-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY"),
    ("SECRET_DEFAULT", "weak", "secret read from the environment or configuration with a literal fallback: process.env.X || '...', os.environ.get('X', '...'), env('X', '...'), ${X:-...} in shell and compose files, Spring ${x:...} (a missing variable silently runs on a public value)",
     r"(process\.env|import\.meta\.env)\.\w*(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT|IV)\w*\s*(\|\||\?\?)\s*<Q>[^'\"`]{3,}<Q>"
     r"|process\.env\[\s*<Q>\w*(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT|IV)\w*<Q>\s*\]\s*(\|\||\?\?)\s*<Q>[^'\"`]{3,}<Q>"
     r"|(getenv|environ\.get|ENV\.fetch|\benv|getOrDefault)\(\s*<Q>\w*(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT)\w*<Q>\s*,\s*<Q>[^'\"`]{3,}<Q>"
     r"|(getenv|environ\.get|env\.get|GetEnvironmentVariable)\(\s*<Q>\w*(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT)\w*<Q>\s*\)\s*(\|\||\?\?|\?:|or\b)\s*<Q>[^'\"`]{3,}<Q>"
     r"|(ENV|environ|\$_ENV|\$_SERVER)\[\s*<Q>\w*(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT)\w*<Q>\s*\]\s*(\|\||\?\?|\?:|or\b)\s*<Q>[^'\"`]{3,}<Q>"
     r"|\$\{[\w.\-]*(?i:secret|passw|token|api_?key|private_?key|signing_?key|salt)[\w.\-]*:-?(?![?+]|\d+(:\d+)?\})[^}\s]{3,}\}"),
    ("KEY_LITERAL", "weak", "string literal passed where a key or password belongs (createHmac, createCipheriv, jwt.sign / verify, CryptoJS, pbkdf2 / scrypt, AES.new, Fernet, SecretKeySpec, aes.NewCipher, hash_hmac, ...)",
     r"createHmac\(\s*<Q>[\w-]+<Q>\s*,\s*<Q>[^'\"`]{4,}<Q>|create(Cipher|Decipher)(iv)?\(\s*<Q>[\w-]+<Q>\s*,\s*<Q>[^'\"`]{4,}<Q>|(?i:jwt|jsonwebtoken)\w*\.(sign|verify|encode|decode)\(.{1,300}?,\s*b?<Q>(?!(?:HS|RS|ES|PS)\d{3}<Q>)[^'\"`]{4,}<Q>\s*[,)]|CryptoJS\.(AES|DES|TripleDES|RC4|Rabbit)\.(en|de)crypt\(.{1,200}?,\s*<Q>(?!(?:HS|RS|ES|PS)\d{3}<Q>)[^'\"`]{4,}<Q>|CryptoJS\.Hmac\w+\(.{1,200}?,\s*<Q>(?!(?:HS|RS|ES|PS)\d{3}<Q>)[^'\"`]{4,}<Q>|(pbkdf2|scrypt)(Sync)?\(\s*<Q>(?!(?:HS|RS|ES|PS)\d{3}<Q>)[^'\"`]{4,}<Q>|createSecretKey\(\s*(Buffer\.from\(\s*)?<Q>|\b(AES|DES3?|Blowfish|ARC4|ARC2|ChaCha20)\.new\(\s*b?<Q>|\bFernet\(\s*b?<Q>|\bhmac\.new\(\s*b?<Q>|SecretKeySpec\(\s*\"|IvParameterSpec\(\s*\"|setSigningKey\(\s*\"|signWith\([^)]{0,80}\"[^\"]{4,}\"|Algorithm\.HMAC(256|384|512)\(\s*\"|\b(aes|des)\.New\w*Cipher\(\s*\[\]byte\(\s*\"|\bhmac\.New\([^,()]{1,40},\s*\[\]byte\(\s*\"|\[\]byte\(\s*\"[^\"]{6,}\"\s*\)\s*,\s*nil|\bhash_hmac\(\s*<Q>\w+<Q>\s*,.{1,200}?,\s*<Q>(?!(?:HS|RS|ES|PS)\d{3}<Q>)[^'\"`]{4,}<Q>\s*[,)]|\bopenssl_(en|de)crypt\(.{1,200}?,\s*<Q>[\w-]+<Q>\s*,\s*<Q>[^'\"`]{4,}<Q>|OpenSSL::HMAC\.(hex|base64)?digest\(\s*[^,]{1,60},\s*<Q>(?!(?:HS|RS|ES|PS)\d{3}<Q>)[^'\"`]{4,}<Q>"),
    ("STATIC_IV", "review", "IV or nonce that looks constant: all zeros, an empty fixed-size buffer, read from configuration, or sliced from the key (it must be random or unique per message)",
     r"(?i)\b(iv|nonce)\w*\s*[:=]\s*(Buffer\.alloc\(|new Uint8Array\(\s*\d+\s*\)|bytes\(\s*\d+\s*\)|bytearray\(\s*\d+\s*\)|b?<Q>(\\x00|\\0|0{8,})|(Buffer\.from\(\s*)?(process\.env\b|config\b|os\.environ|os\.getenv|getenv\(|settings\.|ENV\[)|\w*(key|secret|passw)\w*(\.slice|\.subarray|\.substr|\.substring|\[))|IvParameterSpec\(\s*new byte\["),
    ("HARD_KEY", "weak", "secret / key / salt / IV-like name assigned a string literal",
     r"(?i)(secret|private_?key|encryption_?key|enc_?key|aes_?key|cipher_?key|crypto_?key|hmac_?key|signing_?key|sign_?key|jwt_?key|passphrase|\bsalt|\biv)\w*<Q>?\s*(:=|=>|[:=])\s*(\[\]byte\(\s*|Buffer\.from\(\s*|[\w.]*GetBytes\(\s*|b)?<Q>[A-Za-z0-9+/=_\-!@#$%^&*.]{8,}<Q>"),
    ("KEY_ASSIGN", "review", "name ending in 'key' assigned a long random-looking literal: an encryption key, an API key or a public identifier, so decide which (names that say site / public / publishable key are left out)",
     r"(?i)key" + _NOT_KEY + r"<Q>?\s*(:=|=>|[:=])\s*(\[\]byte\(\s*|Buffer\.from\(\s*|[\w.]*GetBytes\(\s*|b)?<Q>(?=(?:[^'\"`\d]{0,64}\d){3})[A-Za-z0-9+/=_\-]{16,}<Q>"),
    # comparison
    ("TIMING_GOOD", "good", "constant-time comparison in use (timingSafeEqual, hmac.compare_digest, hash_equals, MessageDigest.isEqual, ConstantTimeCompare, secure_compare, FixedTimeEquals)",
     r"timingSafeEqual|compare_digest|\bhash_equals\(|MessageDigest\.isEqual|ConstantTimeCompare|\bhmac\.Equal\(|secure_compare|FixedTimeEquals|constant_time_compare|<Q>(tsscmp|safe-compare)<Q>"),
    ("SIG_COMPARE", "review", "signature / HMAC / hash compared with ==, ===, .equals(, strcmp( or bytes.Equal( (not constant time; also check the signature is verified at all)",
     r"(?i)(signature|hmac|digest|checksum|sign|hash)\w*(\.\w+|\[[^\]]+\])*\s*(===|!==|==|!=)\s*[\w.\[\]'\"`$]*(signature|hmac|digest|checksum|sign|hash|expected|computed|calculat|generat)|(expected|computed|calculat|generat)\w*(sign|hash|hmac|digest)\w*\s*(===|!==|==|!=)|(signature|hmac|digest|checksum)\w*(\([^()]{0,80}\))?\.equals(IgnoreCase)?\(|\.equals(IgnoreCase)?\(\s*\w*(signature|hmac|digest|checksum)|\.equals(IgnoreCase)?\(\s*(sig|\w*hash)\s*\)|(signature|hmac|digest|checksum|hash)\w*\.SequenceEqual\(|\bstrcmp\(\s*\$?\w*(signature|hmac|digest|checksum|hash)|\bbytes\.Equal\(\s*\w*(sig|mac|digest|checksum|hash)|(signature|hmac|digest|checksum|hash(?!code|tag|map|set|table)|md5|sha1|sha256|sha512)\w*\([^()]{0,80}\)(\.\w+\(\))?\s*(===|!==|==|!=)\s*(?!(null|nil|none|undefined|true|false|0\b|''|\"\"))[\w$'\"`]|(===|!==|==|!=)\s*[\w.$]{0,40}(signature|hmac|digest|checksum|hash(?!code|tag|map|set|table)|md5|sha1|sha256|sha512)\w*\("),
    # home-made helpers
    ("CRYPTO_FN", "inventory", "home-made encrypt / decrypt / hashPassword / generateToken / generateOtp / randomString style function (best place to start reading)",
     r"(?i)((function|def|func|fun)\s+(\([^)]{0,60}\)\s*|self\.)?\w*" + _FN + r"\w*"
     r"|(public|private|protected|internal|static|override|async)\s+([\w<>\[\],.?]+\s+){0,3}\w*" + _FN + r"\w*\s*\("
     r"|" + _FN + r"\w*\s*(\([^)]*\)\s*(:\s*[\w<>\[\]|. ]{1,40})?\s*\{|[:=]\s*(async\s*)?(function|\([^)]*\)\s*=>|\w+\s*=>)))"),
    # Python and PHP
    ("PY_HASH", "weak", "Python MD5 / SHA-1: hashlib.md5 / sha1, digestmod, cryptography hashes.MD5 / SHA1, PyCrypto MD5.new / SHA.new, Django MD5 / SHA1 password hashers",
     r"hashlib\.(md5|sha1)\b|hashlib\.new\(\s*<Q>(md5|sha1)|digestmod\s*=\s*<Q>(md5|sha1)<Q>|\bhashes\.(MD5|SHA1)\(|\b(MD5|SHA1?)\.new\(|(MD5|SHA1)PasswordHasher|CryptPasswordHasher"),
    ("PY_RANDOM", "review", "Python random module (not a CSPRNG; the secrets module is)",
     r"(?<![\w.])random\.(random|randint|choice|choices|randrange|sample|getrandbits|shuffle)\("),
    ("PY_CRYPTO", "inventory", "Python crypto imports and primitives (PyCrypto / PyCryptodome, cryptography, jwt / jose, passlib, Fernet, DES / ARC4 / Blowfish, cipher modes)",
     r"from Crypto|import Crypto|DES3?\.new|ARC4|Blowfish|MODE_(ECB|CBC|CTR|GCM)|PKCS1_v1_5|from cryptography|Fernet|import jwt|from jose|passlib|werkzeug\.security|make_password|pbkdf2_sha"),
    ("PHP_CRYPTO", "review", "PHP mcrypt_*, openssl_encrypt / decrypt, password_hash, crypt, mt_rand, uniqid, str_shuffle, crc32, hash('md5' / 'sha1', ...)",
     r"\b(mcrypt_\w+|openssl_(en|de)crypt|password_hash|mt_rand|crc32)\s*\(|\b(mt_srand|lcg_value|uniqid|str_shuffle|array_rand)\s*\(|\bhash(_hmac|_file|_init)?\(\s*<Q>(md2|md4|md5|sha1|crc32b?|adler32)<Q>|(?<![\w.$>:])crypt\s*\("),
    # other languages: one catch-all each
    ("JAVA_DOTNET_CRYPTO", "review", "Java / Kotlin / C#: MD5 or SHA-1 digests, DES / RC4 / ECB / default-mode ciphers, java.util.Random / ThreadLocalRandom / RandomStringUtils / System.Random, trust-all TLS and custom hostname verifiers, old protocol versions, ASP.NET machineKey algorithms (new Random( also matches JavaScript PRNG libraries)",
     r"MessageDigest\.getInstance\(\s*\"(MD2|MD5|SHA|SHA-?1)\"|Mac\.getInstance\(\s*\"Hmac(MD5|SHA1)\"|Cipher\.getInstance\(\s*\"(DES|DESede|RC2|RC4|ARCFOUR|Blowfish|AES\"|[A-Za-z0-9]+/ECB)|PBEWith(MD5|SHA1)And|SSLContext\.getInstance\(\s*\"(SSL|SSLv3|TLSv1|TLSv1\.1)\"|\b(ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|TrustAllCerts|TrustAllStrategy|TrustSelfSignedStrategy|X509TrustManager)\b|\b(MD5|SHA1)\.(Create|HashData)\(|\b(MD5|SHA1|DES|TripleDES|RC2)CryptoServiceProvider\b|\b(SHA1|Rijndael)Managed\b|\bnew\s+HMAC(MD5|SHA1)\(|\b(DES|TripleDES|RC2)\.Create\(|CipherMode\.ECB|ServerCertificateValidationCallback|DangerousAcceptAnyServerCertificateValidator|SecurityProtocolType\.(Ssl3|Tls|Tls11)\b|\bnew\s+(java\.util\.|System\.)?Random\(|\bThreadLocalRandom\b|\bRandomStringUtils\.|\bRandom\.(next(Int|Long|Bytes|Double|Float|Boolean)\(|Shared\b)|\"SHA1PRNG\"|KeyGenerator\.getInstance\(\s*\"(DES|DESede|RC2|RC4|Blowfish)\"|SecretKeyFactory\.getInstance\(\s*\"(DES|DESede|PBEWith(MD5|SHA1)\w*)\"|\bDigestUtils\.(md5\w*|sha1\w*|sha|shaHex)\(|\bHashing\.(md5|sha1)\(|\b(set)?[Hh]ostnameVerifier\(|\bHashAlgorithmName\.(MD5|SHA1)\b|\bvalidation\s*=\s*\"(MD5|SHA1|3DES)\"|\bdecryption\s*=\s*\"(DES|3DES)\""),
    ("GO_CRYPTO", "review", "Go: crypto/md5, crypto/sha1, crypto/des, crypto/rc4, math/rand, TLS 1.0 / 1.1",
     r"\"crypto/(md5|sha1|des|rc4|dsa)\"|\"math/rand\"|\"golang\.org/x/crypto/(md4|ripemd160|blowfish|tea|xtea|cast5|twofish)\"|\btls\.Version(SSL30|TLS10|TLS11)\b|\b(md5|sha1)\.(New|Sum)\b|\b(des|rc4)\.New\w*\("),
    ("RUBY_CRYPTO", "review", "Ruby (and Perl Digest::*): Digest::MD5 / SHA1, DES / RC4 / Blowfish / ECB ciphers, VERIFY_NONE",
     r"Digest::(MD5|SHA1)\b|OpenSSL::Digest::(MD5|SHA1)\b|OpenSSL::Digest\.new\(\s*<Q>(?i:md5|sha1)|OpenSSL::Cipher(::Cipher)?\.new\(\s*<Q>[^'\"`]*(?i:des|rc4|bf-|-ecb)|OpenSSL::Cipher::(DES|RC4|BF)\b|OpenSSL::SSL::VERIFY_NONE|OpenSSL::HMAC\.(hex|base64)?digest\(\s*<Q>(?i:md5|sha1)<Q>|\bRandom\.(rand|new_seed)\b"),
    ("APPLE_CRYPTO", "review", "Swift / Objective-C: CommonCrypto MD5 / SHA1 / DES / RC4 / ECB, CryptoKit Insecure.*, App Transport Security switched off, manual server-trust handling",
     r"\bCC_(MD2|MD4|MD5|SHA1)\(|\bkCCAlgorithm(DES|3DES|RC4|RC2|Blowfish)\b|\bkCCOptionECBMode\b|\bkCCHmacAlg(MD5|SHA1)\b|\bInsecure\.(MD5|SHA1)\b|\bNSAllowsArbitraryLoads\b|URLCredential\(\s*trust\s*:|\bcredentialForTrust\s*:"),
    # command lines and SQL
    ("OPENSSL_CLI", "review", "openssl command line with a legacy digest or cipher (-md5, -sha1, -des, des3, rc4, ...) or password-based 'enc' (weak key derivation unless -pbkdf2 / -iter is given)",
     r"\bopenssl\s+enc\b|\bopenssl\s+(aes-?\d{3}(-\w+)?|des3?|des-\w+|bf|rc4|rc2)\b|\bopenssl\s+[\w-]+\b.{0,300}?\s-(md5|md4|sha1|des|des3|rc4|rc2|bf)\b"),
    ("SQL_CRYPTO", "review", "SQL crypto functions: MySQL AES_ENCRYPT / AES_DECRYPT (ECB unless block_encryption_mode says otherwise, key often a literal), DES_ENCRYPT, OLD_PASSWORD, pgcrypto gen_salt('md5' / 'des'), Oracle DBMS_OBFUSCATION_TOOLKIT and legacy DBMS_CRYPTO modes",
     r"(?i)\b(AES|DES)_(EN|DE)CRYPT\s*\(|\bOLD_PASSWORD\s*\(|\bgen_salt\(\s*<Q>(md5|des|xdes)<Q>|\bDBMS_OBFUSCATION_TOOLKIT\b|\bDBMS_CRYPTO\.(HASH_(MD4|MD5|SH1)|ENCRYPT_(DES|3DES\w*|RC4)\w*|DES3?_CBC_PKCS5)"),
    ("BASIC_B64", "weak", "'encrypt' / 'decrypt' that is really base64 encoding",
     r"(?i)(encrypt|decrypt)\w*.{0,40}(toString\(\s*<Q>base64<Q>|btoa\(|atob\(|Buffer\.from\([^)]*base64)"),
]
RULES = [(n, k, d, p.replace("<Q>", Q)) for n, k, d, p in _RULES]
_PSEUDO = [
    ("LONGLINE", "review", "a rule matched on a line longer than %d characters (minified or generated file): open the file, or exclude it" % MAX_LINE),
    ("UNLABELED", "review", "git matched the line but no rule could be named for it (regex engine difference): read it by hand"),
]
_KIND = {n: k for n, k, _, _ in RULES}
_KIND.update({n: k for n, k, _ in _PSEUDO})
_ORDER = {n: i for i, n in enumerate([r[0] for r in RULES] + [p[0] for p in _PSEUDO])}


def _scoped(p):
    """(?i)abc -> (?i:abc) so that patterns can be joined into one alternation."""
    return "(?i:%s)" % p[4:] if p.startswith("(?i)") else "(?:%s)" % p


class Pack:
    """The rules one run uses, compiled for labelling and for the built-in engine."""

    def __init__(self, rules):
        self.rules = list(rules)
        self.compiled = [(n, re.compile(p, re.ASCII)) for n, _, _, p in self.rules]
        self.any = re.compile("|".join(_scoped(p) for _, _, _, p in self.rules), re.ASCII)
        self.privkey = dict(self.compiled).get("PRIVKEY")


PACK = Pack(RULES)

DEFAULT_EXCLUDES = [
    "**/node_modules/**", "**/package-lock.json", "**/yarn.lock", "**/pnpm-lock.yaml", "**/*.min.js", "**/*.map",
    "**/dist/**", "**/coverage/**", "**/*.svg", "**/*.csv", "**/*.tsv", "**/*.ipynb", "**/*.lock", "**/*.md",
    "**/*.html", "**/*.htm", "**/*.snap", "**/*.po", "**/*.pot", "**/static/lib/**",
    "**/static/src/lib/**", "**/vendor/**", "**/bower_components/**", "**/*.bundle.js", "**/*.css", "**/*.scss",
    "**/*.geojson", "**/swagger*.json", "**/postman*/**", "**/*.postman_collection.json", "**/apidoc/**",
    "**/apidocs/**", "**/i18n/**", "**/locales/**",
    "**/Pods/**", "**/Carthage/**", "**/site-packages/**", "**/.venv/**", "**/venv/**", "**/__pycache__/**",
    "**/third_party/**", "**/third-party/**", "**/*.bundle", "**/*.jsbundle",
]

# Source files the pack has no rules for. Reported so that a quiet result is not read as a clean one.
_NO_RULES = {
    ".c": "C/C++", ".cc": "C/C++", ".cpp": "C/C++", ".cxx": "C/C++", ".hpp": "C/C++", ".rs": "Rust", ".dart": "Dart",
    ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".lua": "Lua", ".hs": "Haskell", ".zig": "Zig", ".nim": "Nim",
    ".jl": "Julia",
}

# ---------------------------------------------------------------------------
# Redaction: keep secret values out of the output file and the terminal.
# ---------------------------------------------------------------------------
_SENS = (r"(?:secret|passw|pwd|token|api_?key|private_?key|access_?key|key|salt|passphrase|credential"
         r"|signature|auth(?!or)|\biv\b|_iv\b|\biv_)")
_RX_PEM = re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----).+")
_RX_URLCRED = re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://[^\s/:@'\"`]*:)([^\s/@'\"`]+)(@)")
_RX_ENVDEF = re.compile(r"((?:getenv|environ\.get|env\.get|ENV\.fetch|\benv|getOrDefault)\(\s*['\"`][^'\"`]*['\"`]\s*,\s*)"
                        r"(['\"`])([^'\"`]{4,})\2")
_RX_PLACEHOLDER = re.compile(r"(?i)(\$\{[\w.\-]*(?:secret|passw|token|key|salt)[\w.\-]*:-?)([^}\s]{3,})(\})")
_RX_ASSIGN = re.compile(
    r"(?i)(" + _SENS + r"[\w$.\-]*['\"`\]\)]{0,2}\s*(?::=|:|={1,3}|!==?|=>|\|\||\?\?|\?:|\bor\b)\s*"
    r"(?:(?:new\s+)?(?:Buffer(?:\.from)?|bytes\.fromhex|bytes|base64\.b64decode|atob|String|str|\[\]byte|[\w.]*GetBytes)\(\s*)?"
    r"[bruf]{0,2})(['\"`])([^'\"`]{4,})\2")
_RX_KEYCALL = re.compile(
    r"createHmac\(|create(?:De)?[Cc]ipher(?:iv)?\(|\.sign\(|\.verify\(|SignJWT|jwtVerify|CryptoJS\.|pbkdf2|scrypt"
    r"|hkdf|\.new\(|Fernet\(|Buffer\.from\(|createSecretKey\(|createPrivateKey\(|\.encode\(|\.decode\("
    r"|SecretKeySpec\(|hash_hmac\(|openssl_(?:en|de)crypt\(|IvParameterSpec\(|setSigningKey\(|signWith\(|Algorithm\.HMAC"
    r"|New\w*Cipher\(|hmac\.New\(|\[\]byte\(|OpenSSL::HMAC|(?i:[ad]es_(?:en|de)crypt)\s*\(")
# name=value with no quotes: connection strings, URL queries, shell and env assignments
_RX_KV = re.compile(r"(?i)((?:passw(?:or)?d|pwd|secret|token|api_?key|access_?key|private_?key)\w*=)(?!=)"
                    r"([^\s'\"`;&,<>(){}\[\]$%]{3,})(?=[;&'\"`\s]|$)")
_RX_CODEPATH = re.compile(r"[A-Za-z_][A-Za-z_]*(?:\.[A-Za-z_]\w*)+\Z")
_RX_OPENSSL_PASS = re.compile(r"((?:^|\s)-(?:k|pass|passin|passout)\s+)(\S{3,})")
_RX_SSHPASS = re.compile(r"(\bsshpass\s+-p\s*)(\S{3,})")
_RX_CURLUSER = re.compile(r"((?:^|\s)(?:-u|--user)\s+['\"]?[^\s:'\"]+:)([^\s'\"]{3,})")
_RX_STR = re.compile(r"(['\"`])([^'\"`]*)\1")   # every literal, so that quotes pair up; short ones are left alone below
_RX_ACCESSOR = re.compile(r"(?:(?:\bget\w*|\bgetenv|\benv(?:iron)?|\brequire|\bimport|\bhas(?![a-z])\w*)\s*[\(\[]|\bfrom)\s*\Z")
_RX_OBJKEY = re.compile(r"[{,]\s*\Z")
_RX_TOKEN = re.compile(r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{24,}(?![A-Za-z0-9_\-])")
_RX_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{20,}(?![A-Za-z0-9+/=])")
_RX_HEX = re.compile(r"[0-9a-fA-F]{32,}\Z")
_VOCAB = re.compile(
    r"(?i)(?:md[245]|sha-?(?:1|224|256|384|512)|sha3-\d{3}|ripemd-?160|hex|base64(?:url)?|utf-?8|utf-?16(?:le)?"
    r"|ucs-?2|ascii|latin1|binary|[HRPE]S(?:256|384|512)|EdDSA|none|rsa(?:-[a-z0-9]+)*|ecdsa|ed25519|x25519"
    r"|pem|der|pkcs[1578]|spki|sec1|public|private|aes(?:[-/]?[a-z0-9]+)*|des(?:[-/][a-z0-9]+)*|des3|3des|desede"
    r"|tripledes|rc[24](?:-[a-z0-9]+)*|bf(?:-[a-z0-9]+)*|blowfish|chacha20(?:-poly1305)?|camellia(?:-[a-z0-9]+)*"
    r"|prime256v1|secp\d+[rk]1|P-(?:256|384|521)|crypto|node:crypto|crypto-js(?:/[\w.\-]+)*|jsonwebtoken|jose"
    r"|bcrypt(?:js|-nodejs)?|argon2|uuid|hmac(?:md5|sha\d+)|ssl|sslv3|tlsv1(?:\.[0-3])?|tls|pbkdf2(?:with\w+)?"
    r"|pbewith\w+|sha1prng|x\.?509|jks|pkcs12)\Z")


def _mask(n):
    return "<redacted:%d>" % n


def _looks_random(s):
    if _RX_HEX.match(s):
        return True
    digits = sum(c.isdigit() for c in s)
    if digits < 3 or digits == len(s):
        return False
    return sum(1 for a, b in zip(s, s[1:]) if a.isdigit() != b.isdigit()) >= 3


def _mask_token(m):
    s = m.group(0)
    if (any(c.isupper() for c in s) and any(c.islower() for c in s) and sum(c.isdigit() for c in s) >= 3
            and s.count("-") + s.count("_") <= 2):
        return _mask(len(s))
    return s


# "&sig=", "?token=", "/download?sig=": the name of a URL parameter after at most a plain path, so no value can hide in it
_RX_URLPARAM = re.compile(r"(?:\.{0,2}/[\w\-./:{}*]*)?[?&][\w.\-\[\]%]*=\Z")


_RX_VERSION = re.compile(r"[\^~<>=v ]{0,3}\d+(?:\.(?:\d+|x|\*)){1,3}(?:[-+][0-9A-Za-z.\-]{1,20})?\Z")   # "8.5.1", "^4.19.2"


def _plain(val):
    """The name of an algorithm or a version number: never a secret, so it stays readable."""
    return bool(_VOCAB.match(val) or _RX_VERSION.match(val))


def _mask_literal(m):
    """Mask a string literal on a line that calls a key-taking function, unless it is clearly a name."""
    val = m.group(2)
    if len(val) < 4 or _plain(val) or _RX_URLPARAM.match(val) or val.startswith("<redacted"):
        return m.group(0)
    before, after = m.string[:m.start()], m.string[m.end():]
    if _RX_ACCESSOR.search(before[-40:]):                              # config.get('name'), require('module')
        return m.group(0)
    if _RX_OBJKEY.search(before[-8:]) and after.lstrip()[:1] == ":":   # { 'name': value }
        return m.group(0)
    return m.group(1) + _mask(len(val)) + m.group(1)


def _mask_cli(m):
    """A password on a command line. Variables and file / env references stay readable."""
    val = m.group(2).lstrip("'\"")
    if val.startswith(("$", "env:", "file:", "fd:", "stdin", "<redacted")):
        return m.group(0)
    return m.group(1) + _mask(len(m.group(2)))


def redact_line(s):
    """Mask values that look like secrets. Prefers masking too much over leaking."""
    s = _RX_PEM.sub(lambda m: m.group(1) + "<redacted>", s)
    s = _RX_URLCRED.sub(lambda m: m.group(1) + _mask(len(m.group(2))) + m.group(3), s)
    s = _RX_ENVDEF.sub(
        lambda m: m.group(0) if _plain(m.group(3)) else m.group(1) + m.group(2) + _mask(len(m.group(3))) + m.group(2), s)
    s = _RX_PLACEHOLDER.sub(
        lambda m: m.group(0) if m.group(2).isdigit() else m.group(1) + _mask(len(m.group(2))) + m.group(3), s)
    s = _RX_ASSIGN.sub(
        lambda m: m.group(0) if _plain(m.group(3)) else m.group(1) + m.group(2) + _mask(len(m.group(3))) + m.group(2), s)
    s = _RX_KV.sub(lambda m: m.group(0) if _RX_CODEPATH.match(m.group(2)) else m.group(1) + _mask(len(m.group(2))), s)
    if "openssl" in s:
        s = _RX_OPENSSL_PASS.sub(_mask_cli, s)
    if "sshpass" in s:
        s = _RX_SSHPASS.sub(_mask_cli, s)
    if "curl" in s or "wget" in s:
        s = _RX_CURLUSER.sub(_mask_cli, s)
    if _RX_KEYCALL.search(s):
        s = _RX_STR.sub(_mask_literal, s)
    s = _RX_TOKEN.sub(_mask_token, s)
    s = _RX_RUN.sub(lambda m: _mask(len(m.group(0))) if _looks_random(m.group(0)) else m.group(0), s)
    return s


# --mask shows every line of a file, not only the lines a rule matched, so it masks more: on a line that names
# something secret, every string literal that is not itself a name, and unquoted values as in YAML and .ini files.
_RX_SENSLINE = re.compile(r"(?i)" + _SENS + r"|authori[sz]|bearer")
_RX_NAMEPOS = re.compile(r"(?i)(?:[\w\]\)]\[|\b(?:set|(?:set|add|get|remove)(?:request)?header|headers?|params?|query|cookies?"
                         r"|fields?|columns?|attr\w*|on|emit)\()\s*\Z")
_RX_PATHLIKE = re.compile(r"\.{0,2}/[\w\-./:{}*]*\Z")
_BARE = r"(?:passw(?:or)?d|pwd|secret|token|api_?key|access_?key|private_?key|passphrase|credential)"
_RX_BARE = re.compile(r"(?i)^(\s*(?:-\s+)?(?:export\s+)?[\w.\-]*" + _BARE + r"[\w.\-]*\s*[:=]\s+)([^\s'\"`#][^#]*?)(\s*(?:#.*)?)$")
_RX_BARE_ENV = re.compile(r"(?i)^(\s*(?:ENV|ARG)\s+[\w.\-]*" + _BARE + r"[\w.\-]*\s+)([^\s'\"`#$][^\s#]*)")
_RX_BARE_KEEP = re.compile(r"(?i)(?:true|false|null|none|nil|yes|no|on|off|undefined|required|optional|str|string|bytes"
                           r"|int|bool|boolean|number|any|object|\d+)\Z")
_RX_PLAINNAME = re.compile(r"[A-Za-z_$][A-Za-z_$.]*\Z")
_RX_KEYBEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_RX_SECRETNAME = re.compile(r"(?i)^\s*-?\s*name:\s*['\"]?[\w.\-]*" + _BARE)       # "- name: JWT_SECRET" ...
_RX_VALUE = re.compile(r"(?i)^(\s*value:\s*['\"]?)([^\s'\"$<{][^'\"#]*?)(?=['\"]?\s*(?:#.*)?$)")   # ... "value: x" on the next line


_RX_SCHEME = re.compile(r"(?i)(?:bearer|basic|token|digest|negotiate) ?\Z")                    # 'Bearer ' + token
_RX_MIME = re.compile(r"(?:application|text|image|audio|video|multipart|font|message)/[\w.+\-]+(?:;\s*charset=[\w\-]+)?\Z")
_RX_ENUMKEY = re.compile(r"(?i)\b(?:role|type|kind|status|state|mode|level|method|scope|env|format|encoding|charset|lang"
                         r"|locale|grant_type|content-type|accept)['\"]?\s*[:=]\s*\Z")
_RX_MSGKEY = re.compile(r"(?i)\b(?:error|err|message|msg|details?|description|reason|title|label|hint|text|subject|body"
                        r"|warning|notice|summary|help)['\"]?\s*[:=]\s*\Z")
_RX_MSGCALL = re.compile(r"(?i)(?:\w*error|\w*exception|test|it|describe|context|specify|log|debug|info|warn|warning|fatal"
                         r"|trace|print|println|printf|echo|fail|raise|abort|die|send|json|jsonify|errorf|fatalf|logf)\Z")
_RX_PROSE = re.compile(r"[A-Za-z][A-Za-z']*(?:[,.:;!?]? [A-Za-z][A-Za-z'\-]*)+[.!?:]?\Z")   # two or more plain words
_RX_PLACEVAR = re.compile(r"\$\{[^{}]*\}|\{[\w.\[\]]*\}|%[sd]")                              # ${name}, {name}, %s


def _callee(before):
    """Name of the call whose argument list the text ends in: 'mailer.send' for 'mailer.send(to, '. '' when there is none."""
    depth = 0
    for i in range(len(before) - 1, -1, -1):
        if before[i] == ")":
            depth += 1
        elif before[i] == "(":
            if depth == 0:
                m = re.search(r"[A-Za-z_$][\w$.]*\Z", before[:i].rstrip())
                return m.group(0) if m else ""
            depth -= 1
    return ""


def _mask_strict(m):
    """A string literal on a line that names something secret: masked unless it plainly is not a secret itself."""
    val, before = m.group(2), m.string[:m.start()]
    if _RX_NAMEPOS.search(before[-32:]) or _RX_PATHLIKE.match(val) or val.startswith("${"):
        return m.group(0)      # headers['x-signature'], res.cookie('session', ..), '/reset-password', "${jwt.secret}"
    if _RX_SCHEME.match(val) or _RX_MIME.match(val) or _RX_ENUMKEY.search(before[-28:]):
        return m.group(0)      # 'Bearer ' + token, 'application/json', role: 'customer'
    if _RX_PROSE.match(val):   # a message, where messages go: { error: 'invalid token' }, test('token round trip', ..)
        name = _callee(before)
        if _RX_MSGKEY.search(before[-28:]) or name == "errors.New" or _RX_MSGCALL.match(name.rsplit(".", 1)[-1]):
            return m.group(0)
    if _RX_PLACEVAR.search(val):   # `Bearer ${token}`: the value comes from a variable, the fixed text is a word or a message
        fixed = " ".join(_RX_PLACEVAR.sub(" ", val).split())
        if len(fixed) <= 7 or _RX_PROSE.match(fixed) or _RX_URLPARAM.match(fixed) or _RX_PATHLIKE.match(fixed):
            return m.group(0)
    return _mask_literal(m)


def _mask_bare(m):
    """An unquoted value after 'name: ' or 'name = '. Values that read as code, references or types stay readable."""
    val, assigned = m.group(2), m.group(1).rstrip().endswith("=")
    if (_RX_BARE_KEEP.match(val) or val[0] in "$<{[(&*!|>@%\\" or "<redacted" in val or re.search(r"[(){}\[\];,]", val)
            or _RX_CODEPATH.match(val) or (assigned and (" " in val or _RX_PLAINNAME.match(val)))):
        return m.group(0)
    return m.group(1) + _mask(len(val)) + m.group(3)


def mask_view_line(s):
    """redact_line, plus the stricter masking used when a whole file is shown."""
    s = redact_line(s)
    if _RX_SENSLINE.search(s):
        s = _RX_STR.sub(_mask_strict, s)
        s = _RX_BARE.sub(_mask_bare, s)
        s = _RX_BARE_ENV.sub(lambda m: m.group(1) + _mask(len(m.group(2))), s)
    return s


# ---------------------------------------------------------------------------
# Targets: what to scan and at which commit.
# ---------------------------------------------------------------------------
class ScanError(Exception):
    pass


class Target:
    def __init__(self, name, cwd="", mode="ref", prefix=""):
        self.name, self.cwd, self.mode, self.prefix = name, cwd, mode, prefix
        self.ref = self.sha = self.short = self.date = ""
        self.status, self.notes, self.hits, self.not_checkout = "ok", [], 0, False

    @property
    def note(self):
        return "; ".join(self.notes)


# LC_ALL=C: git's regex engine then works on bytes with ASCII-only \w, \s and case folding, on every platform.
# The built-in engine and the rule naming below match on bytes in the same way, so both engines always agree.
_GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", LC_ALL="C")


def _git(cwd, *args, timeout=120):
    try:
        return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, timeout=timeout, env=_GIT_ENV)
    except subprocess.TimeoutExpired:
        raise ScanError("git %s timed out after %ds" % (args[0], timeout))
    except OSError as e:
        raise ScanError("cannot run git: %s" % e)


def _out(r):
    return r.stdout.decode("utf8", "replace").strip()


def _is_bare(p):
    return os.path.isfile(os.path.join(p, "HEAD")) and os.path.isdir(os.path.join(p, "objects")) \
        and os.path.isdir(os.path.join(p, "refs"))


def _is_repo_root(p):
    return os.path.isdir(p) and (os.path.exists(os.path.join(p, ".git")) or _is_bare(p))


def _repo_name(p):
    base = os.path.basename(p.rstrip(os.sep))
    return base[:-4] if base.endswith(".git") and len(base) > 4 else base


_NOT_SEARCHED = {"node_modules", "vendor", "site-packages", "bower_components", "__pycache__", "Pods"}


def _listdir(p):
    try:
        return sorted(os.listdir(p))
    except OSError:
        return []


def _find_repos(top):
    """Repo roots below a folder, nearest first, and the folders directly in it that hold no repo.

    Looks FIND_DEPTH levels down, never inside a repo, a hidden folder or a dependency folder.
    """
    found, tops, level, looked = [], [], [(top, "")], 0
    for depth in range(FIND_DEPTH):
        deeper = []
        for folder, first in level:
            for name in _listdir(folder):
                full = os.path.join(folder, name)
                if not os.path.isdir(full):
                    continue
                if _is_repo_root(full):
                    found.append((full, first or name))
                elif not (name.startswith(".") or name in _NOT_SEARCHED or os.path.islink(full)) and looked < FIND_DIRS:
                    looked += 1
                    deeper.append((full, first or name))
                    if not depth:
                        tops.append(name)
        level = deeper
    holds = {first for _, first in found}
    loose = [n for n in tops if n not in holds and _listdir(os.path.join(top, n))] if found else []
    return [full for full, _ in found], loose


def _tracks_files(top, prefix):
    """True when the repo at top has files of its own under prefix. Links to submodules do not count."""
    r = _git(top, "ls-files", "-z", "--stage", "--", prefix)
    return any(rec and not rec.startswith(b"160000 ") for rec in r.stdout.split(b"\0"))


def _rel_name(top, full):
    rel = os.path.relpath(full, top).replace(os.sep, "/")
    return rel[:-4] if rel.endswith(".git") and len(rel) > 4 else rel


def discover(paths, worktree, have_git):
    """Turn the PATH arguments into scan targets."""
    out = []
    for raw in paths:
        p = os.path.abspath(os.path.expanduser(raw))
        if not os.path.isdir(p):
            t = Target(raw)
            t.status, t.notes = "failed", ["not a directory"]
            out.append(t)
            continue
        if have_git and _is_repo_root(p):
            out.append(Target(_repo_name(p), p))
            continue
        repos, loose = _find_repos(p) if have_git else ([], [])
        inside = _git(p, "rev-parse", "--show-toplevel", "--show-prefix") if have_git else None
        parts = _out(inside).split("\n") if inside is not None and inside.returncode == 0 else []
        part_of = parts[0] if len(parts) == 2 and parts[1] else ""
        if part_of and (not repos or _tracks_files(part_of, parts[1])):
            # a folder of a larger repo. Repos nested in it (submodules, stray clones) are named, not followed.
            t = Target("%s/%s" % (os.path.basename(part_of), parts[1].rstrip("/")), part_of, "ref", parts[1])
            if repos:
                t.notes.append("%d repo(s) nested below this folder not scanned: pass them as paths" % len(repos))
            out.append(t)
        elif repos:
            out += [Target(_rel_name(p, d), d) for d in repos]
            for name in loose:
                t = Target(name)
                t.status, t.notes = "skipped", ["not a git repository: pass this folder by itself to scan its files"]
                out.append(t)
        else:
            out.append(Target(os.path.basename(p), p, "plain"))
    seen = collections.Counter(t.name for t in out)
    for t in out:
        if seen[t.name] > 1 and t.cwd:
            t.name = t.cwd
        if worktree and t.mode == "ref":
            t.mode = "worktree"
    return out


def _commit(cwd, ref):
    r = _git(cwd, "rev-parse", "--verify", "--quiet", ref + "^{commit}")
    return _out(r) if r.returncode == 0 else ""


def _auto_ref(cwd):
    """The remote's default branch if this clone knows it, otherwise HEAD."""
    r = _git(cwd, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD")
    if r.returncode == 0 and _commit(cwd, _out(r)):
        return _out(r)
    found = [c for c in ("origin/main", "origin/master") if _commit(cwd, c)]
    if len(found) == 2:  # both exist and the clone does not say which is the default: take the newer one
        found.sort(key=lambda c: int(_out(_git(cwd, "log", "-1", "--format=%ct", c)) or 0), reverse=True)
    return found[0] if found else "HEAD"


def _last_sync(cwd):
    """Days since this clone last heard from its remote, and how ("fetch" or "clone"). (None, "") when unknown."""
    got = _out(_git(cwd, "rev-parse", "--git-path", "FETCH_HEAD", "--git-common-dir")).split("\n")
    files = [os.path.join(cwd, got[0])] + [os.path.join(cwd, d, "FETCH_HEAD") for d in got[1:2]]   # a linked worktree has its own
    seen, how = [os.path.getmtime(f) for f in files if os.path.isfile(f)], "fetch"
    if not seen:  # never fetched: cloning wrote the time into the reflog of origin/HEAD
        r = _git(cwd, "log", "-g", "-1", "--date=raw", "--format=%gd", "refs/remotes/origin/HEAD")
        m = re.search(r"@\{(\d+)", _out(r)) if r.returncode == 0 else None
        seen, how = ([int(m.group(1))], "clone") if m else ([], "")
    return (int((time.time() - max(seen)) // 86400), how) if seen else (None, "")


def resolve(t, ref, fetch):
    """Fill in the commit a target will be scanned at."""
    if t.status != "ok":
        return t
    try:
        if t.mode == "plain":
            t.ref = "(plain folder)"
            t.notes.append("not a git repository: these are the files on disk, with no commit to cite")
            return t
        if fetch:
            r = _git(t.cwd, "fetch", "--quiet", "--no-tags", "origin", timeout=300)
            if r.returncode != 0:
                t.notes.append("fetch failed, scanned what was already here")
        if t.mode == "worktree":
            if _out(_git(t.cwd, "rev-parse", "--is-bare-repository")) == "true":
                t.status, t.notes = "skipped", ["bare repository has no working tree"]
                return t
            t.ref = "(working tree)"
            ref = "HEAD"
        elif ref == "auto":
            ref = _auto_ref(t.cwd)
            if ref == "HEAD" and _out(_git(t.cwd, "for-each-ref", "--count=1", "refs/remotes")):
                t.notes.append("default branch of the remote not known here, scanned the checkout: name a branch with --ref")
        t.sha = _commit(t.cwd, ref)
        if t.mode == "ref":
            t.ref = ref
            if not t.sha:
                t.status, t.notes = "skipped", ["ref %s not found" % ref]
                return t
            head = _commit(t.cwd, "HEAD")
            t.not_checkout = bool(head) and head != t.sha
            days, how = _last_sync(t.cwd) if ref.startswith("origin/") else (None, "")
            if days is not None and days > STALE_DAYS:
                t.notes.append(("last fetch %d days ago" if how == "fetch" else "cloned %d days ago and never fetched") % days)
        if t.sha:
            t.short, _, t.date = _out(_git(t.cwd, "log", "-1", "--format=%h %cd", "--date=short", t.sha)).partition(" ")
    except ScanError as e:
        t.status, t.notes = "failed", [str(e)]
    return t


# ---------------------------------------------------------------------------
# Engines: both yield (path, line number, line as bytes) for every candidate line.
# ---------------------------------------------------------------------------
def _glob_escape(s):
    return re.sub(r"([*?\[\]\\])", r"\\\1", s)


def _why(said, otherwise):
    """git's reason for a failure, from its standard error: the first "fatal:" line, or else the last "error:" line.

    A download that git starts writes its own "fatal:" line before git's, and that one says more. An "error:"
    line that git writes when it starts, about a stale entry in objects/info/alternates for example, comes
    before the one about what failed.
    """
    lines = [s.strip() for s in said.decode("utf8", "replace").split("\n")]
    for word, found in (("fatal:", lines), ("error:", lines[::-1])):
        for s in found:
            if s.startswith(word):
                return s[:200]
    return otherwise


def _ended(r, name):
    """Why a git command failed, in one line: the signal that killed it, or else git's reason, or else its exit code."""
    if r.returncode < 0:
        return "git %s was killed by signal %d" % (name, -r.returncode)
    return _why(r.stderr, "git %s failed with exit code %d" % (name, r.returncode))


def _lines_git(t, excludes, timeout, pack):
    cmd = ["git", "-C", t.cwd, "grep", "--no-color", "-z", "-nI", "-P"]
    if t.mode == "worktree":
        cmd.append("--untracked")
    elif t.mode == "plain":
        cmd.append("--no-index")
    for _, _, _, p in pack.rules:
        cmd += ["-e", p]
    if t.mode == "ref":
        cmd.append(t.sha)
    pre = _glob_escape(t.prefix)
    cmd += ["--", ":(glob)%s**" % pre] + [":(exclude,glob)%s%s" % (pre, e) for e in excludes]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=_GIT_ENV)
    except subprocess.TimeoutExpired:
        raise ScanError("timed out after %ds" % timeout)
    if r.returncode not in (0, 1):
        raise ScanError(_ended(r, "grep"))
    # git grep carries on after an object it cannot read, and its exit code does not show it. It only writes
    # "error: '<commit>:<file>': unable to read <object>". A commit that cannot be read in full fails; it is not
    # scanned in part. Other "error:" lines do not mean that a file was left out: git writes one about a stale
    # entry in objects/info/alternates or a damaged commit-graph file, for example, and still reads every file.
    # With git's tracing on, a copy of that line with the time in front comes first: git's own line is shown.
    note = rb"^%s.*': unable to read [0-9a-f]{40,64}\r?$"
    unread = re.search(note % b"error: ", r.stderr, re.M) or re.search(note % b"", r.stderr, re.M)
    if unread:
        raise ScanError(unread.group(0).decode("utf8", "replace").strip()[:200])
    head = (t.sha + ":").encode() if t.mode == "ref" else b""
    for rec in r.stdout.split(b"\n"):
        parts = rec.split(b"\0", 2)
        if len(parts) != 3 or not parts[1].isdigit():
            continue
        name = parts[0][len(head):] if head and parts[0].startswith(head) else parts[0]
        yield name.decode("utf8", "replace"), int(parts[1]), parts[2]


def _glob_rx(glob):
    """git ':(glob)' pathspec -> regex ('**/' any folders, '*' and '?' stay inside one path segment)."""
    i, out = 0, []
    while i < len(glob):
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def _read(full):
    try:
        with open(full, "rb") as f:
            return f.read()
    except OSError:
        return None


def _walk(top, skip=lambda rel: False):
    """Relative paths of the regular files under a plain folder, without .git and without skipped folders."""
    for root, dirs, files in os.walk(top):
        rel = os.path.relpath(root, top).replace(os.sep, "/")
        rel = "" if rel == "." else rel + "/"
        dirs[:] = sorted(d for d in dirs if d != ".git" and not skip(rel + d + "/_"))
        for f in sorted(files):
            full = os.path.join(root, f)
            if not skip(rel + f) and os.path.isfile(full) and not os.path.islink(full):
                yield rel + f, full


def _stop(proc):
    """End a git process that is fed through a pipe, in whatever state it is. Safe to call twice."""
    for step in (proc.kill, proc.stdin.close, proc.stdout.close, proc.wait):
        try:
            step()
        except OSError:     # closing the pipe to a process that has ended can report a broken pipe
            pass


def _files_python(t, skip):
    """Yield (path, reader) for every file to look at.

    reader() returns bytes, or None for a file on disk that cannot be opened. For a file that git lists at a
    commit and then does not hand over in full it raises ScanError: such a file is never passed over. When git
    cannot list the files at all, ScanError is raised before the first one.
    """
    if t.mode == "plain":
        for rel, full in _walk(t.cwd, skip):
            yield rel, lambda full=full: _read(full)
        return
    if t.mode == "worktree":
        r = _git(t.cwd, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", t.prefix or ".")
        if r.returncode != 0:               # without git's list of the files, nothing would be looked at
            raise ScanError(_ended(r, "ls-files"))
        for name in sorted(set(r.stdout.decode("utf8", "replace").split("\0"))):
            full = os.path.join(t.cwd, name)
            if name and not skip(name[len(t.prefix):]) and os.path.isfile(full) and not os.path.islink(full):
                yield name, lambda full=full: _read(full)
        return
    r = _git(t.cwd, "ls-tree", "-r", "-z", t.sha, "--", t.prefix or ".")
    if r.returncode != 0:
        raise ScanError(_ended(r, "ls-tree"))
    blobs = []
    for rec in r.stdout.split(b"\0"):
        meta, _, name = rec.partition(b"\t")
        bits = meta.split()
        if len(bits) == 3 and bits[1] == b"blob" and bits[0] in (b"100644", b"100755"):
            name = name.decode("utf8", "replace")
            if not skip(name[len(t.prefix):]):
                blobs.append((name, bits[2]))
    try:
        said = tempfile.TemporaryFile()     # what git says goes to a file: a pipe that nobody empties would stop git
    except OSError:                         # no folder for temporary files: scan all the same, without git's words
        said = None
    proc = None
    try:
        proc = subprocess.Popen(["git", "-C", t.cwd, "cat-file", "--batch"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=said or subprocess.DEVNULL, env=_GIT_ENV)

        def read(name, sha):
            absent, size = False, None
            try:
                proc.stdin.write(sha + b"\n")
                proc.stdin.flush()
                head = proc.stdout.readline().split()
                if len(head) == 3 and head[2].isdigit():    # "<object> blob <size>", the content, a newline
                    size = int(head[2])
                    data = proc.stdout.read(size)
                    if len(data) == size and proc.stdout.read(1) == b"\n":
                        return data
                absent = head[1:] == [b"missing"]           # "<object> missing": git runs on, and does not have it
            except (OSError, ValueError):                   # the pipe is broken or closed: git has ended
                pass
            except (OverflowError, MemoryError):            # more than memory holds: some damaged objects have such a size
                _stop(proc)
                raise ScanError("%s is too large to read%s"
                                % (name, "" if size is None else ": git gives its size as %d bytes" % size))
            _stop(proc)
            # Without this file the commit is not scanned. When git ended, or answered something else, it wrote
            # the reason: git 2.39 ends like that when a partial clone cannot reach its remote. When it answered
            # "missing", what it wrote need not be about this file, so the file is named instead.
            why = b""
            if said and not said.closed and not absent:
                # The reason is at the end of what git wrote. Every line that begins in the last 100,000 bytes is
                # looked at: one byte more is read, and what comes before the first newline is left out, which is
                # the end of a line that began earlier.
                start = said.seek(max(0, said.seek(0, 2) - 100001))
                why = said.read()
                if start:
                    why = why.partition(b"\n")[2]
            what = "git cannot read %s (object %s)" if absent else "git gave no complete answer for %s (object %s)"
            raise ScanError(_why(why, what % (name, sha.decode("ascii", "replace"))))

        for name, sha in blobs:
            yield name, lambda name=name, sha=sha: read(name, sha)
    finally:
        if proc:
            _stop(proc)
        if said:
            said.close()


def _lines_python(t, excludes, timeout, pack):
    rx = [_glob_rx(e) for e in excludes]
    deadline = time.time() + timeout
    for name, read in _files_python(t, lambda rel: any(r.match(rel) for r in rx)):
        if time.time() > deadline:
            raise ScanError("timed out after %ds" % timeout)
        data = read()
        if not data or b"\0" in data[:8000]:
            continue
        for i, line in enumerate(data.split(b"\n"), 1):
            if pack.any.search(line.decode("latin-1")):
                yield name, i, line


_ENGINES = {"git": _lines_git, "python": _lines_python}
_REGEX_LIMIT_NOTE = "git grep gave up on a very long line here, so the built-in engine scanned this one"


def _candidate_lines(t, engine, excludes, timeout, pack):
    """Every line that matches some rule. When git's regex engine gives up, the built-in engine takes over."""
    if engine != "git":
        return _ENGINES[engine](t, excludes, timeout, pack)
    try:
        return list(_ENGINES["git"](t, excludes, timeout, pack))
    except ScanError as e:
        if "pcre" not in str(e).lower():
            raise
        if _REGEX_LIMIT_NOTE not in t.notes:
            t.notes.append(_REGEX_LIMIT_NOTE)
        return _ENGINES["python"](t, excludes, timeout, pack)


def scan_target(t, engine, excludes, redact, timeout, pack=PACK):
    """Return the hit rows for one target: (repo, rule, kind, path, line, text)."""
    rows = []
    for path, lno, raw in _candidate_lines(t, engine, excludes, timeout, pack):
        text = raw.decode("latin-1")    # one character per byte, as git's regex engine saw the line
        size = len(text.rstrip("\r"))
        if size > MAX_LINE:
            if pack.privkey is not None and pack.privkey.search(text):
                rows.append((t.name, "PRIVKEY", "weak", path, lno,
                             "[line of %d chars] private key header (key material not shown)" % size))
            else:
                names = [n for n, rx in pack.compiled if rx.search(text)] if size <= MAX_LABEL else []
                rows.append((t.name, "LONGLINE", "review", path, lno,
                             "[line of %d chars] matched: %s" % (size, ", ".join(names) or "not checked")))
            continue
        names = [n for n, rx in pack.compiled if rx.search(text)] or ["UNLABELED"]
        shown = raw.decode("utf8", "replace").strip()
        shown = (redact_line(shown) if redact else shown).replace("\t", " ")[:MAX_TEXT]
        rows += [(t.name, n, _KIND[n], path, lno, shown) for n in names]
    return rows


def _file_names(t):
    """Every file name in the target and the number of submodules, for the coverage notes."""
    if t.mode == "plain":
        return [rel for rel, _ in _walk(t.cwd, lambda rel: rel.startswith("node_modules/") or "/node_modules/" in rel)], 0
    if t.mode == "worktree":
        r = _git(t.cwd, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", t.prefix or ".")
        links = _git(t.cwd, "ls-files", "-z", "--stage", "--", t.prefix or ".").stdout.split(b"\0")
        return [x for x in r.stdout.decode("utf8", "replace").split("\0") if x], sum(x.startswith(b"160000 ") for x in links)
    names, subs = [], 0
    for rec in _git(t.cwd, "ls-tree", "-r", "-z", t.sha, "--", t.prefix or ".").stdout.split(b"\0"):
        meta, _, name = rec.partition(b"\t")
        if meta.startswith(b"160000 "):
            subs += 1
        elif name:
            names.append(name.decode("utf8", "replace"))
    return names, subs


def coverage_notes(t, excludes):
    """Say so when a target is nearly empty, or holds source the pack has no rules for."""
    rx = [_glob_rx(e) for e in excludes]
    names, subs = _file_names(t)
    names = [n for n in names if not any(r.match(n[len(t.prefix):]) for r in rx)]
    if subs:
        t.notes.append("%d submodule(s) not scanned: scan them as repos of their own" % subs)
    if t.mode == "ref" and len(names) <= 3:
        t.notes.append("almost no files at this ref: is the code on another branch, or not committed (--worktree)?")
    langs = collections.Counter(_NO_RULES.get(os.path.splitext(n)[1].lower()) for n in names)
    langs.pop(None, None)
    if langs:
        t.notes.append("no rules for: " + ", ".join("%s (%d files)" % kv for kv in langs.most_common()))


def _rmtree(path):
    """Remove a temp folder. git marks object files read-only, which stops a plain rmtree on Windows."""
    def retry(func, p, _exc):
        try:
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def git_has_pcre():
    d = tempfile.mkdtemp()
    try:
        r = subprocess.run(["git", "-C", d, "grep", "--no-index", "-P", "-e", "a(?=b)", "--", "."],
                           capture_output=True, timeout=30)
        return r.returncode in (0, 1)
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        _rmtree(d)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
HEADER = ("repo", "rule", "kind", "path", "line", "text")


def write_tsv(rows, fh):
    fh.write("\t".join(HEADER) + "\n")
    for r in sorted(rows, key=lambda r: (r[0], r[3], r[4], _ORDER.get(r[1], 999))):
        fh.write("\t".join(str(x) for x in r) + "\n")


def print_summary(targets, rows, engine, redact, out_path, pack, w):
    ok = [t for t in targets if t.status == "ok"]
    w("weak-crypto scan %s   engine=%s   rules=%d   redaction=%s" % (VERSION, engine, len(pack.rules), "on" if redact else "OFF"))
    w("targets: %d scanned, %d skipped, %d failed   raw hits: %d   output: %s" % (
        len(ok), sum(t.status == "skipped" for t in targets), sum(t.status == "failed" for t in targets),
        len(rows), out_path))
    w("")
    width = max([len(t.name) for t in targets] + [4])
    refw = max([len(t.ref) for t in targets] + [3])
    w("%-*s  %-*s  %-9s  %-10s  %5s  %s" % (width, "repo", refw, "ref", "commit", "date", "hits", "note"))
    for t in sorted(targets, key=lambda t: t.name):
        hits = "%5d" % t.hits if t.status == "ok" else "%5s" % "-"
        note = t.note if t.status == "ok" else ("%s: %s" % (t.status.upper(), t.note))
        row = "%-*s  %-*s  %-9s  %-10s  %s  %s" % (width, t.name, refw, t.ref, t.short, t.date, hits, note)
        # One line for each repository. The reason of a failure can name a file, and a file name can hold control
        # characters, which a terminal would act on: each is shown as "?".
        w(re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", row).rstrip())
    w("")
    count = collections.Counter(r[1] for r in rows)
    repos = collections.defaultdict(set)
    for r in rows:
        repos[r[1]].add(r[0])
    w("%-18s %-10s %6s %6s" % ("rule", "kind", "hits", "repos"))
    for n in [r[0] for r in pack.rules] + [p[0] for p in _PSEUDO]:
        if count.get(n):
            w("%-18s %-10s %6d %6d" % (n, _KIND[n], count[n], len(repos[n])))
    quiet = [r[0] for r in pack.rules if not count.get(r[0])]
    if quiet:
        for line in textwrap.wrap("no hits from %d rule(s): %s" % (len(quiet), ", ".join(quiet)), 118,
                                  subsequent_indent="  ", break_long_words=False, break_on_hyphens=False):
            w(line)
    w("")
    moved = sum(t.not_checkout for t in ok)
    if moved:
        w("Note: %d repo(s) were scanned at the ref shown above, which is not the commit checked out there." % moved)
        w("      Use --ref HEAD for the checkout, or --worktree for the files on disk including uncommitted work.")
    w("Raw hits are leads, not findings. Read each one in context before reporting it.")


def mask_files(paths, w, warn):
    """Print files, or standard input, with line numbers and with secret-looking values masked."""
    if not paths and sys.stdin.isatty():
        warn("error: --mask needs a FILE, or text piped in: git show REF:PATH | scan_weak_crypto.py --mask")
        return 1
    total = changed = 0
    for p in paths or ["-"]:
        try:
            if p == "-":
                data = sys.stdin.buffer.read()
            else:
                with open(p, "rb") as fh:
                    data = fh.read()
        except OSError as e:
            warn("error: cannot read %s: %s" % (p, e.strerror or e))
            return 1
        if len(paths) > 1:
            w("==> %s <==" % p)
        if b"\0" in data[:8000]:
            w("[binary data, not shown]")
            continue
        lines, in_key, named = data.decode("utf8", "replace").split("\n"), False, False
        for i, line in enumerate(lines[:-1] if lines[-1] == "" else lines, 1):
            line = line.rstrip("\r")
            if in_key and "-----END" not in line:               # the body of a private key block
                shown = _mask(len(line))
            elif len(line) > MAX_LINE:
                shown = "[line of %d characters, not shown]" % len(line)
            else:
                shown = mask_view_line(line)
                if named:
                    shown = _RX_VALUE.sub(lambda m: m.group(1) + _mask(len(m.group(2))), shown)
            in_key = "-----END" not in line and (in_key or bool(_RX_KEYBEGIN.search(line)))
            named = bool(_RX_SECRETNAME.search(line))
            total, changed = total + 1, changed + (shown != line)
            w("%6d  %s" % (i, shown))
    warn("%d line(s), %d masked. Masking is best effort: a secret that does not look like one is still shown." % (total, changed))
    return 0


def list_rules(pack, w):
    w("%-18s %-10s %s" % ("rule", "kind", "what a hit means"))
    for n, k, d, _ in pack.rules:
        w("%-18s %-10s %s" % (n, k, d))
    for n, k, d in _PSEUDO:
        w("%-18s %-10s %s" % (n, k, d))
    w("")
    w("%d rules. kind: weak = usually a real problem; review = depends on what the value is used for;" % len(pack.rules))
    w("inventory = neutral, shows where crypto happens; good = the safe primitive is already in use.")


def select_rules(only, skip):
    only = [g for a in only for g in a.split(",") if g]
    skip = [g for a in skip for g in a.split(",") if g]
    known = [r[0] for r in RULES]
    for g in only + skip:
        if not fnmatch.filter(known, g):
            raise ScanError("no rule matches '%s' (see --list-rules)" % g)
    rules = [r for r in RULES
             if (not only or any(fnmatch.fnmatchcase(r[0], g) for g in only))
             and not any(fnmatch.fnmatchcase(r[0], g) for g in skip)]
    if not rules:
        raise ScanError("the rule filters leave no rule to run")
    return Pack(rules)


def diff_tsv(old, new, w):
    """Print hits that are only in OLD (-) or only in NEW (+), ignoring line numbers."""
    def load(path):
        seen = collections.OrderedDict()
        with open(path, encoding="utf8", errors="replace") as fh:
            for line in fh:
                c = line.rstrip("\n").split("\t")
                if len(c) < 6 or tuple(c[:6]) == HEADER:
                    continue
                seen.setdefault((c[0], c[1], c[3], " ".join(c[5].split())), []).append(c)
        return seen
    a, b = load(old), load(new)
    gone = [v for k, v in a.items() if len(v) > len(b.get(k, []))]
    came = [v for k, v in b.items() if len(v) > len(a.get(k, []))]
    for sign, items in (("-", gone), ("+", came)):
        for v in items:
            w(sign + "\t" + "\t".join(v[0]))
    sys.stderr.write("only in %s: %d   only in %s: %d   (the same code on a different line counts as the same hit)\n"
                     % (old, len(gone), new, len(came)))
    return 0


# ---------------------------------------------------------------------------
# Self-test: lines every rule must match, lines it must not, values that must
# never appear in the output.
# ---------------------------------------------------------------------------
_PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
_PIXEL = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg"  # a 1x1 PNG
_CANARIES = ["EXAMPLE-not-a-real-key", "EXAMPLE-fallback-value", "EXAMPLE-hmac-literal", "EXAMPLEpw", "EXAMPLEBODY",
             "EXAMPLEjwtliteral", "Zx9Qw3Er7Ty1Ui5Op2As4Df6Gh8Jk0L", "R4nd0mLook1ngV4lue9x8c7v6b5n4m3",
             "EXAMPLE-django-fallback", "EXAMPLEjavakeybytes", "EXAMPLE-keylit-hmac", "EXAMPLE-keylit-cipher-0123456789",
             "EXAMPLE-keylit-jwt", "EXAMPLE-keylit-pyjwt", "EXAMPLE-keylit-cryptojs", "EXAMPLE-keylit-pyaes!",
             "EXAMPLE-keylit-java", "EXAMPLE-keylit-golang", "EXAMPLE-keylit-php", "EXAMPLE-keylit-password",
             "EXAMPLEjdbcpw1", "EXAMPLEmssqlpw2", "EXAMPLEpgpw3", "EXAMPLEsshpw4", "EXAMPLEcurlpw5", "EXAMPLEclipass6",
             "EXAMPLEclikey7", "EXAMPLEsqlkey8", "EXAMPLE-laravel-fallback", "EXAMPLE-ruby-fallback", "EXAMPLE-java-fallback",
             "EXAMPLE-dotnet-fallback", "EXAMPLE-spring-fallback", "EXAMPLE-compose-fallback", "EXAMPLE-bracket-fallback",
             "EXAMPLE-php-arrow-secret", "EXAMPLE-go-walrus-secret", "EXAMPLE-k3y-c0nst-4b9d2e7a", "EXAMPLE1keyassign2go3value",
             "EXAMPLE4php5key6assign789", "EXAMPLE0json1key2assign3", "EXAMPLE-0123456789-abcdef",
             "EXAMPLE-go-bytes-signing-key", "EXAMPLE-py-bytes-secret", "EXAMPLE0buffer1from2key3value", "EXAMPLE1csharp2getbytes3key"]
_KEPT = ["jwt.secretName", "x-signature"]  # names, not values: these must stay readable
_VIEW_LINES = [  # for --mask: every value that starts with EXAMPLE-view must be hidden, every _VIEW_KEPT name must stay
    'return "/view/downloads" + path + "?view_expires=" + exp + "&view_sig=" + signature(secret, path, exp);',
    '    "jsonwebtoken": "8.5.1",',
    'res.status(401).json({ error: "view invalid token" });',
    "test('view token round trip', () => {",
    "await mailer.send(user.email, 'View reset your password', `View link: ${link}`);",
    "const user = await users.create({ email, passwordHash: hashPassword(password), role: 'view-customer' });",
    "headers: { authorization: `Bearer ${config.viewSms.token}`, 'content-type': 'application/view+json' },",
    "headers = {'Authorization': 'Bearer ' + view_token}",
    "expect(verifyPassword('EXAMPLE-view-pw-1', hashPassword('EXAMPLE-view-pw-2'))).toBe(true);",
    "unlockKey('viewcanary horse battery staple');",
    "const part = `EXAMPLE-view-fixed${i}`; const apiSecret = part;",
    "res.json({ error: 'EXAMPLE-view-not-prose', token: t });",
    "const password = 'viewcanary plain words';",
    "auth.login('view-admin', 'viewcanary pass words');",
    'String link = "/view/d?view_token=" + token + "&k=" + "EXAMPLE-view-url-value";',
    'String url = "https://view.example/api?key=EXAMPLE-view-inline-key&view_signature=" + sign(secret);',
    'const secret = process.env.APP || "EXAMPLE-view-fallback-1";',
    'secret = os.environ.get("APP") or "EXAMPLE-view-fallback-2"',
    "$apiKey = getenv('APP') ?: 'EXAMPLE-view-fallback-3';",
    "const cfg = { password: process.env.P ? process.env.P : 'EXAMPLE-view-ternary-4' };",
    '<add key="ApiSecret" value="EXAMPLE-view-xml-5" />',
    "define('AUTH_KEY', 'EXAMPLE-view-define-6');",
    "Authorization: 'Bearer EXAMPLE-view-bearer-7'",
    'String pw = props.getProperty("db.password", "EXAMPLE-view-default-8");',
    'curl -H "Authorization: Bearer EXAMPLE-view-curl-9" https://api.example/v1',
    "password: EXAMPLE-view-yaml-10",
    "  secret_key_base: EXAMPLE-view-yaml-11   # rotate me",
    "db_password = EXAMPLE-view-ini-12",
    "ENV JWT_SECRET EXAMPLE-view-docker-13",
    "token: EXAMPLE-view with spaces 14",
    "-----BEGIN RSA PRIVATE KEY-----", "EXAMPLE-view-key-body-line-15", "-----END RSA PRIVATE KEY-----",
    "        - name: JWT_SECRET", '          value: "EXAMPLE-view-k8s-16"',
    "        - name: LOG_LEVEL", "          value: view-debug-level",
    "const t = jwt.sign({ id: 'x' }, cfg, 'EXAMPLE-view-short-literal-first-17');",
    "const sig = req.headers['x-view-signature'];",
    "const c = crypto.createCipheriv('aes-256-gcm', key, iv);",
    "  password: viewHashedPassword,",
    "const { verifyToken } = require('./auth/view-token');",
    "password = view_form.password",
    "token = view_raw_token",
    "    password: str",
    "router.post('/view/reset-password', resetPassword);",
    "res.cookie('view-session', token, { httpOnly: true });",
    '@Value("${view.jwt.secret}")',
]
_VIEW_KEPT = ["?view_expires=", "&view_sig=", "/view/d?view_token=", '"jsonwebtoken": "8.5.1"', "view invalid token",
              "view token round trip", "View reset your password", "View link: ${link}", "role: 'view-customer'",
              "`Bearer ${config.viewSms.token}`", "application/view+json", "'Bearer ' + view_token",
              "x-view-signature", "aes-256-gcm", "viewHashedPassword", "./auth/view-token", "view_form.password",
              "view_raw_token", "password: str", "/view/reset-password", "view-session", "${view.jwt.secret}", "view-debug-level"]
_SAMPLES = [  # (rule, lines that must match, lines that must not)
    ("HASH_MD5", ["const h = crypto.createHash('md5').update(pw).digest('hex')"], ["crypto.createHash('sha256')"]),
    ("HASH_SHA1", ['crypto.createHash("sha1")'], []),
    ("HMAC_WEAK", ["crypto.createHmac('sha1', key)"], ["crypto.createHmac('sha256', key)"]),
    ("HASH_OTHER", ["crypto.createHmac('sha256', 'EXAMPLE-hmac-literal').update(body)",
                    "const h = { 'x-signature': crypto.createHmac('sha256', config.get('jwt.secretName')).digest('hex') }"], []),
    ("MD5_LIB", ["const md5 = require('md5')", "import sha1 from 'sha1'"], []),
    ("MD5_CALL", ["const sig = md5(payload + key)", "$hash = md5($password);", "var md = forge.md.md5.create();"],
     ["helper.md5(value)"]),
    ("HASH_NAME", ["const digest = await crypto.subtle.digest('SHA-1', data)",
                   "const k = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-1' }, false, ['verify'])",
                   "const HASH_ALGO = 'md5'", "SELECT HASHBYTES('MD5', @input)"],
     ["crypto.subtle.digest('SHA-256', data)", '"md5": "^2.3.0",', "crypto.createHash('md5')"]),
    ("CRYPTOJS_WEAK", ["CryptoJS.MD5(text).toString()", "import tripledes from 'crypto-js/tripledes'"], []),
    ("CRYPTOJS_AES", ["CryptoJS.AES.encrypt(text, pass)"], []),
    ("CIPHER_NOIV", ["crypto.createCipher('aes192', pw)"], ["crypto.createCipheriv('aes-256-gcm', k, iv)"]),
    ("CIPHER_IV", ["crypto.createDecipheriv('aes-256-gcm', k, iv)"], []),
    ("CIPHER_ALGO", ["const algo = 'des-ede3-cbc'", 'cipher = "AES-256-ECB"', 'SecretKeySpec k = new SecretKeySpec(keyBytes, "DES");'],
     ["const mode = 'design'", "const months = ['Okt', 'Nov', 'Des']", '"BF": "Burkina Faso",', '"seed": "node scripts/seed.js",',
      "UPDATE users SET pw = crypt($1, gen_salt('bf', 12))"]),
    ("ECB", ["AES.new(key, AES.MODE_ECB)", "'aes-128-ecb'"], []),
    ("RSA", ["crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, buf)",
             "const dh = crypto.getDiffieHellman('modp1')"], []),
    ("KEY_SIZE", ["crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })",
                  "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)", "openssl genrsa -out key.pem 1024",
                  "priv, err := rsa.GenerateKey(rand.Reader, 1024)", "'private_key_bits' => 1024,",
                  "ssh-keygen -t rsa -b 1024 -f id_rsa",
                  "crypto.generateKeyPairSync('rsa', { modulusLength: 1536 })", "openssl dhparam -out dh.pem 1536",
                  "key = rsa.generate_private_key(public_exponent=65537, key_size=2047)",
                  "crypto.generateKeyPairSync('ec', { namedCurve: 'secp192r1' })", "key = ec.generate_private_key(ec.SECP192R1())",
                  'kpg.initialize(new ECGenParameterSpec("prime192v1"));', "ssl_ecdh_curve secp160r1;",
                  "var curve = ECCurve.NamedCurves.brainpoolP160r1;", "const curve = 'P-192';"],
     ["crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", "key_size=4096", "ssh-keygen -t ed25519 -f id_ed25519",
      "crypto.generateKeyPairSync('rsa', { modulusLength: 3072 })", "openssl genrsa -out key.pem 20480",
      "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })", "key = ec.generate_private_key(ec.SECP384R1())",
      "ssl_ecdh_curve X25519:secp256r1;", "const curve = 'P-256';", "const curve = 'secp224r1';", "const curve = 'secp256k1';"]),
    ("SIGN", ["crypto.createSign('RSA-SHA1')"], []),
    ("SIG_ALG_WEAK", ["const signer = crypto.createSign('RSA-SHA1')", 'Signature sig = Signature.getInstance("SHA1withRSA");',
                      "signatureAlgorithm: 'sha1',", "oauth_signature_method: 'HMAC-SHA1',",
                      '<SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>'],
     ["crypto.createSign('RSA-SHA256')", 'Signature.getInstance("SHA256withRSA")', "signatureAlgorithm: 'sha256',"]),
    ("KDF", ["bcrypt.hashSync(pw, 4)", "crypto.pbkdf2Sync(pw, salt, 1000, 32, 'sha1')", "const SALT_ROUNDS = 5",
             "hashed = bcrypt.hashpw(pw, bcrypt.gensalt(4))", "PasswordEncoder enc = new Md5PasswordEncoder();",
             'SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");'], []),
    ("MATH_RANDOM", ["const otp = Math.floor(100000 + Math.random() * 900000)"], ["Math.round(x)"]),
    ("RANDOM_LIB", ["const shortid = require('shortid')"], ["const express = require('express')"]),
    ("UUID_V1", ["const id = uuid.v1()", "const { v1: uuidv1 } = require('uuid')"], ["const { v4: uuidv4 } = require('uuid')"]),
    ("LODASH_RANDOM", ["_.sample(chars)"], []),
    ("DATE_TOKEN", ["const resetToken = 'r' + Date.now()", "return crypto.createHash('sha256').update(email + Date.now()).digest('hex');",
                    "$code = md5(uniqid(rand(), true));", "ref = hashlib.sha1(str(time.time()).encode()).hexdigest()"],
     ["const createdAt = Date.now()", "const etag = md5(body)", "const h = crypto.createHash('sha256').update(input).digest('hex')"]),
    ("RAND_CALL", ["$otp = rand(100000, 999999);", "code = rand(1000..9999)", "srand(time(NULL));"],
     ["$x = mt_rand(1, 6);", "x = np.random.rand(3)", "$y = $this->rand(5);", "let v = operand(x)"]),
    ("PSEUDO_RANDOM", ["crypto.pseudoRandomBytes(16)"], []),
    ("CSPRNG_GOOD", ["crypto.randomBytes(32)", "token = secrets.token_hex(32)", "SecureRandom random = new SecureRandom();",
                     "$bytes = random_bytes(32);"], []),
    ("JWT_VERIFY", ["jwt.verify(token, 'EXAMPLEjwtliteral')"], []),
    ("JWT_DECODE", ["const claims = jwt.decode(token)", "token, _, err := new(jwt.Parser).ParseUnverified(raw, claims)",
                    "var parsed = handler.ReadJwtToken(raw);", "claims = jwt.get_unverified_claims(token)"], []),
    ("JWT_SIGN", ["jwt.sign(payload, secret)"], []),
    ("JWT_ALG", ["algorithms: ['HS256']"], []),
    ("JWT_NONE", ["algorithms: ['none']", 'jwt.decode(token, algorithms=["none"])'], ["display: 'none'"]),
    ("JWT_IGNORE_EXP", ["jwt.verify(t, s, { ignoreExpiration: true })", "ValidateLifetime = false,"],
     ["ValidateLifetime = true,"]),
    ("TLS_OFF", ["new https.Agent({ rejectUnauthorized: false })", "requests.get(url, verify=False)",
                 "const uri = 'mongodb://app:EXAMPLEpw@db.internal:27017/x?tlsInsecure=true'",
                 "opts = { headers: { 'x-trace': 'R4nd0mLook1ngV4lue9x8c7v6b5n4m3' }, rejectUnauthorized: false }",
                 "tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}",
                 'dsn := "host=db user=app dbname=x sslmode=disable"', "wget --no-check-certificate https://example.com/a.tgz",
                 "strict-ssl=false", '<application android:usesCleartextTraffic="true">',
                 'String url = "jdbc:mysql://db.internal/shop?user=app&password=EXAMPLEjdbcpw1&useSSL=false";',
                 'var cs = "Server=db;User Id=sa;Password=EXAMPLEmssqlpw2;TrustServerCertificate=true";',
                 "PGPASSWORD=EXAMPLEpgpw3 psql 'host=db dbname=x sslmode=disable'",
                 "curl -k -u admin:EXAMPLEcurlpw5 https://internal.example/api"],
     ["rejectUnauthorized: true", 'dsn := "host=db user=app dbname=x sslmode=verify-full"',
      '<application android:usesCleartextTraffic="false">']),
    ("TLS_OLD", ["secureProtocol: 'TLSv1_method'", "ssl_protocols TLSv1 TLSv1.1;", "SSLProtocol all -SSLv2",
                 'min_tls_version = "TLS1_0"', "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)"],
     ["ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)"]),
    ("SSH_ALGO", ["kex: ['diffie-hellman-group1-sha1']"], []),
    ("SSH_HOSTKEY_OFF", ["ssh -o StrictHostKeyChecking=no deploy@host.example 'bash deploy.sh'",
                         "sshpass -p EXAMPLEsshpw4 scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null a.tgz ci@host.example:/tmp",
                         "config := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()}",
                         "client.set_missing_host_key_policy(paramiko.AutoAddPolicy())"],
     ["ssh -o StrictHostKeyChecking=yes deploy@host.example", "StrictHostKeyChecking accept-new"]),
    ("PRIVKEY", ["const k = `" + _PEM, '"private_key": "' + _PEM + '\\nEXAMPLEBODYEXAMPLEBODY\\n"'], []),
    ("SECRET_DEFAULT", ["const secret = process.env.JWT_SECRET || 'EXAMPLE-fallback-value'",
                        "SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', 'EXAMPLE-django-fallback')",
                        "const s = process.env['SESSION_SECRET'] || 'EXAMPLE-bracket-fallback'",
                        "$key = env('APP_KEY', 'EXAMPLE-laravel-fallback');",
                        "secret = ENV.fetch('JWT_SECRET', 'EXAMPLE-ruby-fallback')",
                        'String s = System.getenv().getOrDefault("JWT_SECRET", "EXAMPLE-java-fallback");',
                        'var s = Environment.GetEnvironmentVariable("JWT_SECRET") ?? "EXAMPLE-dotnet-fallback";',
                        '@Value("${app.jwt-secret:EXAMPLE-spring-fallback}")',
                        "JWT_SECRET: ${JWT_SECRET:-EXAMPLE-compose-fallback}"],
     ["const s = process.env.JWT_SECRET", "debug = os.environ.get('APP_DEBUG', 'false')",
      '@Value("${token.validity-seconds:3600}")', '@Value("${server.ssl.key-store:classpath:keystore.p12}")',
      "JWT_SECRET: ${JWT_SECRET:?must be set}", "short=${API_TOKEN:0:8}"]),
    ("KEY_LITERAL", ["const sig = crypto.createHmac('sha256', 'EXAMPLE-keylit-hmac').update(body).digest('hex')",
                     "const c = crypto.createCipheriv('aes-256-cbc', 'EXAMPLE-keylit-cipher-0123456789', iv)",
                     "const t = jwt.sign({ id: user.id, role: 'admin' }, 'EXAMPLE-keylit-jwt', { expiresIn: '1h' })",
                     "payload = jwt.decode(token, 'EXAMPLE-keylit-pyjwt', algorithms=['HS256'])",
                     "var enc = CryptoJS.AES.encrypt(text, 'EXAMPLE-keylit-cryptojs').toString()",
                     "cipher = AES.new(b'EXAMPLE-keylit-pyaes!', AES.MODE_GCM)",
                     'SecretKeySpec k = new SecretKeySpec("EXAMPLE-keylit-java".getBytes(), "AES");',
                     'block, err := aes.NewCipher([]byte("EXAMPLE-keylit-golang"))',
                     "$sig = hash_hmac('sha256', $payload, 'EXAMPLE-keylit-php');",
                     "const key = crypto.scryptSync('EXAMPLE-keylit-password', salt, 32)"],
     ["crypto.createHmac('sha256', secret)", "jwt.sign(payload, secret, { expiresIn: '1h' })", "jwt.encode(payload, key, 'HS256')",
      "$sig = hash_hmac('sha256', $data, $key);", "CryptoJS.AES.encrypt(text, key)",
      "jwt.verify(token, key, { algorithms: ['RS256'], issuer: 'accounts.example' })"]),
    ("STATIC_IV", ["const iv = Buffer.alloc(16, 0)", "iv = b'\\x00' * 16", "const iv = Buffer.from(process.env.CRYPTO_IV, 'hex')",
                   "const iv = key.slice(0, 16)", "new IvParameterSpec(new byte[16])", "nonce = bytes(12)"],
     ["const iv = crypto.randomBytes(16)", "iv = os.urandom(16)", "const nonce = crypto.getRandomValues(new Uint8Array(12))"]),
    ("HARD_KEY", ["const encryptionKey = 'EXAMPLE-not-a-real-key'", "iv: 'Zx9Qw3Er7Ty1Ui5Op2As4Df6Gh8Jk0L'",
                  "'app_secret' => 'EXAMPLE-php-arrow-secret',", 'jwtSecret := "EXAMPLE-go-walrus-secret"',
                  'var signingKey = []byte("EXAMPLE-go-bytes-signing-key")', "SECRET = b'EXAMPLE-py-bytes-secret'"],
     ["const secret = process.env.JWT_SECRET"]),
    ("KEY_ASSIGN", ["const KEY = 'EXAMPLE-k3y-c0nst-4b9d2e7a'", 'apiKey := "EXAMPLE1keyassign2go3value"',
                    "'api_key' => 'EXAMPLE4php5key6assign789',", '"client_key": "EXAMPLE0json1key2assign3",',
                    "const key = Buffer.from('EXAMPLE0buffer1from2key3value', 'hex')",
                    'var key = Encoding.UTF8.GetBytes("EXAMPLE1csharp2getbytes3key");'],
     ["const cacheKey = 'user-profile-settings'", "siteKey: '6LcEXAMPLEEXAMPLE0123456789abcdef'",
      "const encryptionKey = 'EXAMPLE-0123456789-abcdef'", "<li :key=\"item.id + '-' + index\">"]),
    ("TIMING_GOOD", ["crypto.timingSafeEqual(a, b)", "if hmac.compare_digest(sig, expected):", "if (hash_equals($expected, $sig)) {"], []),
    ("SIG_COMPARE", ["if (signature === expectedSignature) {", "if ($signature !== $expected) {",
                     "if (signature.equals(expectedSignature)) {", "if (strcmp($hash, $computed) == 0) {",
                     "return signature(path, expires).equals(sig);", "return hash(password).equals(storedHash);",
                     "return hash_password(password) == stored", "if (md5($pass) == $row['password']) {",
                     "if (user.password !== sha1(req.body.password)) {", "if hashlib.md5(pw).hexdigest() != row.pw:"],
     ["if (count === expectedCount) {", "if (name.equals(other)) {", "if (a.hashCode() == b.hashCode()) {",
      "if (getHash(file) == null) {", "if (location.hash.substr(1) === 'top') {"]),
    ("CRYPTO_FN", ["function encryptData(text) {", "const generateOtp = () => {", "def generate_token(user):",
                   "function generateResetToken(email) {", "func (s *Store) GenerateSessionToken(n int) string {",
                   "def self.generate_api_key", "private String createAccessToken(User user)",
                   "generateVoucherCode(prefix: string): string {", "fun generateOtp(): String {"],
     ["const token = generateResetToken(email);", "const generator = makeGenerator();", "function genderCode(row) {",
      "async function generateQrCode(order) {", "def generate_barcode(self):"]),
    ("PY_HASH", ["hashlib.md5(data).hexdigest()", "mac = hmac.new(key, msg, hashlib.sha1)", "digest = hashes.Hash(hashes.SHA1())"],
     ["hashlib.sha256(data)"]),
    ("PY_RANDOM", ["code = random.randint(100000, 999999)"], ["np.random.randint(5)"]),
    ("PY_CRYPTO", ["from Crypto.Cipher import DES"], []),
    ("PHP_CRYPTO", ["$x = mcrypt_encrypt(MCRYPT_DES, $key, $data, MCRYPT_MODE_ECB);", "$h = hash('md5', $password);",
                    "$token = uniqid();", "$h = crypt($password);", "$code = str_shuffle('0123456789');"],
     ["$h = hash('sha256', $password);", "$h = $this->crypt($x);", "$c = encrypt($x);"]),
    ("JAVA_DOTNET_CRYPTO", ['MessageDigest md = MessageDigest.getInstance("MD5");',
                            'MessageDigest legacy = MessageDigest.getInstance("SHA");',
                            'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");', 'Cipher c = Cipher.getInstance("AES");',
                            'SecretKeySpec k = new SecretKeySpec("EXAMPLEjavakeybytes".getBytes(), "DES"); Cipher.getInstance("DES");',
                            "using var md5 = MD5.Create();", "var rng = new Random();", "val r = new java.util.Random()",
                            "String t = RandomStringUtils.randomAlphanumeric(32);", "String h = DigestUtils.md5Hex(input);",
                            ".hostnameVerifier((hostname, session) -> true)",
                            '<machineKey validationKey="AutoGenerate" validation="SHA1" decryption="3DES" />'],
     ['MessageDigest.getInstance("SHA-256")', 'Cipher.getInstance("AES/GCM/NoPadding")', "var rng = RandomNumberGenerator.Create();",
      "String h = DigestUtils.sha256Hex(input);"]),
    ("GO_CRYPTO", ['import "crypto/md5"', '\t"math/rand"', "MinVersion: tls.VersionTLS10,", "h := sha1.New()",
                   "mac := hmac.New(sha1.New, key)"],
     ['"crypto/sha256"', '"crypto/rand"', "MinVersion: tls.VersionTLS12,"]),
    ("RUBY_CRYPTO", ["Digest::MD5.hexdigest(password)", "cipher = OpenSSL::Cipher.new('DES-EDE3-CBC')",
                     "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "sig = OpenSSL::HMAC.hexdigest('sha1', key, data)"],
     ["Digest::SHA256.hexdigest(x)", "OpenSSL::Cipher.new('aes-256-gcm')"]),
    ("APPLE_CRYPTO", ["CC_MD5(data.bytes, CC_LONG(data.count), &digest)", "let digest = Insecure.MD5.hash(data: data)",
                      "<key>NSAllowsArbitraryLoads</key>"], ["let digest = SHA256.hash(data: data)"]),
    ("OPENSSL_CLI", ["openssl enc -aes-256-cbc -salt -in backup.tar -out backup.tar.enc -pass pass:EXAMPLEclipass6",
                     "openssl dgst -md5 release.tgz", "openssl req -x509 -sha1 -newkey rsa:2048 -keyout key.pem -out cert.pem",
                     "openssl des3 -in a.txt -out a.enc -k EXAMPLEclikey7"],
     ["openssl req -x509 -sha256 -newkey rsa:4096 -keyout key.pem -out cert.pem", "openssl dgst -sha256 release.tgz"]),
    ("SQL_CRYPTO", ['db.query("UPDATE users SET card = AES_ENCRYPT(?, \'EXAMPLEsqlkey8\') WHERE id = ?", [card])',
                    "SELECT DES_DECRYPT(secret_col) FROM legacy", "UPDATE users SET pw = crypt($1, gen_salt('md5'))"],
     ["UPDATE users SET pw = crypt($1, gen_salt('bf', 12))"]),
    ("BASIC_B64", ["const encrypted = Buffer.from(text).toString('base64')"], []),
]


def self_test(w):
    have_git = bool(shutil.which("git"))
    pcre = have_git and git_has_pcre()
    engines = ["python"] + (["git"] if pcre else [])
    w("python %s   git: %s   git grep -P: %s" % (sys.version.split()[0], "yes" if have_git else "NO", "yes" if pcre else "NO"))
    missing = sorted(set(_ORDER) - {s[0] for s in _SAMPLES} - {"LONGLINE", "UNLABELED"})
    fails = ["rule without a sample line: " + ", ".join(missing)] if missing else []
    tmp = tempfile.mkdtemp(prefix="weak-crypto-selftest-")
    repo, bare = os.path.join(tmp, "repo"), os.path.join(tmp, "bare.git")
    expect, forbid = [], []

    def put(rel, text):
        full = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf8", newline="\n") as fh:
            fh.write(text)

    def run(label, path, worktree=False, as_repo=True, untracked=None):
        got_rows = {}
        for eng in engines:
            problems = []
            t = resolve(discover([path], worktree, have_git and as_repo)[0], "auto", False)
            try:
                if t.status != "ok":
                    raise ScanError("target %s: %s" % (t.status, t.note))
                rows = scan_target(t, eng, DEFAULT_EXCLUDES, True, 300)
                coverage_notes(t, DEFAULT_EXCLUDES)
            except ScanError as e:
                rows, problems = [], [str(e)]
            got = {(r[1], r[3], r[4]) for r in rows}
            problems += ["missed %s at %s:%d" % x for x in expect if x not in got]
            problems += ["false hit %s at %s:%d" % x for x in forbid if x in got]
            if any(r[3].startswith("node_modules/") for r in rows):
                problems.append("default excludes not applied (node_modules was scanned)")
            long_rows = [r for r in rows if r[3] == "src/long.js"]
            if sorted((r[1], r[4]) for r in long_rows) != [("LONGLINE", 1), ("PRIVKEY", 2)] or "MATH_RANDOM" not in long_rows[0][5]:
                problems.append("long lines not handled as expected")
            giant = [r for r in rows if r[3] == "src/giant.js"]
            if [(r[1], r[4]) for r in giant] != [("LONGLINE", 1)] or "not checked" not in giant[0][5]:
                problems.append("a very long line is not reported as one LONGLINE row")
            problems += ["UNLABELED row at %s:%d" % (r[3], r[4]) for r in rows if r[1] == "UNLABELED"]
            leaked = sorted({c for c in _CANARIES for r in rows if c in r[5]})
            if leaked:
                problems.append("redaction leaked: " + ", ".join(leaked))
            hidden = [k for k in _KEPT if not any(k in r[5] for r in rows)]
            if hidden:
                problems.append("redaction hid a plain name: " + ", ".join(hidden))
            if untracked is not None and any(r[3] == "src/untracked.js" for r in rows) != untracked:
                problems.append("untracked file %s" % ("was not scanned" if untracked else "leaked into a commit scan"))
            if "Rust (1 files)" not in t.note:
                problems.append("coverage note for unsupported languages is missing")
            got_rows[eng] = sorted(rows)
            w("%-4s %-13s engine=%-6s %4d hits%s" % ("FAIL" if problems else "ok", label, eng, len(rows),
                                                      "".join("\n       - " + p for p in problems[:12])))
            fails.extend(problems)
        if len(got_rows) == 2 and got_rows["git"] != got_rows["python"]:
            odd = sorted(set(got_rows["git"]) ^ set(got_rows["python"]))
            fails.append("engines disagree on %s" % label)
            w("FAIL %-13s the two engines disagree on %d rows, first: %s" % (label, len(odd), odd[0][:5]))

    try:
        for rule, pos, neg in _SAMPLES:
            for kind, lines, bucket in (("pos", pos, expect), ("neg", neg, forbid)):
                if lines:
                    rel = "src/%s_%s.js" % (kind, rule)
                    put(rel, "\n".join(lines) + "\n")
                    bucket += [(rule, rel, i) for i in range(1, len(lines) + 1)]
        put("src/long.js", "var a=Math.random();" + "x=1;" * 500 + "\n" + 'var k="' + _PEM + "EXAMPLEBODY" * 150 + '";\n')
        put("src/giant.js", 'export const img = "data:image/png;base64,' + _PIXEL * 3200 + '"; const tag = md5(img);\n')
        put("src/lib.rs", "fn main() {}\n")
        put("node_modules/dep/index.js", "crypto.createHash('md5')\n")
        run("plain folder", repo, as_repo=False)
        shown = []
        src, probe = os.path.join(repo, "src"), os.path.join(tmp, "view.txt")
        with open(probe, "w", encoding="utf8", newline="\n") as fh:
            fh.write("\n".join(_VIEW_LINES) + "\n")
        rc = mask_files(sorted(os.path.join(src, f) for f in os.listdir(src) if f.startswith(("pos_", "neg_", "long")))
                        + [probe], shown.append, lambda _: None)
        text = "\n".join(shown)
        bad = [c for c in _CANARIES + ["EXAMPLE-view", "viewcanary"] if c in text] + [k for k in _KEPT + _VIEW_KEPT if k not in text]
        if rc or bad or "<redacted:" not in text or "characters, not shown]" not in text or "     1  " not in text:
            fails.append("--mask does not hide secret values as expected: %s" % ", ".join(bad[:6]))
        w("%-4s masked view of files (--mask)" % ("FAIL" if fails and fails[-1].startswith("--mask") else "ok"))
        if have_git:
            def g(*a):
                r = _git(repo, "-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid",
                         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", *a)
                if r.returncode != 0:
                    raise ScanError("git %s: %s" % (a[0], r.stderr.decode("utf8", "replace").strip()[:200]))
            g("init", "-q")
            g("add", "-A")
            g("commit", "-q", "--no-verify", "-m", "selftest")
            g("clone", "-q", "--bare", repo, bare)
            put("src/untracked.js", "crypto.createHash('md5')\n")
            run("commit", repo, untracked=False)
            run("bare clone", bare, untracked=False)
            run("working tree", repo, worktree=True, untracked=True)
            sub = discover([os.path.join(repo, "src")], False, True)[0]
            if (sub.prefix, sub.mode) != ("src/", "ref") or scan_target(resolve(sub, "HEAD", False), engines[-1], [], True, 300) == []:
                fails.append("a folder inside a repo is not scanned as part of that repo")
                w("FAIL sub-folder    not scanned as part of its repo")
            only = select_rules(["HASH_*"], ["HASH_OTHER"])
            t = resolve(discover([repo], False, True)[0], "HEAD", False)
            names = {r[1] for r in scan_target(t, engines[-1], DEFAULT_EXCLUDES, True, 300, only)}
            if not names or not names <= {"HASH_MD5", "HASH_SHA1", "HASH_NAME", "LONGLINE", "PRIVKEY"} or "HASH_OTHER" in names:
                fails.append("--rules / --skip-rules filters do not work")
                w("FAIL rule filters  got %s" % sorted(names))

            def gave_up(*_):  # stands in for a git whose regex engine hits its limit on a very long line
                raise ScanError("fatal: pcre2_match failed with error code -47: match limit exceeded")
            want = sorted(scan_target(resolve(discover([repo], False, True)[0], "HEAD", False), "python", DEFAULT_EXCLUDES, True, 300))
            t, real = resolve(discover([repo], False, True)[0], "HEAD", False), _ENGINES["git"]
            _ENGINES["git"] = gave_up
            try:
                got = sorted(scan_target(t, "git", DEFAULT_EXCLUDES, True, 300))
            finally:
                _ENGINES["git"] = real
            if got != want or _REGEX_LIMIT_NOTE not in t.notes:
                fails.append("no fallback to the built-in engine when git grep gives up")
            w("%-4s regex-limit fallback (simulated)" % ("FAIL" if got != want or _REGEX_LIMIT_NOTE not in t.notes else "ok"))

            group = os.path.join(tmp, "group")  # repos at two depths next to a folder that is not a repo
            for d in (os.path.join(group, "one"), os.path.join(group, "team", "two"),
                      os.path.join(repo, "clones", "three"), os.path.join(repo, "src", "four")):
                os.makedirs(d)
                _git(d, "init", "-q")
            os.makedirs(os.path.join(group, "loose", "src"))
            found = [sorted((t.name, t.status) for t in discover([group], False, True)),
                     [(t.name, t.prefix) for t in discover([os.path.join(repo, "clones")], False, True)],
                     [(t.prefix, len(t.notes)) for t in discover([os.path.join(repo, "src")], False, True)]]
            want = [[("loose", "skipped"), ("one", "ok"), ("team/two", "ok")], [("three", "")], [("src/", 1)]]
            if found != want:
                fails.append("repositories below a folder are not found as expected: %s" % found)
            w("%-4s repo discovery (nested folders, repos inside a repo)" % ("FAIL" if found != want else "ok"))

            g("update-ref", "refs/remotes/origin/trunk", "HEAD")  # a remote branch, but no known default branch
            g("update-index", "--add", "--cacheinfo", "160000,%s,libs/linked" % _commit(repo, "HEAD"))  # a submodule link
            g("commit", "-q", "--no-verify", "-m", "link")
            t = resolve(discover([repo], False, True)[0], "auto", False)
            coverage_notes(t, DEFAULT_EXCLUDES)
            unsaid = [s for s in ("1 submodule(s) not scanned", "default branch of the remote not known") if s not in t.note]
            if unsaid:
                fails.append("coverage note missing: " + ", ".join(unsaid))
            w("%-4s coverage notes (submodule, unknown default branch)" % ("FAIL" if unsaid else "ok"))

            aged, then = os.path.join(tmp, "aged"), int(time.time()) - 30 * 86400  # a clone made 30 days ago
            subprocess.run(["git", "clone", "-q", bare, aged], capture_output=True,
                           env=dict(_GIT_ENV, GIT_COMMITTER_DATE="%d +0000" % then))

            def sync_note():
                return resolve(discover([aged], False, True)[0], "auto", False).note
            notes = [sync_note()]
            _git(aged, "fetch", "-q", "origin")
            notes.append(sync_note())
            fetch_head = os.path.join(aged, _out(_git(aged, "rev-parse", "--git-path", "FETCH_HEAD")))
            if os.path.isfile(fetch_head):
                os.utime(fetch_head, (then, then))
            notes.append(sync_note())
            want = ["cloned 30 days ago and never fetched", "", "last fetch 30 days ago"]
            if notes != want:
                fails.append("stale-clone note: got %s" % notes)
            w("%-4s stale-clone note (never fetched, just fetched, fetched long ago)" % ("FAIL" if notes != want else "ok"))

            # A commit that lists a file whose object git does not have, as in a damaged repository, or in a
            # partial clone that cannot reach its remote. No engine may pass over the file and call the rest a scan.
            def fed(data, *a):
                r = subprocess.run(["git", "-C", repo, "-c", "user.name=selftest", "-c", "user.email=selftest@example.invalid"]
                                   + list(a), input=data, capture_output=True, env=_GIT_ENV)
                if r.returncode != 0:
                    raise ScanError("git %s: %s" % (a[0], r.stderr.decode("utf8", "replace").strip()[:200]))
                return _out(r)
            absent = fed(b"an object that is never stored\n", "hash-object", "--stdin")
            listing = _git(repo, "ls-tree", "HEAD").stdout + ("100644 blob %s\tabsent.js\n" % absent).encode()
            holed = fed(b"", "commit-tree", "-m", "selftest", fed(listing, "mktree", "--missing"))
            passed = []
            for eng in engines:
                try:
                    scan_target(resolve(discover([repo], False, True)[0], holed, False), eng, DEFAULT_EXCLUDES, True, 300)
                    passed.append(eng)
                except ScanError:
                    pass
            if passed:
                fails.append("a file that git cannot read was passed over (engine: %s)" % ", ".join(passed))
            w("%-4s a file git cannot read fails the target (simulated)" % ("FAIL" if passed else "ok"))
    except ScanError as e:
        fails.append(str(e))
        w("FAIL %s" % e)
    finally:
        _rmtree(tmp)
    w("")
    w("self-test passed: %d rules, %d sample lines" % (len(RULES), len(expect) + len(forbid)) if not fails
      else "self-test FAILED: %d problem(s)" % len(fails))
    return 1 if fails else 0


# ---------------------------------------------------------------------------
def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    doc = __doc__.split("\n\n")
    ap = argparse.ArgumentParser(
        prog="scan_weak_crypto.py", formatter_class=argparse.RawDescriptionHelpFormatter,
        description=doc[0] + "\n\n" + doc[1],
        epilog="Exit code: 0 = scan completed (with or without hits), 1 = a target failed or nothing could be scanned.")
    ap.add_argument("paths", nargs="*", metavar="PATH",
                    help="a git repo (normal or bare), a folder of repos, a folder inside a repo, or a plain folder")
    ap.add_argument("--ref", default="auto",
                    help="commit to scan in every repo: a branch, tag or sha such as origin/staging or HEAD. Default 'auto' = "
                         "the remote's default branch as this clone last fetched it (origin/HEAD, origin/main, origin/master), else HEAD")
    ap.add_argument("--worktree", action="store_true",
                    help="scan the files on disk (tracked and untracked, minus ignored) instead of a commit")
    ap.add_argument("--fetch", action="store_true",
                    help="run 'git fetch origin' in each repo first. Updates remote-tracking refs only; the working copy "
                         "and local branches are not touched")
    ap.add_argument("--out", default="weak-crypto-findings.tsv", metavar="FILE",
                    help="where to write the hits ('-' = stdout). Default: %(default)s")
    ap.add_argument("--only", action="append", default=[], metavar="GLOB",
                    help="only repos whose name matches, e.g. --only 'api-*' (repeatable, comma-separated)")
    ap.add_argument("--skip", action="append", default=[], metavar="GLOB",
                    help="skip repos whose name matches (repeatable, comma-separated)")
    ap.add_argument("--rules", action="append", default=[], metavar="GLOB",
                    help="only these rules, e.g. --rules 'JWT_*,TLS_OFF' (repeatable, comma-separated)")
    ap.add_argument("--skip-rules", action="append", default=[], metavar="GLOB",
                    help="leave these rules out, e.g. --skip-rules '*_GOOD' (repeatable, comma-separated)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="extra path to leave out, git glob syntax, e.g. --exclude '**/migrations/**' (repeatable)")
    ap.add_argument("--no-default-excludes", action="store_true",
                    help="also scan node_modules, vendored code, lock files, minified files, docs and the other default "
                         "exclusions (--list-excludes shows them)")
    ap.add_argument("--no-redact", action="store_true",
                    help="write matching lines as they are, secrets included. Keep the output file private")
    ap.add_argument("--engine", choices=("auto", "git", "python"), default="auto",
                    help="git = git grep -P (fast; a repo where git's regex engine gives up on a very long line is rescanned "
                         "by the built-in one). python = built-in engine (slower, same results). Default: auto = git if it supports -P")
    ap.add_argument("-j", "--jobs", type=int, default=4, help="repos scanned in parallel. Default: %(default)s")
    ap.add_argument("--timeout", type=int, default=600, metavar="SEC", help="per-repo time limit. Default: %(default)s")
    ap.add_argument("--list-rules", action="store_true", help="print the rule pack and exit")
    ap.add_argument("--list-excludes", action="store_true", help="print the paths that are left out by default and exit")
    ap.add_argument("--self-test", action="store_true",
                    help="run every rule against built-in sample lines with each engine and exit")
    ap.add_argument("--diff", nargs=2, metavar=("OLD.tsv", "NEW.tsv"),
                    help="compare two output files: '-' rows are only in OLD, '+' rows only in NEW")
    ap.add_argument("--mask", action="store_true",
                    help="print each PATH (here: a file; standard input when none is given) with line numbers and with "
                         "secret-looking values masked, then exit. For reading code that holds secrets, e.g. "
                         "git show origin/main:src/config.js | scan_weak_crypto.py --mask")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    def say(s=""):
        print(s)

    def warn(s=""):
        sys.stderr.write(s + "\n")

    try:
        pack = select_rules(args.rules, args.skip_rules)
    except ScanError as e:
        warn("error: %s" % e)
        return 1
    if args.list_rules:
        list_rules(pack, say)
        return 0
    if args.list_excludes:
        for e in DEFAULT_EXCLUDES:
            say(e)
        return 0
    if args.self_test:
        return self_test(say)
    if args.diff:
        return diff_tsv(args.diff[0], args.diff[1], say)
    if args.mask:
        return mask_files(args.paths, say, warn)
    if not args.paths:
        ap.error("give at least one PATH (or --list-rules / --self-test / --diff / --mask)")

    have_git = bool(shutil.which("git"))
    engine = args.engine
    if engine != "python" and not (have_git and git_has_pcre()):
        if engine == "git":
            warn("error: this git cannot run 'git grep -P' (not built with PCRE). Use --engine python.")
            return 1
        warn("note: git grep -P is not available here, using the slower built-in engine")
        engine = "python"
    elif engine == "auto":
        engine = "git"

    try:
        targets = discover(args.paths, args.worktree, have_git)
    except ScanError as e:
        warn("error: %s" % e)
        return 1
    only = [g for a in args.only for g in a.split(",") if g]
    skip = [g for a in args.skip for g in a.split(",") if g]
    targets = [t for t in targets
               if (not only or any(fnmatch.fnmatch(t.name, g) for g in only))
               and not any(fnmatch.fnmatch(t.name, g) for g in skip)]
    if not targets:
        warn("error: nothing to scan (no repo or folder matched)")
        return 1
    excludes = ([] if args.no_default_excludes else list(DEFAULT_EXCLUDES)) + args.exclude
    redact = not args.no_redact

    def work(t):
        resolve(t, args.ref, args.fetch)
        if t.status != "ok":
            return []
        try:
            rows = scan_target(t, engine, excludes, redact, args.timeout, pack)
            t.hits = len(rows)
            coverage_notes(t, excludes)
            return rows
        except ScanError as e:
            t.status, t.notes = "failed", [str(e)]
            return []

    rows = []
    with ThreadPoolExecutor(max(1, args.jobs)) as ex:
        for part in ex.map(work, targets):
            rows += part

    if args.out == "-":
        write_tsv(rows, sys.stdout)
        shown, out = "stdout", warn
    else:
        with open(args.out, "w", encoding="utf8", newline="\n") as fh:
            write_tsv(rows, fh)
        shown, out = os.path.abspath(args.out), say
    print_summary(targets, rows, engine, redact, shown, pack, out)
    scanned = sum(t.status == "ok" for t in targets)
    return 1 if scanned == 0 or any(t.status == "failed" for t in targets) else 0


if __name__ == "__main__":
    sys.exit(main())
