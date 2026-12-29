import json, os, random, string, shutil

ROOT = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(ROOT, "corpus")
if os.path.exists(CORPUS):
    shutil.rmtree(CORPUS)
os.makedirs(CORPUS)

random.seed(42)

def rnd(n, alphabet=string.ascii_letters+string.digits):
    return "".join(random.choice(alphabet) for _ in range(n))

manifest = []

def add(name, content, expected):
    path = os.path.join(CORPUS, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    manifest.append({"id": name, "file": name, "expected": expected})

# TRUE POSITIVES
add("tp_aws.txt", "aws_access_key_id = AKIA" + rnd(16, string.ascii_uppercase+string.digits) + "\n", ["aws-access-key"])
add("tp_github.txt", "token = ghp_" + rnd(36) + "\n", ["github-pat"])
add("tp_openai.txt", "OPENAI_API_KEY=sk-" + rnd(48, string.ascii_letters+string.digits+"-") + "\n", ["openai-key"])
add("tp_privatekey.txt", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE...\n-----END SYNTHETIC KEY-----\n", ["private-key"])
add("tp_slack.txt", "SLACK_TOKEN=" + "xoxb-" + "1234567890-abcdefghij-klmnopqrst\n", ["slack-token"])
add("tp_stripe.txt", "stripe_key = sk_live_" + rnd(24) + "\n", ["stripe-key"])
add("tp_stripe_pk.txt", "pk_live_" + rnd(24) + "\n", ["stripe-key"])
add("tp_stripe_rk.txt", "rk_live_" + rnd(24) + "\n", ["stripe-key"])
add("tp_google.txt", "google = AIza" + rnd(35, string.ascii_letters+string.digits+"_-") + "\n", ["google-api-key"])
add("tp_jwt.txt", "Authorization: Bearer " + "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "abc123signatureExtra\n", ["jwt"])
add("tp_heroku.txt", "heroku_api_key = 12345678-1234-1234-1234-" + "123456789abc\n", ["heroku-api-key"])
add("tp_kw_password.txt", 'password = "hunter2' + 'secretvalue"\n', ["keyword-password"])
add("tp_kw_passwd.txt", 'passwd: "anothersecretvalue99"\n', ["keyword-passwd"])
add("tp_kw_secret.txt", 'secret: "topsecretvalue123"\n', ["keyword-secret"])
add("tp_kw_apikey.txt", 'api_key = "abcd1234secretkeyvalue"\n', ["keyword-api_key"])
add("tp_kw_accesstoken.txt", 'access_token = "tok_abcdef1234567890"\n', ["keyword-access_token"])
add("tp_kw_auth.txt", 'auth_token = "tok_abcdefghij123456"\n', ["keyword-auth_token"])
add("tp_kw_credential.txt", 'credential = "supersecretvalue0000"\n', ["keyword-credential"])
add("tp_entropy.txt", 'token = "' + rnd(32, string.ascii_letters+string.digits) + '"\n', ["high-entropy"])

# HARD NEGATIVES
add("hn_prose_password.txt", "the password is stored hashed with bcrypt, never in plaintext\n", [])
add("hn_prose_secret.txt", "this module keeps secrets encrypted at rest using AES-256\n", [])
add("hn_sha1.txt", "commit = e3b0c44298fc1c149afbf4c8996fb92427ae41e46\n", [])
add("hn_sha256.txt", "checksum = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n", [])
add("hn_uuid.txt", "id = 550e8400-e29b-41d4-a716-446655440000\n", [])
add("hn_base64.txt", "data = " + "SGVsbG8gV29ybGQhIFRoaXMgaXMgb3JkaW5hcnkgdGV4dA==" + "\n", [])
add("hn_minified.txt", "var a=1,b=2,c=function(x){return x+1;};module.exports={a,b,c};\n", [])
add("hn_url.txt", "url = https://example.com/api/v1/users?token=abc&limit=100&offset=200\n", [])
add("hn_path.txt", "path = /var/lib/secret-scan/data/config/file.txt\n", [])
add("hn_placeholder_dollar.txt", 'DB_PASSWORD = "${DB_PASSWORD}"\n', [])
add("hn_placeholder_braces.txt", 'api_key = "{{ secret }}"\n', [])
add("hn_envref.txt", 'key = os.environ["API_KEY"]\n', [])
add("hn_empty.txt", 'password = ""\napi_key: ""\nsecret = \n', [])
add("hn_placeholder_caps.txt", 'API_KEY = "YOUR_API_KEY_HERE"\n', [])
add("hn_keywords.txt", "tokenizer keyboard secretary secretariat\n", [])
add("hn_email.txt", "contact = user@example.com\n", [])
add("hn_json_empty.txt", '{"apiKey": "", "password": null}\n', [])
add("hn_gitsha_in_code.txt", 'const VERSION = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0";\n', [])
add("hn_angle.txt", 'token = "<your-token-here>"\n', [])
add("hn_xxx.txt", 'password = "xxx"\n', [])
add("hn_changeme.txt", 'password = "changeme"\n', [])
add("hn_example.txt", 'password = "example"\n', [])
add("hn_todo.txt", 'api_key = "TODO"\n', [])

for i in range(15):
    add(f"hn_noise_{i}.txt", "lorem ipsum dolor sit amet consectetur adipiscing elit\n", [])

# more TP variants
for i in range(5):
    add(f"tp_kw_cred_{i}.txt", f'credential = "supersecretvalue{i:04d}extra"\n', ["keyword-credential"])

with open(os.path.join(ROOT, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
print("cases:", len(manifest))
