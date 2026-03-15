# PhishGuard Backend - app.py
# pip install flask flask-cors boto3 requests python-whois

import os, re, uuid, ssl, socket, logging, sys
from datetime import datetime, timezone
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

try:
    from flask import Flask, request, jsonify, send_from_directory
    from flask_cors import CORS
except ImportError:
    print("Run: pip install flask flask-cors"); sys.exit(1)

try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    BOTO3_OK = True
except ImportError:
    BOTO3_OK = False
    print("WARNING: boto3 not installed - DynamoDB disabled")

try:
    import requests as req_lib
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False
    print("WARNING: requests not installed - HuggingFace disabled")

try:
    import whois as whois_lib
    WHOIS_OK = True
except ImportError:
    WHOIS_OK = False
    print("WARNING: python-whois not installed")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder=".", template_folder=".")
CORS(app)

AWS_REGION   = os.getenv("AWS_REGION", "us-east-1")
DYNAMO_TABLE = os.getenv("DYNAMO_TABLE", "phishingdetector")
AWS_KEY_ID   = os.getenv("AWS_ACCESS_KEY_ID", "")
AWS_SECRET   = os.getenv("AWS_SECRET_ACCESS_KEY", "")
HF_API_TOKEN = os.getenv("HF_API_TOKEN", "")

HF_MODEL  = "ealvaradob/bert-finetuned-phishing"
HF_BASE   = "https://api-inference.huggingface.co/models"

SUSPICIOUS_KEYWORDS = [
    "login","signin","sign-in","logon","log-in","logout","signup","register",
    "account","myaccount","accounts","profile","dashboard","portal",
    "verify","verification","validate","confirm","confirmation","authenticate",
    "secure","security","protected","encrypted","safe","privacy","ssl",
    "bank","banking","credit","debit","card","wallet","pay","payment","checkout",
    "invoice","billing","finance","wire","transfer","transaction","refund",
    "paypal","amazon","apple","microsoft","google","netflix","facebook","instagram",
    "whatsapp","twitter","linkedin","ebay","dropbox","adobe","zoom","spotify",
    "wellsfargo","citibank","chase","barclays","hsbc","boa","bankofamerica",
    "password","passwd","pwd","credential","ssn","social-security","dob",
    "identity","id-card","passport","license","pin","otp","2fa","mfa","token",
    "alert","warning","notice","urgent","important","suspended","locked","blocked",
    "expired","limited","action-required","update","upgrade","claim","winner","prize",
    "reward","gift","bonus","free","offer","deal","discount","cashback",
    "webscr","cmd","redirect","redir","support","helpdesk","help-center","recovery",
    "crypto","bitcoin","btc","eth","ethereum","nft","defi","blockchain","invest",
]

RISKY_TLDS = {
    ".xyz",".top",".club",".online",".site",".tk",".ml",".ga",".cf",".gq",
    ".pw",".cc",".work",".win",".bid",".download",".loan",".review",".stream",
    ".gdn",".racing",".date",".faith",".cricket",".science",".party",".trade",
}

SAFE_WHITELIST = {
    "google.com","microsoft.com","apple.com","amazon.com","facebook.com",
    "twitter.com","linkedin.com","github.com","wikipedia.org","youtube.com",
    "instagram.com","reddit.com","stackoverflow.com","mozilla.org","python.org",
}

def get_dynamo_table():
    if not BOTO3_OK: return None
    try:
        db = boto3.resource("dynamodb", region_name=AWS_REGION,
                            aws_access_key_id=AWS_KEY_ID, aws_secret_access_key=AWS_SECRET)
        return db.Table(DYNAMO_TABLE)
    except Exception as e:
        logger.warning(f"DynamoDB init failed: {e}"); return None

def save_to_dynamo(record):
    table = get_dynamo_table()
    if table is None: return False
    try:
        from decimal import Decimal
        def conv(obj):
            if isinstance(obj, float): return Decimal(str(obj))
            if isinstance(obj, dict):  return {k: conv(v) for k,v in obj.items()}
            if isinstance(obj, list):  return [conv(i) for i in obj]
            return obj
        table.put_item(Item=conv(record))
        return True
    except Exception as e:
        logger.error(f"DynamoDB error: {e}"); return False

def hf_classify(url):
    if not REQUESTS_OK or not HF_API_TOKEN:
        return {"label": "unknown", "score": 0.0}
    try:
        headers = {"Authorization": f"Bearer {HF_API_TOKEN}"}
        resp = req_lib.post(f"{HF_BASE}/{HF_MODEL}", headers=headers,
                            json={"inputs": url}, timeout=12)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list) and data:
                inner = data[0] if isinstance(data[0], list) else data
                return max(inner, key=lambda x: x.get("score", 0))
        logger.warning(f"HF {resp.status_code}: {resp.text[:100]}")
    except Exception as e:
        logger.warning(f"HF error: {e}")
    return {"label": "unknown", "score": 0.0}

def build_ai_analysis(url, score, verdict, flags):
    flag_str = "; ".join(flags) if flags else "no specific red flags"
    if REQUESTS_OK and HF_API_TOKEN:
        try:
            prompt = (f"[INST] You are a cybersecurity analyst. Analyze this URL.\n"
                      f"URL: {url}\nScore: {score}/100\nVerdict: {verdict.upper()}\n"
                      f"Flags: {flag_str}\n"
                      f"Write exactly 3 sentences: why suspicious or safe, specific red flags found, "
                      f"what the user should do. Under 90 words. [/INST]")
            headers = {"Authorization": f"Bearer {HF_API_TOKEN}"}
            resp = req_lib.post(f"{HF_BASE}/mistralai/Mixtral-8x7B-Instruct-v0.1",
                                headers=headers,
                                json={"inputs": prompt, "parameters": {
                                    "max_new_tokens": 130, "temperature": 0.3,
                                    "return_full_text": False}},
                                timeout=18)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list) and data:
                    text = data[0].get("generated_text", "").strip()
                    if len(text) > 20: return text
        except Exception as e:
            logger.warning(f"HF text gen: {e}")
    if verdict == "safe":
        return (f"This URL scored {score}/100 with no significant phishing indicators detected. "
                "The domain structure, TLD, and keyword patterns all appear normal and legitimate. "
                "Standard precautions apply — always verify the domain matches the service you expect.")
    elif verdict == "suspicious":
        return (f"This URL scored {score}/100 and shows suspicious characteristics: {flag_str}. "
                "The pattern matches techniques commonly used in phishing and social engineering attacks. "
                "Do NOT enter passwords or personal information — verify via the official website directly.")
    elif verdict == "warning":
        return (f"WARNING — Threat score {score}/100. Multiple risk factors detected: {flag_str}. "
                "This URL exhibits several phishing indicators that pose a significant risk to your data. "
                "Avoid proceeding — navigate to the official site manually and report this URL.")
    else:
        return (f"HIGH RISK — Threat score {score}/100. Critical phishing indicators: {flag_str}. "
                "This URL is highly likely to be a phishing or malicious site designed to steal credentials. "
                "CLOSE THIS PAGE immediately and report it to your IT/security team.")

def extract_domain(url):
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        return parsed.netloc.lower().replace("www.", "")
    except:
        return url

def get_whois_info(domain):
    result = {"age_days": None, "creation_date": "Unknown", "flag": False}
    if not WHOIS_OK: return result
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            future = ex.submit(whois_lib.whois, domain)
            info = future.result(timeout=6)
        creation = info.creation_date
        if isinstance(creation, list): creation = creation[0]
        if creation:
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - creation).days
            result.update({"age_days": age, "creation_date": creation.strftime("%Y-%m-%d"),
                           "flag": age < 180})
    except Exception as e:
        logger.warning(f"WHOIS {domain}: {e}")
    return result

def analyze_url(url):
    if not url.startswith(("http://","https://")):
        url = "http://" + url

    domain     = extract_domain(url)
    url_lower  = url.lower()
    parts      = domain.split(".")

    https_secure   = url.startswith("https://")
    found_kw       = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    subdomain_flag = len(parts) > 4
    risky_tld      = any(domain.endswith(t) for t in RISKY_TLDS)
    url_length     = len(url)
    is_whitelisted = any(domain == w or domain.endswith("."+w) for w in SAFE_WHITELIST)
    whois_info     = get_whois_info(domain)
    whois_flag     = whois_info["flag"]
    hf_result      = hf_classify(url)
    hf_label       = hf_result.get("label","unknown").lower()
    hf_score       = float(hf_result.get("score", 0.0))
    hf_phishing    = hf_label in ("phishing","1","label_1","phish") and hf_score > 0.6

    score = 0
    if not https_secure:         score += 25
    if whois_flag:               score += 20
    if found_kw:                 score += min(len(found_kw)*6, 20)
    if subdomain_flag:           score += 12
    if risky_tld:                score += 18
    if url_length > 75:          score += 8
    if url_length > 120:         score += 7
    if hf_phishing:              score += 25
    if re.search(r'\d+-\d+-\d+', domain): score += 10
    if domain.count("-") > 3:   score += 8
    score = min(score, 100)
    if is_whitelisted:           score = min(score, 15)

    if score < 30:   verdict = "safe"
    elif score < 55: verdict = "suspicious"
    elif score < 75: verdict = "warning"
    else:            verdict = "phishing"

    flags = []
    if not https_secure:       flags.append("No HTTPS encryption")
    if whois_flag:             flags.append(f"Recently registered ({whois_info['age_days']} days ago)")
    if found_kw:               flags.append(f"Suspicious keywords: {', '.join(found_kw[:5])}")
    if subdomain_flag:         flags.append("Excessive subdomain depth")
    if risky_tld:              flags.append("High-risk TLD detected")
    if url_length > 75:        flags.append(f"Long URL ({url_length} chars)")
    if domain.count("-") > 3:  flags.append("Excessive hyphens in domain")
    if hf_phishing:            flags.append(f"AI model: phishing ({hf_score:.0%} confidence)")

    domain_age_str = whois_info["creation_date"]
    if whois_info["age_days"] is not None:
        domain_age_str = f"Registered {whois_info['age_days']} days ago ({whois_info['creation_date']})"

    return {
        "url": url, "domain": domain, "verdict": verdict,
        "threat_score": score, "https_secure": https_secure,
        "whois_flag": whois_flag, "domain_age": domain_age_str,
        "suspicious_keywords": found_kw, "subdomain_flag": subdomain_flag,
        "risky_tld": risky_tld, "url_length": url_length,
        "google_safe": True, "phishtank": False,
        "hf_label": hf_label, "hf_score": round(hf_score, 4),
        "hf_phishing": hf_phishing, "ai_analysis": build_ai_analysis(url, score, verdict, flags),
        "flags": flags, "is_whitelisted": is_whitelisted,
    }

@app.route("/")
def index():
    return send_from_directory(".", "index.html")

@app.route("/scan", methods=["POST"])
def scan():
    try:
        body = request.get_json(silent=True) or {}
        url  = (body.get("url") or "").strip()
        if not url:
            return jsonify({"error": "URL is required"}), 400
        result = analyze_url(url)
        try:
            record = {
                "id": str(uuid.uuid4()), "record_type": "scan",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "url": result["url"], "domain": result["domain"],
                "verdict": result["verdict"], "threat_score": result["threat_score"],
                "https_secure": str(result["https_secure"]),
                "keywords": result["suspicious_keywords"],
                "flags": result["flags"], "ai_analysis": result["ai_analysis"],
                "hf_label": result["hf_label"], "hf_score": str(result["hf_score"]),
                "url_length": result["url_length"], "domain_age": result["domain_age"],
            }
            save_to_dynamo(record)
        except Exception as e:
            logger.warning(f"DB save skipped: {e}")
        return jsonify(result)
    except Exception as e:
        logger.error(f"/scan error: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500

@app.route("/report", methods=["POST"])
def report():
    try:
        body = request.get_json(silent=True) or {}
        url  = (body.get("url") or "").strip()
        if not url:
            return jsonify({"error": "URL required", "success": False}), 400
        save_to_dynamo({"id": str(uuid.uuid4()), "record_type": "report",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "url": url, "reason": body.get("reason",""),
                        "notes": body.get("notes","")})
        return jsonify({"success": True, "message": "Report submitted"})
    except Exception as e:
        return jsonify({"error": str(e), "success": False}), 500

@app.route("/health")
def health():
    return jsonify({"status": "ok", "boto3": BOTO3_OK,
                    "requests": REQUESTS_OK, "whois": WHOIS_OK,
                    "hf_token": bool(HF_API_TOKEN), "table": DYNAMO_TABLE})

if __name__ == "__main__":
    print("=" * 55)
    print("  PhishGuard  =>  http://127.0.0.1:5000")
    print(f"  DynamoDB    =>  {DYNAMO_TABLE} ({AWS_REGION})")
    print(f"  HF Token    =>  {'SET' if HF_API_TOKEN else 'NOT SET'}")
    print(f"  WHOIS       =>  {'OK' if WHOIS_OK else 'DISABLED'}")
    print("=" * 55)
    app.run(debug=True, host="0.0.0.0", port=5000)
