import firebase_admin
from firebase_admin import credentials, firestore, auth
import os
import json
import base64
import logging

logger = logging.getLogger(__name__)

# --- Environment-based Firebase Credential Loading ---
# Supports multiple credential sources for different deployment environments:
# 1. FIREBASE_SERVICE_ACCOUNT_JSON - Base64 encoded JSON (recommended for PaaS /
#    PythonAnywhere: the whole credential lives in .env, no separate key file)
# 2. GOOGLE_APPLICATION_CREDENTIALS - Standard Google Cloud env var (file path)
# 3. Fallback to local file (dev only, with warning)

def load_firebase_credentials():
    """
    Load Firebase credentials from environment variables or local file.
    Returns credentials object or None if no credentials found.
    """
    # Env vars are read with .get(...).strip() and a truthiness check rather than
    # `in os.environ`. load_dotenv() loads empty placeholder lines (e.g.
    # `GOOGLE_APPLICATION_CREDENTIALS=`) as empty strings, which ARE "in" os.environ.
    # A membership check would pick the blank value and crash on Certificate('')
    # before reaching the next option, so we treat blank == unset and fall through.

    # Option 1: FIREBASE_SERVICE_ACCOUNT_JSON (base64-encoded JSON; recommended for
    # PaaS / PythonAnywhere -- everything lives in .env, no separate key file).
    encoded_json = os.environ.get('FIREBASE_SERVICE_ACCOUNT_JSON', '').strip()
    if encoded_json:
        try:
            decoded_json = base64.b64decode(encoded_json).decode('utf-8')
            cred_dict = json.loads(decoded_json)
            logger.info("Loading Firebase credentials from FIREBASE_SERVICE_ACCOUNT_JSON environment variable")
            return credentials.Certificate(cred_dict)
        except Exception as e:
            logger.error(f"Failed to decode FIREBASE_SERVICE_ACCOUNT_JSON: {e}")
            raise ValueError(f"Invalid FIREBASE_SERVICE_ACCOUNT_JSON format: {e}")

    # Option 2: GOOGLE_APPLICATION_CREDENTIALS (file path; handy for local dev / GCP)
    cred_path = os.environ.get('GOOGLE_APPLICATION_CREDENTIALS', '').strip()
    if cred_path:
        logger.info(f"Loading Firebase credentials from GOOGLE_APPLICATION_CREDENTIALS: {cred_path}")
        return credentials.Certificate(cred_path)

    # Option 3: Fall back to local file (development only)
    local_file = 'firebase-service-account-key.json'
    if os.path.exists(local_file):
        logger.warning(
            f"Loading Firebase credentials from local file '{local_file}'. "
            "This is OK for local development, but NOT recommended for production. "
            "Use GOOGLE_APPLICATION_CREDENTIALS or FIREBASE_SERVICE_ACCOUNT_JSON environment variables instead."
        )
        return credentials.Certificate(local_file)
    
    # No credentials found
    env_name = os.environ.get('FLASK_ENV', 'production')
    if env_name == 'production':
        logger.error(
            "No Firebase credentials found in production environment! "
            "Set GOOGLE_APPLICATION_CREDENTIALS or FIREBASE_SERVICE_ACCOUNT_JSON environment variable."
        )
        raise RuntimeError(
            "No Firebase credentials configured. "
            "Set GOOGLE_APPLICATION_CREDENTIALS or FIREBASE_SERVICE_ACCOUNT_JSON environment variable."
        )
    else:
        logger.warning(
            f"No Firebase credentials found (running in '{env_name}' mode). "
            "Firebase functionality will not work unless credentials are provided."
        )
        return None

# Initialize Firebase
try:
    cred = load_firebase_credentials()
    if cred:
        firebase_admin.initialize_app(cred)
        db = firestore.client()
        logger.info("Firebase initialized successfully")
    else:
        # No credentials - set db to None (test/dev mode without Firebase)
        db = None
        logger.warning("Firebase not initialized - running without Firebase support")
except Exception as e:
    logger.error(f"Failed to initialize Firebase: {e}")
    # In test environments, it's OK if Firebase doesn't initialize
    if os.environ.get('PYTEST_CURRENT_TEST'):
        logger.info("Running in test mode - Firebase initialization failure is acceptable")
        db = None
    else:
        raise

# The web config the login page hands to the Firebase JS SDK. It is public by design, but it
# belongs to one project, so each deployment supplies its own through the environment.
_WEB_FIELDS = {
    'apiKey': 'FIREBASE_API_KEY', 'authDomain': 'FIREBASE_AUTH_DOMAIN',
    'projectId': 'FIREBASE_PROJECT_ID', 'storageBucket': 'FIREBASE_STORAGE_BUCKET',
    'messagingSenderId': 'FIREBASE_MESSAGING_SENDER_ID', 'appId': 'FIREBASE_APP_ID',
}


def load_web_config():
    """FIREBASE_WEB_CONFIG (one line of JSON) or the FIREBASE_* variables; None when not set."""
    config = {}
    raw = os.environ.get('FIREBASE_WEB_CONFIG', '').strip()
    if raw:
        try:
            parsed = json.loads(raw)
            config = {k: str(v) for k, v in parsed.items() if v}
        except (ValueError, AttributeError):
            logger.error('FIREBASE_WEB_CONFIG is not a JSON object; Google sign-in is off.')
            return None
    for field, name in _WEB_FIELDS.items():
        value = os.environ.get(name, '').strip()
        if value and field not in config:
            config[field] = value
    if not (config.get('apiKey') and config.get('authDomain') and config.get('projectId')):
        if config:
            logger.error('The Firebase web config needs apiKey, authDomain and projectId.')
        return None
    return config


firebase_client_config = load_web_config()
