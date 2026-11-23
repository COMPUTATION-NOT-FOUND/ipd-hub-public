from firebase_admin import auth, firestore
from firebase_config import db
from functools import wraps
from flask import session, redirect, url_for, flash, request, jsonify
import os
import logging

logger = logging.getLogger(__name__)

# Local single-user mode: the app runs as one fixed local owner on the player's
# own machine, so login/admin gates are satisfied automatically and no Firebase
# round-trip is needed. The synthetic session user is injected by a before_request
# hook in app.py; here we just short-circuit the gate checks. See README "Deployment
# model". Read once at import; .env is loaded before this module is imported.
LOCAL_MODE = os.environ.get('LOCAL_MODE', '').strip().lower() in ('1', 'true', 'yes', 'on')

# Hub (website) mode: login is required only to UPLOAD. The endpoints below are public
# reads (no login) on the hosted website; every other @login_required route still
# requires login, so write/upload paths (strategy submission, results upload) stay
# gated. No effect when HUB_MODE is off.
HUB_MODE = os.environ.get('HUB_MODE', '').strip().lower() in ('1', 'true', 'yes', 'on')
# 'tournament' is the submission *page* (GET): viewable without login so a handoff link
# (/tournament?name=&code=) can stash the prefill before the magic-link login round-trip.
# Saving a strategy (POST /save-tournament-strategy) stays login-gated.
PUBLIC_READ_ENDPOINTS = frozenset({'index', 'results', 'tournament'})

def verify_firebase_token(id_token):
    """Verify Firebase ID token"""
    try:
        decoded_token = auth.verify_id_token(id_token)
        return decoded_token
    except Exception as e:
        logger.error(f"Firebase token verification failed: {e}")
        return None

def create_or_update_user(uid, email, display_name=None, role='user'):
    """Create or update user in Firestore users collection"""
    # Check if user already exists to preserve their role
    existing_user = db.collection('users').document(uid).get()
    
    if existing_user.exists:
        # User exists, preserve their existing role and only update login time
        existing_data = existing_user.to_dict()
        user_data = {
            'uid': uid,
            'email': email,
            'role': existing_data.get('role', role),  # Preserve existing role
            'last_login': firestore.SERVER_TIMESTAMP
        }
        
        if display_name:
            user_data['display_name'] = display_name
            
        # Don't overwrite created_at for existing users
        db.collection('users').document(uid).update(user_data)
    else:
        # New user, create with provided role
        user_data = {
            'uid': uid,
            'email': email,
            'role': role,
            'created_at': firestore.SERVER_TIMESTAMP,
            'last_login': firestore.SERVER_TIMESTAMP
        }
        
        if display_name:
            user_data['display_name'] = display_name
            
        db.collection('users').document(uid).set(user_data)

def get_user_role(uid):
    """Get user role from Firestore"""
    try:
        user_doc = db.collection('users').document(uid).get()
        if user_doc.exists:
            return user_doc.to_dict().get('role', 'user')
        return 'user'
    except:
        return 'user'

def is_admin():
    """Return True if the current session user has the admin role."""
    if LOCAL_MODE:
        return True  # the single local owner is always the admin
    user = session.get('user')
    return bool(user) and get_user_role(user['uid']) == 'admin'

def login_required(f):
    """Decorator requiring login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if LOCAL_MODE:
            return f(*args, **kwargs)  # local owner is implicitly logged in
        if HUB_MODE and request.endpoint in PUBLIC_READ_ENDPOINTS:
            return f(*args, **kwargs)  # public read on the website; login only for uploads
        if 'user' not in session:
            # A page's fetch() would silently follow a redirect and get the login page's HTML,
            # so tell script calls plainly that they need to log in.
            if request.method != 'GET' or request.is_json:
                return jsonify({'error': 'You are not logged in. Please log in and submit again.',
                                'login_required': True}), 401
            flash('Please log in first', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """Decorator requiring admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if LOCAL_MODE:
            return f(*args, **kwargs)  # local owner is the admin; skip Firestore role check
        if 'user' not in session:
            return redirect(url_for('login'))

        if get_user_role(session['user']['uid']) != 'admin':
            flash('Admin access required', 'error')
            return redirect(url_for('tournament'))
        return f(*args, **kwargs)
    return decorated_function