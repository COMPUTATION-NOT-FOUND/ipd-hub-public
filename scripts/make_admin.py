"""Make the first admin: python scripts/make_admin.py you@example.com

Run it where the site's .env is. Creates the account if that address has never signed in.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_admin(email, db, auth, timestamp):
    try:
        user = auth.get_user_by_email(email)
    except auth.UserNotFoundError:
        user = auth.create_user(email=email)
    ref = db.collection('users').document(user.uid)
    record = {'uid': user.uid, 'email': email, 'role': 'admin'}
    if not ref.get().exists:
        record.update(created_at=timestamp, approved_at=timestamp)
    ref.set(record, merge=True)
    return user.uid


def main(args):
    if len(args) != 1 or '@' not in args[0]:
        print(__doc__)
        return 2
    os.chdir(ROOT)
    sys.path.insert(0, ROOT)
    from dotenv import load_dotenv
    load_dotenv(os.path.join(ROOT, '.env'))
    from firebase_admin import auth, firestore
    from firebase_config import db
    if db is None:
        print('No Firebase credentials found. Set FIREBASE_SERVICE_ACCOUNT_JSON in .env first.')
        return 1
    email = args[0].strip().lower()
    make_admin(email, db, auth, firestore.SERVER_TIMESTAMP)
    print(email + ' is now an admin. Sign in on the website with that Google account.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
