# ipd-hub

The website for running an Iterated Prisoner's Dilemma tournament. Players sign in, submit strategies
and see results. Admins approve players, publish results and post announcements.

It is one half of a pair. The other half is
[ipd-app](https://github.com/COMPUTATION-NOT-FOUND/ipd-app), which players and the organizer run on
their own computers. All matches run in the app; the website runs none, so it fits a free host.

## How a tournament works

1. You host this website and give players its address and a shared access token.
2. Players write and test strategies in the app, then submit them here.
3. You fetch every submission into your copy of the app and run the round.
4. You send the result to the website, review it, and publish it now or at a set time.

## Set up Firebase

Sign-in and storage use [Firebase](https://console.firebase.google.com).

1. Create a project.
2. **Authentication > Sign-in method**: enable **Google**.
3. **Authentication > Settings > Authorized domains**: add your site's domain, and `localhost` or
   `127.0.0.1` for local testing.
4. **Firestore Database**: create it in production mode, then paste [`firestore.rules`](firestore.rules)
   into the **Rules** tab. Only the server reads and writes the database.
5. **Project settings > Your apps**: add a web app and copy its config.
6. **Project settings > Service accounts**: generate a private key. Keep this file secret.

## Run it on your computer

```bash
pip install -r requirements.txt
cp .env.example .env
python app.py          # http://127.0.0.1:5000
```

Fill in `.env` before starting:

| Setting | Value |
| --- | --- |
| `FLASK_SECRET_KEY` | A long random string |
| `FLASK_ENV` | `development` locally, `production` when hosted |
| `HUB_MODE` | `true` |
| `HUB_API_TOKEN` | A random token you share with your players |
| `FIREBASE_SERVICE_ACCOUNT_JSON` | The private key file, base64 encoded (command in `.env.example`) |
| `FIREBASE_WEB_CONFIG` | The web app config as one line of JSON |
| `SIGNUP_EMAIL_DOMAINS` | Optional. Only these email domains can ask to join |

Then make yourself an admin and sign in with that Google account:

```bash
python scripts/make_admin.py you@example.com
```

Never commit `.env` or the private key.

## Put it online

The site is a normal WSGI app (`wsgi:application`). On PythonAnywhere:

1. Clone the repository in a Bash console and run `pip install --user -r requirements.txt`.
2. Create `.env` as above with `FLASK_ENV=production`.
3. **Web > Add a new web app > Manual configuration**, then point the WSGI file at this folder with
   `from wsgi import application`.
4. Turn on **Force HTTPS** and reload. Production cookies need HTTPS.
5. Add the site's domain to Firebase's authorized domains.

`TRUSTED_PROXY_HOPS` is 1 by default, which suits PythonAnywhere. On another host, set it to the
number of proxies in front of the app; a wrong value breaks the rate limits.

## Set your rounds and dates

The site works with three built-in rounds and no dates. To change them:

```bash
cp tournament.example.json tournament.json
```

| Key | What it sets |
| --- | --- |
| `utc_offset_hours` | The time zone for the schedule |
| `schedule` | Round names and dates on the Announcements page |
| `good_to_know` | The notes under the schedule |
| `rounds` | Payoffs, match length, N-Player, OS and ranking settings for each round |

Set `"released": false` on a round to hide its settings until you are ready. The first round must be
released. Restart the site after an edit; a mistake in the file stops it with a message saying what
is wrong.

These are the settings players see. Use the same values in the app when you run a round.

## Connect the app

Players open the **Settings** tab in the app, enter the website address and access token, and press
**Connect**. When running the app from source, `HUB_BASE_URL` and `HUB_API_TOKEN` in its `.env` do the same.

Approve sign-up requests in the admin dashboard, or turn on automatic approval there. The dashboard
also holds practice strategies and artificial players.

## Tests

```bash
pytest
```

The tests need no Firebase project. [SECURITY.md](SECURITY.md) covers what the site protects against
and what it does not.
