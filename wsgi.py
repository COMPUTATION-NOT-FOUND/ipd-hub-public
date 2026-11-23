"""WSGI entry point for PythonAnywhere (Web tab -> WSGI configuration file).

On PythonAnywhere, point the WSGI file at this module's `application`. Either edit
the PA-provided WSGI file to do:

    import sys
    path = '/home/<youruser>/ipd-hub'
    if path not in sys.path:
        sys.path.insert(0, path)
    from wsgi import application

…or just paste the body of this file. HUB_API_TOKEN must be available in the
environment (set it in the WSGI file, or put it in ipd-hub/.env which app.py loads).
"""
from app import app as application  # noqa: F401
