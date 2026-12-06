"""Local developer debug runner (non-production)."""

from werkzeug.debug import DebuggedApplication


def create_dev_debugger(wsgi_app):
    return DebuggedApplication(wsgi_app, evalex=True)
