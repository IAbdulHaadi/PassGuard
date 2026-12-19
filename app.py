"""Start PassGuard locally: python app.py, then open http://127.0.0.1:5000"""

from passguard import create_app

app = create_app()

if __name__ == "__main__":
    # Bound to 127.0.0.1 so the app is only reachable from this computer.
    # debug=False: Flask's debugger must never be exposed, it allows running code.
    app.run(host="127.0.0.1", port=5000, debug=False)
