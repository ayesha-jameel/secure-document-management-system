"""Development entry point:  python run.py   (listens on 127.0.0.1:5000)"""
import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("SDMS_HOST", "127.0.0.1"),
            port=int(os.environ.get("SDMS_PORT", 5000)), threaded=True, debug=False)
