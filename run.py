"""Entry point: run the API server and/or the Gmail watcher.

Usage:
    python run.py                  # API server + web UI on http://127.0.0.1:5000
    python run.py --mode watcher   # IMAP watcher only (phone push flow)
    python run.py --mode both      # server + watcher in one process
"""

import argparse
import threading


def main():
    parser = argparse.ArgumentParser(description="FraudFerret — Gmail crypto-fraud defender")
    parser.add_argument(
        "--mode", choices=["server", "watcher", "both"], default="server"
    )
    args = parser.parse_args()

    if args.mode in ("server", "both"):
        from engine.server import create_app

        if args.mode == "both":
            from engine.watcher import run_watcher

            threading.Thread(target=run_watcher, daemon=True).start()
        app = create_app()
        app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
    else:
        from engine.watcher import run_watcher

        run_watcher()


if __name__ == "__main__":
    main()
