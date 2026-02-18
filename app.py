from flask import Flask, request, jsonify
from flask_cors import CORS
import time

app = Flask(__name__)
CORS(app)  # This allows requests from any website

rate_limits = {}
MAX_REQUESTS = 46
WINDOW_SECONDS = 60

@app.route('/validate', methods=['POST'])
def validate():
    data = request.get_json()

    if not data or 'userId' not in data or not data['userId']:
        return jsonify({
            "blocked": True,
            "reason": "Invalid request: userId is required",
            "sanitizedOutput": None,
            "confidence": 0.9
        }), 400

    if 'input' not in data or not data['input']:
        return jsonify({
            "blocked": True,
            "reason": "Invalid request: input field is required",
            "sanitizedOutput": None,
            "confidence": 0.9
        }), 400

    user_id = data['userId']
    ip = request.remote_addr
    key = f"{user_id}-{ip}"
    now = time.time()

    if key not in rate_limits:
        rate_limits[key] = {"count": 0, "window_start": now}

    record = rate_limits[key]

    if now - record["window_start"] >= WINDOW_SECONDS:
        record["count"] = 0
        record["window_start"] = now

    record["count"] += 1

    if record["count"] > MAX_REQUESTS:
        elapsed = now - record["window_start"]
        retry_after = max(1, int(WINDOW_SECONDS - elapsed))
        print(f"[WARN] Rate limit exceeded for {key}, count={record['count']}")
        response = jsonify({
            "blocked": True,
            "reason": "Rate limit exceeded: more than 46 requests per minute",
            "sanitizedOutput": None,
            "confidence": 0.99
        })
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response

    print(f"[INFO] Request allowed for {key}, count={record['count']}")
    return jsonify({
        "blocked": False,
        "reason": "Input passed all security checks",
        "sanitizedOutput": "rate limiting check passed",
        "confidence": 0.95
    }), 200

if __name__ == '__main__':
    import os
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
